/*
 * Copyright (c) 2025 Jeremy Hahn
 * Copyright (c) 2025 Automate The Things, LLC
 *
 * This file is part of xKey.
 *
 * xKey is dual-licensed:
 *
 * 1. GNU Affero General Public License v3.0 (AGPL-3.0)
 *    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
 *
 * 2. Commercial License
 *    Contact licensing@automatethethings.com for commercial licensing options.
 */
package com.automatethethings.xkey.protocol

import android.app.Application
import android.content.Context
import androidx.test.core.app.ApplicationProvider
import com.automatethethings.xkey.R
import com.automatethethings.xkey.ble.BleClient
import com.automatethethings.xkey.ble.EnrolledDesktop
import com.automatethethings.xkey.ble.EnrolledDesktop.Companion.EARLIER_CHECK
import com.automatethethings.xkey.ble.EnrollmentRequester
import com.automatethethings.xkey.ca.EnrolledDeviceRepository
import com.automatethethings.xkey.enterprise.ApplyResult
import com.automatethethings.xkey.enterprise.EffectivePolicy
import com.automatethethings.xkey.enterprise.EnterprisePolicyGate
import com.automatethethings.xkey.enterprise.EnterprisePolicyStore
import com.automatethethings.xkey.enterprise.EnterprisePolicyStoreHolder
import com.automatethethings.xkey.enterprise.NO_MANAGED_KEY
import com.automatethethings.xkey.enterprise.PolicySourceKind
import com.automatethethings.xkey.enterprise.PolicyTestSigner
import com.automatethethings.xkey.enterprise.appliedPolicy
import com.automatethethings.xkey.enterprise.enterprisePolicyFlow
import com.automatethethings.xkey.enterprise.noEnterprisePolicy
import com.automatethethings.xkey.enterprise.policyOf
import com.automatethethings.xkey.policy.PhonePolicy
import com.automatethethings.xkey.protocol.AttestationHelper.AttestationResult
import com.automatethethings.xkey.settings.CertificateAuthoritySource
import com.automatethethings.xkey.settings.DeviceLookup
import com.automatethethings.xkey.settings.InMemorySharedPreferences
import com.automatethethings.xkey.settings.PairedDeviceData
import com.automatethethings.xkey.settings.PairedDeviceRepository
import com.automatethethings.xkey.settings.TrustedComputingSettingsRepository
import com.automatethethings.xkey.testing.ReleaseMocks
import com.automatethethings.xkey.ui.FakeAndroidKeyStore
import io.mockk.coEvery
import io.mockk.every
import io.mockk.mockk
import io.mockk.mockkStatic
import io.mockk.spyk
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.cancel
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.launch
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.shadows.ShadowLog
import java.io.File
import java.io.IOException
import java.util.Base64

/**
 * [AttestationHelper], the later check of an enrolled desktop, against a
 * software TPM and the phone's real stores.
 *
 * Counterpart: the `remote.getAttestationQuote` responder in go-xkms
 * (`xkey/pkg/pairing`). A quote that verifies under the key the ceremony
 * proved is the only thing that records a check; a rejected quote removes an
 * earlier one; no answer, and nothing asked, change nothing. The exception is
 * a desktop whose PCR bank is not allowed: it is asked nothing, and its earlier
 * check goes too.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36], application = Application::class)
class AttestationHelperTest {

    private companion object {
        val PEER = "0a".repeat(32)
    }

    @get:Rule
    val releaseMocks = ReleaseMocks()

    private val desktop = EnrolledDesktop(PEER)
    private var useServer = false

    /** The enterprise policy in force; each check reads it. */
    private var policy: EffectivePolicy = EffectivePolicy.None

    /** The params of every request that reached the desktop. */
    private val asked = mutableListOf<JSONObject>()

    private fun helper(
        paired: PairedDeviceRepository = desktop.paired,
        enrolled: EnrolledDeviceRepository = desktop.enrolled,
        allowedPcrBanks: suspend () -> Set<String> = { EnterprisePolicyGate.allowedPcrBanks(policy) }
    ) = AttestationHelper({ paired }, { enrolled }, { useServer }, allowedPcrBanks)

    /** A desktop that answers with what [answer] makes of the request's params. */
    private fun answering(answer: suspend (JSONObject) -> JSONObject) = EnrollmentRequester { method, params ->
        assertEquals("remote.getAttestationQuote", method)
        asked += params
        answer(params)
    }

    private fun check(
        helper: AttestationHelper = helper(),
        answer: suspend (JSONObject) -> JSONObject = { desktop.quoteFor(it) }
    ): AttestationResult = runBlocking { helper.checkDesktop(PEER, answering(answer)) }

    private fun notVerified(reasonRes: Int) = AttestationResult.NotVerified(reasonRes)

    // -------------------------------------------------------------------------
    // A quote that verifies
    // -------------------------------------------------------------------------

    @Test
    fun `a quote that verifies under the enrolled key is recorded for its pairing`() {
        desktop.enroll()
        val before = System.currentTimeMillis()

        val at = (check() as AttestationResult.Verified).verifiedAt

        assertTrue("verified at $at", at in before..System.currentTimeMillis())
        val stored = desktop.stored
        assertEquals(at, stored.lastAttestationTime)
        assertEquals("tpm", stored.securityLevel)
        assertFalse(stored.bootStateVerified)
        assertNull(stored.bootHashHex)
        assertFalse(stored.hasRejectedCheck)
        assertNull("the paired record is the one that holds the check", desktop.record.lastVerifiedAt)
    }

    @Test
    fun `each check sends a fresh 32-byte nonce and asks for PCRs 0 to 7`() {
        desktop.enroll()

        check()
        check()

        val nonces = asked.map { it.getString("nonce") }
        assertEquals(2, nonces.size)
        assertNotEquals(nonces[0], nonces[1])
        val nonce = Base64.getDecoder().decode(nonces[0])
        assertEquals(32, nonce.size)
        assertFalse("an all-zero nonce is not random", nonce.all { it == 0.toByte() })
        assertEquals("[0,1,2,3,4,5,6,7]", asked[0].getJSONArray("pcrIndices").toString())
        assertEquals("sha256", asked[0].getString("pcrBank"))
    }

    // -------------------------------------------------------------------------
    // An answer that is not a valid quote
    // -------------------------------------------------------------------------

    @Test
    fun `an answer that is not a valid quote is not verified, names why, and removes an earlier check`() {
        EnrolledDesktop.REJECTED.forEach { (what, case) ->
            val (reason, answer) = case
            desktop.enroll()
            desktop.recordCheck()
            val before = System.currentTimeMillis()

            val result = check { desktop.answer(it) }

            assertTrue("$what: $result", result is AttestationResult.NotVerified)
            result as AttestationResult.NotVerified
            assertEquals(what, R.string.desktop_check_quote_rejected, result.reasonRes)
            assertTrue("$what: ${result.detail}", result.detail!!.contains(reason))
            assertNull("$what leaves no check", desktop.stored.lastAttestationTime)
            assertNull(what, desktop.stored.securityLevel)
            assertEquals("$what is stored as the reason", result.detail, desktop.stored.lastRejectedCheckReason)
            val rejectedAt = requireNotNull(desktop.stored.lastRejectedCheckTime) { "$what: no time stored" }
            assertTrue("$what: rejected at $rejectedAt", rejectedAt in before..System.currentTimeMillis())
            assertNull("$what does not count as a verification", desktop.record.lastVerifiedAt)
        }
    }

    @Test
    fun `a check that verifies after a rejected one leaves no rejection`() {
        desktop.enroll()
        check { desktop.quoteFor(it, from = EnrolledDesktop.otherTpm) }
        assertTrue(desktop.stored.hasRejectedCheck)

        val at = (check() as AttestationResult.Verified).verifiedAt

        assertFalse(desktop.stored.hasRejectedCheck)
        assertNull(desktop.stored.lastRejectedCheckReason)
        assertEquals(at, desktop.stored.lastAttestationTime)
    }

    @Test
    fun `no log line calls a rejected answer verified, successful or completed`() {
        desktop.enroll()
        ShadowLog.clear()

        check { desktop.quoteFor(it, from = EnrolledDesktop.otherTpm) }

        val lines = ShadowLog.getLogs().filter { it.tag == "AttestationHelper" }.mapNotNull { it.msg }
        assertTrue("the rejection is logged; logged: $lines", lines.any { "rejected" in it })
        assertEquals(
            emptyList<String>(),
            lines.filter { Regex("(?<!not )verified|succe|complete", RegexOption.IGNORE_CASE).containsMatchIn(it) }
        )
    }

    // -------------------------------------------------------------------------
    // The PCR bank of the quote
    // -------------------------------------------------------------------------

    private fun allowing(vararg banks: String) = appliedPolicy(PhonePolicy(allowedPcrBanks = setOf(*banks)))

    /** An enrolled desktop that quotes [bank], with an earlier check. */
    private fun checkedDesktop(bank: String) =
        EnrolledDesktop(PEER, tpm = EnrolledDesktop.tpmQuoting(bank)).apply {
            enroll()
            recordCheck()
        }

    /**
     * [helper]'s check of [desktop] is not verified for the reason [detail]
     * and asks nothing. The earlier check is gone, and the reason is stored.
     */
    private fun assertBankRefused(
        what: String,
        desktop: EnrolledDesktop,
        detail: String,
        helper: AttestationHelper = helper(desktop.paired, desktop.enrolled)
    ) {
        asked.clear()
        assertEquals("$what: an earlier check", EARLIER_CHECK, desktop.stored.lastAttestationTime)

        val result = check(helper) { desktop.quoteFor(it) }

        assertEquals(what, AttestationResult.NotVerified(R.string.desktop_check_quote_rejected, detail), result)
        assertEquals("$what: nothing is asked", 0, asked.size)
        assertNull("$what: the earlier check is gone", desktop.stored.lastAttestationTime)
        assertTrue(what, desktop.stored.hasRejectedCheck)
        assertEquals("$what: the whole reason is stored", detail, desktop.stored.lastRejectedCheckReason)
    }

    /** [helper]'s check of [desktop] asks for a quote over [bank] and records it. */
    private fun assertBankAccepted(
        what: String,
        desktop: EnrolledDesktop,
        bank: String,
        helper: AttestationHelper = helper(desktop.paired, desktop.enrolled)
    ) {
        asked.clear()

        val result = check(helper) { desktop.quoteFor(it) }

        assertTrue("$what: $result", result is AttestationResult.Verified)
        assertEquals(what, bank, asked.single().getString("pcrBank"))
        assertEquals(what, (result as AttestationResult.Verified).verifiedAt, desktop.stored.lastAttestationTime)
    }

    @Test
    fun `without a policy and without the field a quote over each SHA-2 bank is accepted`() {
        listOf(EffectivePolicy.None, appliedPolicy(PhonePolicy())).forEach { inForce ->
            policy = inForce
            listOf("sha256", "sha384", "sha512").forEach { bank ->
                assertBankAccepted("$bank under $inForce", checkedDesktop(bank), bank)
            }
        }
    }

    @Test
    fun `a policy that allows SHA-384 alone refuses a SHA-256 quote and accepts a SHA-384 one`() {
        policy = allowing("sha384")

        assertBankRefused(
            "sha256", checkedDesktop("sha256"), "quote bank sha256 is not allowed by the policy (allowed: sha384)"
        )
        assertBankAccepted("sha384", checkedDesktop("sha384"), "sha384")
    }

    @Test
    fun `the longest reason of a refused bank is stored whole`() {
        policy = allowing("sha256", "sha384")
        val reason = "quote bank sha512 is not allowed by the policy (allowed: sha256, sha384)"

        assertBankRefused("sha512", checkedDesktop("sha512"), reason)

        assertTrue("${reason.length} characters", reason.length <= PairedDeviceData.REJECTED_REASON_LIMIT)
    }

    @Test
    fun `a desktop that quotes the SHA-1 bank is refused under every policy`() {
        listOf(
            EffectivePolicy.None,
            EffectivePolicy.Unreadable,
            appliedPolicy(PhonePolicy()),
            allowing("sha256"),
            allowing("sha384"),
            allowing("sha512"),
            allowing("sha256", "sha384"),
            allowing("sha256", "sha512"),
            allowing("sha384", "sha512"),
            allowing("sha256", "sha384", "sha512")
        ).forEach {
            policy = it
            assertBankRefused("under $it", checkedDesktop("sha1"), "quote bank sha1 is never accepted")
        }
    }

    /** The policy can never name SHA-1, and the check does not rely on that. */
    @Test
    fun `a desktop that quotes the SHA-1 bank is refused even when the allowed banks contain it`() {
        val desktop = checkedDesktop("sha1")

        assertBankRefused(
            "sha1 allowed",
            desktop,
            "quote bank sha1 is never accepted",
            helper(desktop.paired, desktop.enrolled, allowedPcrBanks = { setOf("sha1", "sha256") })
        )
    }

    @Test
    fun `a policy that cannot be read allows no bank`() {
        policy = EffectivePolicy.Unreadable

        listOf("sha256", "sha384", "sha512").forEach { bank ->
            assertBankRefused(
                bank,
                checkedDesktop(bank),
                "quote bank $bank is not allowed: the policy cannot be read, so no bank is"
            )
        }
    }

    @Test
    fun `a policy changed between two checks counts for the second`() {
        val desktop = checkedDesktop("sha256")
        val helper = helper(desktop.paired, desktop.enrolled)
        assertBankAccepted("before the policy", desktop, "sha256", helper)

        policy = allowing("sha384", "sha512")
        desktop.recordCheck()
        assertBankRefused(
            "under the policy",
            desktop,
            "quote bank sha256 is not allowed by the policy (allowed: sha384, sha512)",
            helper
        )

        policy = allowing("sha256")
        assertBankAccepted("under the next policy", desktop, "sha256", helper)
        assertFalse("the rejection is over", desktop.stored.hasRejectedCheck)
    }

    @Test
    fun `a policy read that throws is a failure, asks nothing and changes nothing`() {
        desktop.enroll()
        desktop.recordCheck()
        val before = desktop.stored

        val result = check(helper(allowedPcrBanks = { throw IOException("the policy read broke") }))

        assertEquals(AttestationResult.Failure("the policy read broke"), result)
        assertEquals(0, asked.size)
        assertEquals(before, desktop.stored)
    }

    // -------------------------------------------------------------------------
    // No answer
    // -------------------------------------------------------------------------

    @Test
    fun `no answer, a lost connection and an error answer are failures and change nothing`() {
        desktop.enroll()
        desktop.recordCheck()
        val stored = desktop.stored
        val record = desktop.record
        val failures = mapOf(
            "Request timed out" to ProtocolException("Request timed out: remote.getAttestationQuote"),
            "method not supported" to ProtocolException("Remote error: method not supported", errorCode = -32601),
            "BLE link dropped" to IOException("BLE link dropped"),
            "IOException" to IOException()
        )

        failures.forEach { (reason, thrown) ->
            val result = check { throw thrown }

            assertTrue("$reason: $result", result is AttestationResult.Failure)
            result as AttestationResult.Failure
            assertTrue("$reason: ${result.reason}", result.reason.contains(reason))
            assertEquals(reason, R.string.desktop_check_failed, result.messageRes)
            assertEquals(reason, stored, desktop.stored)
            assertEquals(reason, record, desktop.record)
        }
        assertEquals(failures.size, asked.size)
    }

    @Test
    fun `a cancelled check is passed on, not reported as a failure`() {
        desktop.enroll()

        val thrown = runCatching { check { throw CancellationException("the screen was left") } }.exceptionOrNull()

        assertTrue("thrown: $thrown", thrown is CancellationException)
    }

    @Test
    fun `a cancelled check whose client wraps the cancellation gives no result`() {
        desktop.enroll()
        val results = mutableListOf<AttestationResult>()
        val wrapped = listOf(IOException("send cancelled"), ProtocolException("send cancelled"))

        wrapped.forEach { exception ->
            runBlocking {
                launch {
                    results += helper().checkDesktop(PEER, answering {
                        currentCoroutineContext().cancel()
                        throw exception
                    })
                }.join()
            }
        }

        assertEquals(wrapped.size, asked.size)
        assertEquals(emptyList<AttestationResult>(), results)
    }

    // -------------------------------------------------------------------------
    // A result that outlives its pairing
    // -------------------------------------------------------------------------

    @Test
    fun `a result that arrives after the desktop was unpaired is not recorded`() {
        listOf<(JSONObject) -> JSONObject>(
            { desktop.quoteFor(it) },
            { desktop.quoteFor(it, from = EnrolledDesktop.otherTpm) }
        ).forEach { answer ->
            desktop.pairAgain()
            desktop.enroll()

            val result = check {
                desktop.paired.removeDevice(PEER)
                answer(it)
            }

            assertEquals(notVerified(R.string.desktop_check_enrollment_changed), result)
            assertNull(desktop.paired.getDevice(PEER))
            assertNull(desktop.record.lastVerifiedAt)
        }
    }

    @Test
    fun `a result that arrives after the desktop was paired again leaves the new pairing alone`() {
        listOf<(JSONObject) -> JSONObject>(
            { desktop.quoteFor(it) },
            { desktop.quoteFor(it, from = EnrolledDesktop.otherTpm) }
        ).forEach { answer ->
            desktop.enroll()

            val result = check {
                desktop.pairAgain()
                desktop.enroll()
                desktop.recordCheck()
                answer(it)
            }

            assertEquals(notVerified(R.string.desktop_check_enrollment_changed), result)
            assertEquals("the new pairing's own check", EARLIER_CHECK, desktop.stored.lastAttestationTime)
            assertNull(desktop.record.lastVerifiedAt)
        }
    }

    @Test
    fun `a result under the old key is not recorded once the desktop enrolled again in the same pairing`() {
        val newTpm = EnrolledDesktop.otherTpm
        listOf<(JSONObject) -> JSONObject>(
            { desktop.quoteFor(it) },
            { desktop.quoteFor(it, from = newTpm) }
        ).forEach { answer ->
            desktop.enroll()
            val pairing = desktop.pairing

            val result = check {
                desktop.enroll { record ->
                    record.copy(
                        iakPublicArea = newTpm.iakPublicArea,
                        iakCertificateDER = newTpm.iakCertificate.encoded
                    )
                }
                desktop.recordCheck()
                answer(it)
            }

            assertEquals("the pairing is the same one", pairing, desktop.pairing)
            assertEquals(notVerified(R.string.desktop_check_enrollment_changed), result)
            assertEquals("the new enrollment's own check", EARLIER_CHECK, desktop.stored.lastAttestationTime)
            assertNull(desktop.record.lastVerifiedAt)
        }
    }

    @Test
    fun `a rejection from before a new enrollment with the same key leaves the new check alone`() {
        listOf(EnrolledDesktop.otherTpm, desktop.tpm).forEach { answers ->
            desktop.enroll()
            val pairing = desktop.pairing

            val result = check {
                desktop.enroll { record -> record.copy(iakCertificateDER = desktop.tpm.renewedIakCertificate.encoded) }
                desktop.recordCheck()
                desktop.quoteFor(it, from = answers)
            }

            assertEquals("the pairing is the same one", pairing, desktop.pairing)
            assertEquals(notVerified(R.string.desktop_check_enrollment_changed), result)
            assertEquals("the new enrollment's own check", EARLIER_CHECK, desktop.stored.lastAttestationTime)
        }
    }

    // -------------------------------------------------------------------------
    // Nothing to check the desktop with
    // -------------------------------------------------------------------------

    /** What the phone's own records say before a session is opened. */
    private fun refusal(helper: AttestationHelper = helper()) = runBlocking { helper.refusalFor(PEER) }

    @Test
    fun `an enrolled desktop is not refused before a session`() {
        desktop.enroll()

        assertNull(refusal())
    }

    @Test
    fun `a cancelled look before a session is passed on, not reported as a refusal`() {
        desktop.enroll()
        val cancelled = AttestationHelper(
            { desktop.paired }, { desktop.enrolled }, { throw CancellationException("the screen was left") },
            { error("no quote is asked for here") }
        )

        val thrown = runCatching { refusal(cancelled) }.exceptionOrNull()

        assertTrue("thrown: $thrown", thrown is CancellationException)
    }

    /** The check is [reasonRes], the desktop is asked nothing, and an earlier check stays. */
    private fun assertNotAsked(what: String, reasonRes: Int) {
        desktop.recordCheck()
        val before = desktop.stored

        assertEquals(what, notVerified(reasonRes), check())
        assertEquals("$what: known before a session", notVerified(reasonRes), refusal())

        assertEquals("$what: nothing is asked", 0, asked.size)
        assertEquals("$what: nothing stored changes", before, desktop.stored)
    }

    @Test
    fun `a desktop that is not enrolled in this pairing is asked nothing`() {
        assertNotAsked("no enrolled record", R.string.desktop_check_not_enrolled)

        desktop.enroll()
        desktop.pairAgain()
        assertNotAsked("enrolled in an earlier pairing", R.string.desktop_check_not_enrolled)

        desktop.enroll { it.copy(enrolledInPairing = null) }
        assertNotAsked("no pairing in the record", R.string.desktop_check_not_enrolled)
    }

    @Test
    fun `a desktop enrolled without a stored public area is asked nothing`() {
        desktop.enroll { it.copy(iakPublicArea = null, enrolledInPairing = null) }

        assertNotAsked("no public area", R.string.desktop_check_no_public_area)
    }

    @Test
    fun `a stored key that is not the certified one is not used`() {
        val other = EnrolledDesktop.otherTpm
        mapOf<String, (com.automatethethings.xkey.ca.EnrolledDevice) -> com.automatethethings.xkey.ca.EnrolledDevice>(
            "an area that does not parse" to { it.copy(iakPublicArea = byteArrayOf(1, 2, 3)) },
            "another key's area" to { it.copy(iakPublicArea = other.iakPublicArea) },
            "another key's certificate" to { it.copy(iakCertificateDER = other.iakCertificate.encoded) },
            "no certificate" to { it.copy(iakCertificateDER = null) },
            "a certificate that does not parse" to { it.copy(iakCertificateDER = byteArrayOf(0x30, 1)) }
        ).forEach { (what, change) ->
            desktop.enroll(change)
            assertNotAsked(what, R.string.desktop_check_key_mismatch)
        }
    }

    /** A ceremony that broke off between the phone's two stores, and a record it did not make. */
    @Test
    fun `a desktop whose paired record lacks the ceremony's certificate is asked nothing`() {
        desktop.enroll()
        val record = desktop.record
        desktop.pairAgain()
        desktop.enrolled.enroll(record.copy(enrolledInPairing = desktop.pairing))
        assertNotAsked("no certificate in the paired record", R.string.desktop_check_not_enrolled)

        desktop.enroll { it.copy(trustLevel = "external-ca") }
        assertNotAsked("a certificate with another trust level", R.string.desktop_check_not_enrolled)
    }

    @Test
    fun `a desktop whose paired record holds another certificate than the ceremony's is asked nothing`() {
        desktop.enroll()
        val other = EnrolledDesktop.otherTpm.idevidCertificate.encoded
        desktop.enrolled.enroll(desktop.record.copy(idevidCertificateDER = other))
        assertNotAsked("another certificate", R.string.desktop_check_not_enrolled)

        desktop.enrolled.enroll(desktop.record.copy(idevidCertificateDER = null))
        assertNotAsked("no certificate in the enrolled record", R.string.desktop_check_not_enrolled)
    }

    @Test
    fun `a desktop that is not paired is asked nothing`() {
        desktop.enroll()
        desktop.paired.removeDevice(PEER)

        assertEquals(notVerified(R.string.desktop_check_not_paired), check())
        assertEquals(0, asked.size)
    }

    @Test
    fun `with a server as the certificate authority the check does not run`() {
        desktop.enroll()
        useServer = true

        assertNotAsked("server configured", R.string.desktop_check_server_configured)
    }

    /** The stores and the settings are the ones the app opens. */
    @Test
    fun `a server is the certificate authority also with trusted computing switched off`() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        FakeAndroidKeyStore.install()
        mockkStatic("com.automatethethings.xkey.enterprise.EnterprisePolicyFlowKt")
        every { enterprisePolicyFlow(any()) } returns noEnterprisePolicy()
        val settings = TrustedComputingSettingsRepository(context)
        val earlier = runBlocking { settings.getSettings() }
        val desktop = EnrolledDesktop(
            PEER,
            paired = PairedDeviceRepository(context),
            enrolled = EnrolledDeviceRepository(context)
        )
        try {
            desktop.enroll()
            desktop.recordCheck()
            val before = desktop.stored
            runBlocking {
                settings.updateSettings(
                    earlier.copy(
                        enabled = false,
                        caSource = CertificateAuthoritySource.XKMS,
                        xkmsEndpoint = "https://xkms.example.com"
                    )
                )
            }

            assertEquals(notVerified(R.string.desktop_check_server_configured), check(AttestationHelper(context)))

            assertEquals(0, asked.size)
            assertEquals("the earlier check stays", before, desktop.stored)
        } finally {
            runBlocking { settings.updateSettings(earlier) }
            FakeAndroidKeyStore.clear()
        }
    }

    /** The stores and the policy are the ones the app opens. */
    @Test
    fun `the app's own check takes the allowed banks from the policy in force`() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        FakeAndroidKeyStore.install()
        mockkStatic("com.automatethethings.xkey.enterprise.EnterprisePolicyFlowKt")
        every { enterprisePolicyFlow(any()) } answers { policyOf(policy) }
        val desktop = EnrolledDesktop(
            PEER,
            paired = PairedDeviceRepository(context),
            enrolled = EnrolledDeviceRepository(context)
        )
        try {
            desktop.enroll()
            desktop.recordCheck()
            val helper = AttestationHelper(context)

            policy = allowing("sha384")
            assertBankRefused(
                "SHA-384 alone", desktop, "quote bank sha256 is not allowed by the policy (allowed: sha384)", helper
            )

            policy = EffectivePolicy.None
            assertBankAccepted("no policy", desktop, "sha256", helper)
        } finally {
            FakeAndroidKeyStore.clear()
        }
    }

    /**
     * Runs [test] with the check the app builds, over the policy store the app
     * opens, for a desktop of each SHA-2 bank. Nothing is stubbed.
     */
    private fun withTheAppsOwnCheck(test: (context: Context, desktopOf: (String) -> EnrolledDesktop) -> Unit) {
        val context = ApplicationProvider.getApplicationContext<Context>()
        FakeAndroidKeyStore.install()
        FakeAndroidKeyStore.clear()
        EnterprisePolicyStoreHolder.resetForTest()
        try {
            test(context) { bank ->
                EnrolledDesktop(
                    PEER,
                    tpm = EnrolledDesktop.tpmQuoting(bank),
                    paired = PairedDeviceRepository(context),
                    enrolled = EnrolledDeviceRepository(context)
                ).apply {
                    enroll()
                    recordCheck()
                }
            }
        } finally {
            EnterprisePolicyStoreHolder.resetForTest()
            FakeAndroidKeyStore.clear()
        }
    }

    @Test
    fun `on a phone that never stored a policy the app's own check accepts each SHA-2 bank`() {
        withTheAppsOwnCheck { context, desktopOf ->
            assertEquals(EffectivePolicy.None, runBlocking { enterprisePolicyFlow(context).first() })

            listOf("sha256", "sha384", "sha512").forEach { bank ->
                assertBankAccepted(bank, desktopOf(bank), bank, AttestationHelper(context))
            }
        }
    }

    @Test
    fun `with a stored policy that does not open the app's own check accepts no bank`() {
        withTheAppsOwnCheck { context, desktopOf ->
            val key = PolicyTestSigner.p256()
            val payload = PolicyTestSigner.payload(serial = 1, expires = "2099-01-01T00:00:00Z")
            val applied = runBlocking {
                EnterprisePolicyStoreHolder.get(context).applyPolicy(
                    PolicyTestSigner.sign(payload, key),
                    PolicySourceKind.USER_IMPORT,
                    managedPin = null,
                    managedName = NO_MANAGED_KEY,
                    offeredKey = PolicyTestSigner.spki(key)
                )
            }
            assertTrue("$applied", applied is ApplyResult.Applied)
            assertBankAccepted("the policy opens", desktopOf("sha256"), "sha256", AttestationHelper(context))

            val record = File(context.filesDir, EnterprisePolicyStore.FILE_NAME)
            record.writeBytes(record.readBytes().also { it[it.size - 1] = (it[it.size - 1] + 1).toByte() })
            EnterprisePolicyStoreHolder.resetForTest()

            listOf("sha256", "sha384", "sha512").forEach { bank ->
                assertBankRefused(
                    bank,
                    desktopOf(bank),
                    "quote bank $bank is not allowed: the policy cannot be read, so no bank is",
                    AttestationHelper(context)
                )
            }
        }
    }

    // -------------------------------------------------------------------------
    // The phone's own stores fail
    // -------------------------------------------------------------------------

    @Test
    fun `a store that cannot be read is reported as that, and nothing is asked`() {
        desktop.enroll()
        val broken = IllegalStateException("the store is damaged")
        val helpers = mapOf(
            "paired" to helper(paired = spyk(desktop.paired) {
                every { lookupDevice(any()) } returns DeviceLookup.Unreadable(broken)
            }),
            "enrolled" to helper(enrolled = spyk(desktop.enrolled) {
                every { getDeviceByPublicKey(any()) } throws broken
            }),
            "settings" to AttestationHelper(
                { desktop.paired }, { desktop.enrolled }, { throw broken }, { error("no quote is asked for here") }
            )
        )

        helpers.forEach { (what, helper) ->
            val expected = AttestationResult.Failure("the store is damaged", R.string.desktop_check_store_failed)
            assertEquals(what, expected, check(helper))
            assertEquals("$what: known before a session", expected, refusal(helper))
        }
        assertEquals(0, asked.size)
    }

    @Test
    fun `a damaged paired list is a store error and nothing is asked`() {
        val prefs = InMemorySharedPreferences()
        val desktop = EnrolledDesktop(PEER, paired = PairedDeviceRepository(prefs))
        desktop.enroll()
        prefs.edit().putString("paired_devices", "not json").apply()

        val result = check(helper(desktop.paired, desktop.enrolled))

        assertEquals("$result", R.string.desktop_check_store_failed, (result as? AttestationResult.Failure)?.messageRes)
        assertEquals(0, asked.size)
        assertEquals("the list stays as it was", "not json", prefs.getString("paired_devices", null))
    }

    @Test
    fun `a result that cannot be stored is a store error, not a result about the desktop`() {
        desktop.enroll()
        val paired = spyk(desktop.paired) {
            every { updateDeviceAttestation(any(), any(), any()) } throws IllegalStateException("disk full")
            every { clearDeviceAttestation(any(), any(), any(), any()) } throws IllegalStateException("disk full")
        }

        listOf(desktop.tpm, EnrolledDesktop.otherTpm).forEach { tpm ->
            assertEquals(
                AttestationResult.Failure("disk full", R.string.desktop_check_store_failed),
                check(helper(paired = paired)) { desktop.quoteFor(it, from = tpm) }
            )
        }
    }

    private fun assertStoreFailure(result: AttestationResult) =
        assertEquals("$result", R.string.desktop_check_store_failed, (result as? AttestationResult.Failure)?.messageRes)

    @Test
    fun `a check whose write does not reach disk is a store failure and leaves no fresh check`() {
        val prefs = InMemorySharedPreferences()
        val desktop = EnrolledDesktop(PEER, paired = PairedDeviceRepository(prefs))
        desktop.enroll()
        desktop.recordCheck()
        val before = desktop.stored
        prefs.commitsReachDisk = false

        assertStoreFailure(check(helper(desktop.paired, desktop.enrolled)))

        assertEquals("the earlier check stands", before, desktop.stored)
        assertNull(desktop.record.lastVerifiedAt)
    }

    /** The check is refuted, so this process does not go on with it. */
    @Test
    fun `a rejection whose write does not reach disk is a store failure`() {
        val prefs = InMemorySharedPreferences()
        val desktop = EnrolledDesktop(PEER, paired = PairedDeviceRepository(prefs))
        desktop.enroll()
        desktop.recordCheck()
        prefs.commitsReachDisk = false

        assertStoreFailure(
            check(helper(desktop.paired, desktop.enrolled)) { desktop.quoteFor(it, from = EnrolledDesktop.otherTpm) }
        )

        assertNull("no check is left", desktop.stored.lastAttestationTime)
    }

    // -------------------------------------------------------------------------
    // The session this phone opened
    // -------------------------------------------------------------------------

    private val sent = mutableListOf<JSONObject>()

    /** A phone-opened session whose desktop answers each request with [reply]. */
    private fun openedClient(reply: (JSONObject) -> String) = mockk<BleClient> {
        coEvery { sendRequest(any()) } answers {
            val request = JSONObject(String(firstArg<ByteArray>(), Charsets.UTF_8))
            sent += request
            reply(request).toByteArray()
        }
    }

    private fun checkOver(client: BleClient): AttestationResult =
        runBlocking { helper().checkDesktop(PEER, AttestationHelper.requesterFor(client)) }

    @Test
    fun `on a session the phone opened the request carries an id and its quote is recorded`() {
        desktop.enroll()
        val client = openedClient { request ->
            JSONObject().put("jsonrpc", "2.0").put("id", request.get("id"))
                .put("result", desktop.quoteFor(request.getJSONObject("params"))).toString()
        }

        val result = checkOver(client)

        assertTrue("result: $result", result is AttestationResult.Verified)
        assertEquals((result as AttestationResult.Verified).verifiedAt, desktop.stored.lastAttestationTime)
        val request = sent.single()
        assertEquals("remote.getAttestationQuote", request.getString("method"))
        assertTrue("the request carries an id", request.has("id"))
    }

    @Test
    fun `an error answer on a session the phone opened is a failure with its message`() {
        desktop.enroll()
        desktop.recordCheck()
        mapOf(
            """{"error":{"code":-32601,"message":"method not supported"}}""" to "method not supported",
            """{"error":{"code":-32000}}""" to "Unknown error",
            """{"error":"refused"}""" to "Unknown error"
        ).forEach { (reply, reason) ->
            val result = checkOver(openedClient { reply })

            assertTrue("$reply: $result", result is AttestationResult.Failure)
            assertTrue("$reply: $result", (result as AttestationResult.Failure).reason.contains(reason))
            assertEquals(reply, EARLIER_CHECK, desktop.stored.lastAttestationTime)
        }
    }

    @Test
    fun `an answer without a readable result on a session the phone opened is not verified`() {
        desktop.enroll()
        listOf("""{"jsonrpc":"2.0","id":1}""", "not json at all", """{"result":"tpm2"}""").forEach { reply ->
            desktop.recordCheck()

            val result = checkOver(openedClient { reply })

            assertEquals(reply, R.string.desktop_check_quote_rejected, (result as AttestationResult.NotVerified).reasonRes)
            assertNull(reply, desktop.stored.lastAttestationTime)
        }
    }

    @Test
    fun `a dropped link on a session the phone opened is a failure`() {
        desktop.enroll()
        val client = mockk<BleClient> { coEvery { sendRequest(any()) } throws IOException("BLE link dropped") }

        assertEquals(AttestationResult.Failure("BLE link dropped"), checkOver(client))
    }
}
