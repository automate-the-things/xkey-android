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
package com.automatethethings.xkey.ui

import android.app.Application
import android.content.Context
import android.content.Intent
import android.graphics.Rect
import android.os.Looper
import android.view.View
import android.view.ViewGroup
import android.widget.Spinner
import android.widget.TextView
import androidx.recyclerview.widget.RecyclerView
import androidx.test.core.app.ActivityScenario
import androidx.test.core.app.ApplicationProvider
import com.automatethethings.xkey.R
import com.automatethethings.xkey.audit.AuditLogger
import com.automatethethings.xkey.ble.BleClient
import com.automatethethings.xkey.ble.EnrolledDesktop
import com.automatethethings.xkey.ble.NoiseSession
import com.automatethethings.xkey.ble.XKeyGattService
import com.automatethethings.xkey.ca.EnrolledDeviceRepository
import com.automatethethings.xkey.enterprise.enterprisePolicyFlow
import com.automatethethings.xkey.enterprise.noEnterprisePolicy
import com.automatethethings.xkey.protocol.AttestationHelper
import com.automatethethings.xkey.settings.CertificateAuthoritySource
import com.automatethethings.xkey.settings.DeviceLookup
import com.automatethethings.xkey.settings.PairedDeviceRepository
import com.automatethethings.xkey.settings.TrustedComputingPolicy
import com.automatethethings.xkey.settings.TrustedComputingSettingsRepository
import com.automatethethings.xkey.storage.XKeyDatabase
import com.automatethethings.xkey.testing.MainLooperWait
import com.automatethethings.xkey.testing.ReleaseMocks
import com.google.android.material.snackbar.Snackbar
import io.mockk.coEvery
import io.mockk.coVerify
import io.mockk.every
import io.mockk.just
import io.mockk.mockk
import io.mockk.mockkConstructor
import io.mockk.mockkObject
import io.mockk.mockkStatic
import io.mockk.runs
import io.mockk.verify
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.runBlocking
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import org.robolectric.shadows.ShadowDialog
import java.lang.ref.WeakReference
import java.text.DateFormat
import java.util.Date
import java.util.concurrent.atomic.AtomicInteger

/**
 * The detail screen and the paired list say "Verified by this phone" only for
 * a desktop whose enrollment ceremony this phone completed and whose
 * certificate is in date, and never say that a desktop is attested. The
 * re-attest button shows a check as verified only for a quote that verifies.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36], application = Application::class, qualifiers = "w411dp-h1600dp")
class DesktopTrustScreensTest {

    private companion object {
        const val DEVICE_KEY = "c0ffee00c0ffee00c0ffee00c0ffee00c0ffee00c0ffee00c0ffee00c0ffee00"
        const val DEVICE_NAME = "desk"
        const val SUBJECT = "CN=desk"
        const val OTHER_LEVEL = "external-ca"
        const val DAY_MS = 86_400_000L
    }

    @get:Rule
    val releaseMocks = ReleaseMocks()

    private val context = ApplicationProvider.getApplicationContext<Context>()
    private lateinit var paired: PairedDeviceRepository

    private val verified = context.getString(R.string.desktop_trust_verified_by_this_phone)
    private val verifiedAt = context.getString(R.string.desktop_check_verified, "")
    private val rejected = context.getString(R.string.desktop_check_quote_rejected, "")
    private val notEnrolled = context.getString(R.string.desktop_check_not_enrolled)
    private val noPublicArea = context.getString(R.string.desktop_check_no_public_area)
    private val serverConfigured = context.getString(R.string.desktop_check_server_configured)
    private val failed = context.getString(R.string.desktop_check_failed, "")
    private val freshCheck = context.getString(R.string.device_fresh_check_every_operation)

    @Before
    fun setUp() {
        // The SnackbarManager outlives each test: forget a Snackbar an earlier
        // one left behind, or the outcome would queue behind it, unseen.
        DesktopKeysTestService.resetSnackbars()
        FakeAndroidKeyStore.install()
        mockkObject(AuditLogger)
        every { AuditLogger.logDeviceUnpaired(any(), any()) } just runs
        paired = PairedDeviceRepository(context)
        paired.addDevice(publicKeyHex = DEVICE_KEY, deviceName = DEVICE_NAME)
    }

    @After
    fun tearDown() {
        paired.removeDevice(DEVICE_KEY)
        XKeyDatabase.closeAndClear()
        FakeAndroidKeyStore.clear()
    }

    private fun storeCertificate(
        trustLevel: String = TrustedComputingPolicy.ONBOARDED_TRUST_LEVEL,
        notAfter: Long = System.currentTimeMillis() + DAY_MS,
        quoteVerifiedAt: Long? = null
    ) = paired.updateDeviceIDevID(
        publicKeyHex = DEVICE_KEY,
        certificateDER = byteArrayOf(0x30, 0x00),
        certificateChain = null,
        trustLevel = trustLevel,
        subjectDN = SUBJECT,
        notAfter = notAfter,
        quoteVerifiedAt = quoteVerifiedAt
    )

    private fun storeCheck() = assertTrue(
        paired.updateDeviceAttestation(DEVICE_KEY, pairing = paired.pairingGeneration(DEVICE_KEY)!!)
    )

    private fun views(root: View): Sequence<View> = sequence {
        yield(root)
        if (root is ViewGroup) for (i in 0 until root.childCount) yieldAll(views(root.getChildAt(i)))
    }

    private fun shownLabels(root: View): List<TextView> =
        views(root).filterIsInstance<TextView>().filter { it.isShown }.toList()

    private fun List<TextView>.texts(): List<String> = map { it.text.toString() }

    /** No shown text says the desktop is attested. Names of settings and actions may use the word. */
    private fun assertNothingSaysAttested(texts: List<String>) = assertFalse(
        "no text says the desktop is attested; shown: $texts",
        texts.any { Regex("\\battested\\b|full-attestation", RegexOption.IGNORE_CASE).containsMatchIn(it) }
    )

    /** Opens the detail screen and runs [block] on it once it shows the loaded desktop. */
    private fun onLoadedDetail(block: (DeviceDetailActivity) -> Unit) {
        val intent = Intent(context, DeviceDetailActivity::class.java)
            .putExtra(DeviceDetailActivity.EXTRA_PUBLIC_KEY_HEX, DEVICE_KEY)
        ActivityScenario.launch<DeviceDetailActivity>(intent).use { scenario ->
            scenario.onActivity { activity ->
                val root = activity.window.decorView
                if (!MainLooperWait.holds { DEVICE_NAME in shownLabels(root).texts() }) {
                    fail("the desktop is not shown; shown: ${shownLabels(root).texts()}")
                }
                block(activity)
            }
        }
    }

    private fun onDetail(block: (List<String>) -> Unit) = onLoadedDetail { activity ->
        val texts = shownLabels(activity.window.decorView).texts()
        assertNothingSaysAttested(texts)
        block(texts)
    }

    private fun onList(block: (RecyclerView) -> Unit) {
        ActivityScenario.launch(PairedDevicesActivity::class.java).use { scenario ->
            scenario.onActivity { activity ->
                val root = activity.window.decorView
                val list = views(root).filterIsInstance<RecyclerView>().single()
                if (!MainLooperWait.holds { DEVICE_NAME in shownLabels(list).texts() && !list.isLayoutRequested }) {
                    fail("the desktop is not listed; shown: ${shownLabels(root).texts()}")
                }
                assertNothingSaysAttested(shownLabels(root).texts())
                block(list)
            }
        }
    }

    private fun storedDevice() = (paired.lookupDevice(DEVICE_KEY) as DeviceLookup.Paired).device

    private fun Spinner.entries(): List<String> = (0 until adapter.count).map { adapter.getItem(it).toString() }

    /** Opens the detail screen and hands [block] its accepted-age control. */
    private fun onAcceptedAge(block: (Spinner) -> Unit) {
        val intent = Intent(context, DeviceDetailActivity::class.java)
            .putExtra(DeviceDetailActivity.EXTRA_PUBLIC_KEY_HEX, DEVICE_KEY)
        ActivityScenario.launch<DeviceDetailActivity>(intent).use { scenario ->
            shadowOf(Looper.getMainLooper()).idle()
            scenario.onActivity { activity ->
                block(views(activity.window.decorView).filterIsInstance<Spinner>().single())
            }
        }
    }

    private fun Spinner.choose(entry: String) {
        setSelection(entries().indexOf(entry).also { assertTrue("$entry is offered", it >= 0) })
        shadowOf(Looper.getMainLooper()).idle()
    }

    @Test
    fun `the accepted age offers a fresh check at every operation as its last entry`() = onAcceptedAge { control ->
        assertEquals(freshCheck, control.entries().last())
        assertEquals(1, control.entries().count { it == freshCheck })
        assertEquals("the stored five minutes are selected", 0, control.selectedItemPosition)
    }

    @Test
    fun `choosing the fresh check stores it and leaves the other settings`() {
        paired.updateDeviceSettings(DEVICE_KEY, true, false, 30)
        val before = storedDevice()

        onAcceptedAge { it.choose(freshCheck) }

        assertEquals(before.copy(freshCheckForEveryOperation = true), storedDevice())
    }

    @Test
    fun `choosing the fresh check keeps minutes that are no preset`() {
        paired.updateDeviceSettings(DEVICE_KEY, true, true, 45)

        onAcceptedAge { it.choose(freshCheck) }

        assertEquals(45, storedDevice().attestationGracePeriodMinutes)
        assertTrue(storedDevice().freshCheckForEveryOperation)
        onAcceptedAge { control ->
            assertEquals(freshCheck, control.selectedItem)
            assertTrue(context.getString(R.string.device_grace_period_other, 45) in control.entries())
        }
    }

    @Test
    fun `choosing minutes ends the fresh check`() {
        paired.updateDeviceSettings(DEVICE_KEY, true, true, 30, freshCheckForEveryOperation = true)

        onAcceptedAge { control ->
            assertEquals("the stored choice is shown", freshCheck, control.selectedItem)
            control.choose("30 minutes")
        }

        assertFalse(storedDevice().freshCheckForEveryOperation)
        assertEquals(30, storedDevice().attestationGracePeriodMinutes)
    }

    @Test
    fun `with the fresh check stored an open screen offers the minutes stored now`() {
        fun other(minutes: Int) = context.getString(R.string.device_grace_period_other, minutes)
        paired.updateDeviceSettings(DEVICE_KEY, true, true, 45, freshCheckForEveryOperation = true)

        onAcceptedAge { control ->
            assertTrue("shown: ${control.entries()}", other(45) in control.entries())

            paired.updateDeviceSettings(DEVICE_KEY, true, true, 20, freshCheckForEveryOperation = true)
            val stored = storedDevice()
            val changes = PairedDeviceRepository.storeChanges.value

            val offered = MainLooperWait.holds { other(20) in control.entries() }
            assertTrue("the stored minutes are offered; shown: ${control.entries()}", offered)
            assertFalse("shown: ${control.entries()}", other(45) in control.entries())
            assertEquals("the fresh check stays selected", freshCheck, control.selectedItem)
            shadowOf(Looper.getMainLooper()).idle()
            assertEquals("the screen writes nothing", changes, PairedDeviceRepository.storeChanges.value)
            assertEquals(stored, storedDevice())
        }
    }

    @Test
    fun `the detail screen says a desktop is verified by this phone`() {
        storeCertificate()

        onDetail { texts ->
            assertEquals("the badge and the trust level row; shown: $texts", 2, texts.count { it == verified })
            assertTrue("shown: $texts", SUBJECT in texts)
        }
    }

    @Test
    fun `the detail screen says a certificate this phone issued has expired`() {
        storeCertificate(notAfter = System.currentTimeMillis() - DAY_MS)

        onDetail { texts ->
            assertFalse("shown: $texts", verified in texts)
            assertTrue("the badge; shown: $texts", context.getString(R.string.device_idevid_expired) in texts)
            assertTrue(
                "the trust level row; shown: $texts",
                context.getString(R.string.desktop_trust_certificate_expired) in texts
            )
            assertTrue("shown: $texts", SUBJECT in texts)
        }
    }

    @Test
    fun `the detail screen does not verify a certificate with another trust level`() {
        storeCertificate(trustLevel = OTHER_LEVEL)

        onDetail { texts ->
            assertFalse("shown: $texts", verified in texts)
            assertTrue("the badge; shown: $texts", context.getString(R.string.device_idevid_not_verified) in texts)
            assertTrue("the stored value; shown: $texts", OTHER_LEVEL.uppercase() in texts)
            assertTrue("the certificate rows stay; shown: $texts", SUBJECT in texts)
        }
    }

    @Test
    fun `the detail screen does not take a recent check for the ceremony`() {
        storeCheck()

        onDetail { texts ->
            assertFalse("shown: $texts", verified in texts)
            assertTrue("shown: $texts", context.getString(R.string.device_idevid_not_verified) in texts)
            assertTrue("shown: $texts", context.getString(R.string.device_attest_status_current) in texts)
            assertTrue("shown: $texts", "Last Checked" in texts)
        }
    }

    @Test
    fun `the detail screen dates the check a completed ceremony made and names no boot state`() {
        storeCertificate(quoteVerifiedAt = System.currentTimeMillis())

        onDetail { texts ->
            assertTrue("shown: $texts", context.getString(R.string.device_attest_status_current) in texts)
            assertTrue("shown: $texts", "Last Checked" in texts)
            assertTrue("shown: $texts", texts.none { it.contains("boot", ignoreCase = true) })
        }
    }

    // --- Re-attest: the three outcomes ---------------------------------------

    /** Presses the re-attest button and returns what the screen says then. */
    private fun textsAfterReattest(service: XKeyGattService?): List<String> {
        var texts = emptyList<String>()
        onLoadedDetail { activity ->
            DeviceDetailActivity::class.java.getDeclaredField("gattService")
                .apply { isAccessible = true }
                .set(activity, service)
            val root = activity.window.decorView
            views(root).filterIsInstance<TextView>()
                .single { it.text.toString() == context.getString(R.string.device_reattest_button) }
                .performClick()
            // The trust level row can show an earlier rejection already.
            val told = MainLooperWait.holds {
                views(root).filterIsInstance<TextView>().any {
                    it.id == com.google.android.material.R.id.snackbar_text && isOutcome(it.text.toString())
                }
            }
            texts = shownLabels(root).texts()
            assertTrue("the outcome is shown; shown: $texts", told)
        }
        return texts
    }

    private fun isOutcome(text: String) =
        text in setOf(notEnrolled, noPublicArea, serverConfigured) ||
            listOf(verifiedAt, rejected, failed).any { text.startsWith(it) }

    /**
     * The one outcome on the screen, which nothing beside it calls verified,
     * successful or completed. The trust level row repeats a rejection.
     *
     * @param ceremony the text of a completed ceremony, for an outcome that
     *   leaves the desktop's enrollment as it was
     */
    private fun outcomeWithoutSuccess(texts: List<String>, ceremony: String? = null): String {
        val outcome = texts.filter(::isOutcome).distinct().single()
        val notVerified = setOfNotNull(outcome, context.getString(R.string.device_idevid_not_verified), ceremony)
        assertTrue(
            "nothing says verified, successful or completed; shown: $texts",
            texts.filterNot { it in notVerified }
                .none { Regex("\\bverified|succe|completed", RegexOption.IGNORE_CASE).containsMatchIn(it) }
        )
        assertFalse("shown: $texts", outcome.startsWith(verifiedAt))
        return outcome
    }

    private fun serviceAnswering(result: AttestationHelper.AttestationResult) = mockk<XKeyGattService>(relaxed = true) {
        every { getConnectedDevicePublicKeyHex() } returns DEVICE_KEY
        coEvery { requestDeviceAttestation(DEVICE_KEY) } returns result
    }

    @Test
    fun `a connected desktop that was verified is shown with the time of the check`() {
        enrolledDesktop()
        val at = 1_700_000_000_000L

        val texts = textsAfterReattest(serviceAnswering(AttestationHelper.AttestationResult.Verified(at)))

        val time = DateFormat.getDateTimeInstance(DateFormat.MEDIUM, DateFormat.SHORT).format(Date(at))
        assertTrue("shown: $texts", "$verifiedAt$time" in texts)
    }

    @Test
    fun `a connected desktop whose quote is rejected is shown as not verified with the reason`() {
        enrolledDesktop()
        val result = AttestationHelper.AttestationResult.NotVerified(
            R.string.desktop_check_quote_rejected, "quote omits PCRs [4]"
        )

        assertEquals(
            "${rejected}quote omits PCRs [4]",
            outcomeWithoutSuccess(textsAfterReattest(serviceAnswering(result)), ceremony = verified)
        )
    }

    @Test
    fun `a connected desktop that failed to answer is shown as a check that could not be made`() {
        enrolledDesktop()
        val result = AttestationHelper.AttestationResult.Failure("method not supported")

        assertEquals(
            "${failed}method not supported",
            outcomeWithoutSuccess(textsAfterReattest(serviceAnswering(result)), ceremony = verified)
        )
    }

    /** Asks for garbage collections until one has cleared a weak reference, 20 times at most. */
    private fun collectGarbage() {
        val collected = WeakReference(Any())
        repeat(20) {
            System.gc()
            if (collected.get() == null) return
            Thread.sleep(50)
        }
        fail("no garbage collection cleared a weak reference")
    }

    /** The SnackbarManager holds a waiting Snackbar only weakly. */
    @Test
    fun `an outcome that waits behind another message is shown after a garbage collection`() {
        onLoadedDetail { activity ->
            val root = activity.window.decorView
            val inProgress = Snackbar.make(
                activity.findViewById(android.R.id.content),
                R.string.device_reattest_in_progress,
                Snackbar.LENGTH_INDEFINITE
            )
            inProgress.show()
            assertTrue("a message is on the screen", MainLooperWait.holds { inProgress.view.isShown })

            inProgress.dismiss()
            activity.showDesktopCheckResult(AttestationHelper.AttestationResult.Failure("no answer"))
            assertTrue("the outcome waits behind the message", inProgress.isShown)
            // Work posted while the outcome was built still reaches it; one
            // looper step at a time gets past that, before the message is gone.
            var steps = 0
            while (inProgress.isShown && steps++ < 100) {
                collectGarbage()
                shadowOf(Looper.getMainLooper()).runOneTask()
            }
            assertFalse("the message has left the screen", inProgress.isShown)

            val told = MainLooperWait.holds { "${failed}no answer" in shownLabels(root).texts() }
            assertTrue("the outcome is shown; shown: ${shownLabels(root).texts()}", told)
        }
    }

    /** A result that comes back while the screen is closing. */
    @Test
    fun `a screen that is closing or closed shows no outcome`() {
        val result = AttestationHelper.AttestationResult.Verified(1_700_000_000_000L)
        lateinit var screen: DeviceDetailActivity
        onLoadedDetail { activity ->
            screen = activity
            activity.finish()
            activity.showDesktopCheckResult(result)
            shadowOf(Looper.getMainLooper()).idle()
            val texts = shownLabels(activity.window.decorView).texts()
            assertTrue("shown: $texts", texts.none(::isOutcome))
        }

        assertTrue(screen.isDestroyed)
        screen.showDesktopCheckResult(result)
    }

    /** The desktop as a ceremony with this phone left it, in the stores the screen reads. */
    private fun enrolledDesktop() = EnrolledDesktop(
        DEVICE_KEY, paired = paired, enrolled = EnrolledDeviceRepository(context)
    ).apply { enroll() }

    private fun jsonResult(result: JSONObject) = JSONObject().put("result", result).toString().toByteArray()

    /** The phone opens the session itself and the desktop answers with [reply]. */
    private fun openedSession(reply: (JSONObject) -> ByteArray) {
        paired.updateDeviceBleAddress(DEVICE_KEY, "00:11:22:33:44:55")
        mockkObject(NoiseSession.Companion)
        coEvery { NoiseSession.getStoredStaticKeyPair(any()) } returns mockk {
            every { privateKey } returns ByteArray(32) { 1 }
        }
        mockkConstructor(BleClient::class)
        coEvery { anyConstructed<BleClient>().connect(any(), any(), any()) } returns true
        coEvery { anyConstructed<BleClient>().sendRequest(any()) } answers {
            reply(JSONObject(String(firstArg<ByteArray>(), Charsets.UTF_8)))
        }
        every { anyConstructed<BleClient>().disconnect() } just runs
    }

    @Test
    fun `a desktop the phone dialled whose quote verifies is recorded and shown as verified`() {
        val desktop = enrolledDesktop()
        openedSession { request -> jsonResult(desktop.quoteFor(request.getJSONObject("params"))) }

        val texts = textsAfterReattest(service = null)

        val at = requireNotNull(desktop.stored.lastAttestationTime) { "nothing recorded; shown: $texts" }
        val time = DateFormat.getDateTimeInstance(DateFormat.MEDIUM, DateFormat.SHORT).format(Date(at))
        assertTrue("shown: $texts", "$verifiedAt$time" in texts)
        assertTrue("the status follows; shown: $texts", context.getString(R.string.device_attest_status_current) in texts)
        verify(exactly = 1) { anyConstructed<BleClient>().disconnect() }
    }

    /** The desktop repeats the nonce and praises itself. */
    @Test
    fun `a desktop the phone dialled that only answered is shown as not verified and loses its check`() {
        val desktop = enrolledDesktop()
        storeCheck()
        openedSession { request ->
            val nonce = request.getJSONObject("params").getString("nonce")
            jsonResult(
                JSONObject().put("nonce", nonce).put("format", "tpm2").put("securityLevel", "tpm")
                    .put("bootStateVerified", true).put("bootHashHex", "deadbeef")
            )
        }

        val texts = textsAfterReattest(service = null)

        val outcome = outcomeWithoutSuccess(texts)
        assertTrue("shown: $texts", outcome.startsWith(rejected))
        assertFalse("shown: $texts", context.getString(R.string.device_attest_status_current) in texts)
        assertNull(desktop.stored.lastAttestationTime)
        verify(exactly = 1) { anyConstructed<BleClient>().disconnect() }
    }

    /** The phone's own stores are all a new screen has, also after the app was closed. */
    @Test
    fun `a rejected check is still shown when the screens are opened again, until a check verifies`() {
        val desktop = enrolledDesktop()
        var from = EnrolledDesktop.otherTpm
        openedSession { request -> jsonResult(desktop.quoteFor(request.getJSONObject("params"), from = from)) }
        val outcome = outcomeWithoutSuccess(textsAfterReattest(service = null))
        assertTrue(outcome, outcome.startsWith(rejected) && outcome.length > rejected.length)

        onDetail { texts ->
            assertEquals(outcome, outcomeWithoutSuccess(texts))
            assertTrue("the badge; shown: $texts", context.getString(R.string.device_idevid_not_verified) in texts)
            assertTrue("the certificate rows stay; shown: $texts", texts.any { it.startsWith("CN=") })
        }
        onList { list -> assertNotVerified(list) }

        from = desktop.tpm
        textsAfterReattest(service = null)

        onDetail { texts ->
            assertEquals("the badge and the trust level row; shown: $texts", 2, texts.count { it == verified })
            assertTrue("shown: $texts", texts.none(::isOutcome))
        }
    }

    @Test
    fun `a desktop that never enrolled is told to enroll again and is asked nothing`() {
        openedSession { error("not reached") }
        val before = paired.getDevice(DEVICE_KEY)

        assertEquals(notEnrolled, outcomeWithoutSuccess(textsAfterReattest(service = null)))

        coVerify(exactly = 0) { anyConstructed<BleClient>().connect(any(), any(), any()) }
        coVerify(exactly = 0) { anyConstructed<BleClient>().sendRequest(any()) }
        assertEquals(before, paired.getDevice(DEVICE_KEY))
    }

    // --- Re-attest: what the phone's own records refuse needs no session -------

    /** The reason is shown with no service, no address and no instructions for a session. */
    private fun assertRefusedWithoutSession(reason: String, ceremony: String? = null) {
        ShadowDialog.reset()

        val texts = textsAfterReattest(service = null)

        assertEquals(reason, outcomeWithoutSuccess(texts, ceremony))
        assertNull("no instructions are shown", ShadowDialog.getLatestDialog())
    }

    @Test
    fun `a desktop that never enrolled is refused without a session`() {
        assertRefusedWithoutSession(notEnrolled)
    }

    @Test
    fun `a desktop whose record has no public area is refused without a session`() {
        EnrolledDesktop(DEVICE_KEY, paired = paired, enrolled = EnrolledDeviceRepository(context))
            .enroll { it.copy(iakPublicArea = null) }

        assertRefusedWithoutSession(noPublicArea, ceremony = verified)
    }

    @Test
    fun `a desktop a configured server answers for is refused without a session`() {
        enrolledDesktop()
        mockkStatic("com.automatethethings.xkey.enterprise.EnterprisePolicyFlowKt")
        every { enterprisePolicyFlow(any()) } returns noEnterprisePolicy()
        val settings = TrustedComputingSettingsRepository(context)
        val earlier = runBlocking { settings.getSettings() }
        try {
            runBlocking {
                settings.updateSettings(
                    earlier.copy(
                        enabled = false,
                        caSource = CertificateAuthoritySource.XKMS,
                        xkmsEndpoint = "https://xkms.example.com"
                    )
                )
            }

            assertRefusedWithoutSession(serverConfigured, ceremony = verified)
        } finally {
            runBlocking { settings.updateSettings(earlier) }
        }
    }

    /** The connected desktop is not asked either; the service is only looked at. */
    @Test
    fun `a connected desktop that never enrolled is refused without a request`() {
        val service = serviceAnswering(AttestationHelper.AttestationResult.Failure("not reached"))

        assertEquals(notEnrolled, outcomeWithoutSuccess(textsAfterReattest(service)))

        coVerify(exactly = 0) { service.requestDeviceAttestation(any()) }
    }

    @Test
    fun `an enrolled desktop with no way to reach it gets the instructions`() {
        enrolledDesktop()
        ShadowDialog.reset()
        val intent = Intent(context, DeviceDetailActivity::class.java)
            .putExtra(DeviceDetailActivity.EXTRA_PUBLIC_KEY_HEX, DEVICE_KEY)

        ActivityScenario.launch<DeviceDetailActivity>(intent).use { scenario ->
            shadowOf(Looper.getMainLooper()).idle()
            scenario.onActivity { activity ->
                val root = activity.window.decorView
                views(root).filterIsInstance<TextView>()
                    .single { it.text.toString() == context.getString(R.string.device_reattest_button) }
                    .performClick()

                assertTrue(
                    "the instructions are shown; shown: ${shownLabels(root).texts()}",
                    MainLooperWait.holds { ShadowDialog.getLatestDialog()?.isShowing == true }
                )
                val told = views(ShadowDialog.getLatestDialog().window!!.decorView)
                    .filterIsInstance<TextView>().map { it.text.toString() }.toList()
                assertTrue("told: $told", context.getString(R.string.device_reattest_title) in told)
                assertTrue("told: $told", context.getString(R.string.device_reattest_service_unavailable) in told)
                val texts = shownLabels(root).texts()
                assertTrue("shown: $texts", texts.none(::isOutcome))
            }
        }
    }

    @Test
    fun `leaving the screen during a dialled check closes the session and stores nothing`() {
        enrolledDesktop()
        openedSession { error("not reached") }
        val asked = CompletableDeferred<Unit>()
        coEvery { anyConstructed<BleClient>().sendRequest(any()) } coAnswers {
            asked.complete(Unit)
            awaitCancellation()
        }
        val before = paired.getDevice(DEVICE_KEY)

        onLoadedDetail { activity ->
            views(activity.window.decorView).filterIsInstance<TextView>()
                .single { it.text.toString() == context.getString(R.string.device_reattest_button) }
                .performClick()
            assertTrue("the desktop is asked", MainLooperWait.holds { asked.isCompleted })
        }
        shadowOf(Looper.getMainLooper()).idle()

        verify(exactly = 1) { anyConstructed<BleClient>().disconnect() }
        assertEquals(before, paired.getDevice(DEVICE_KEY))
    }

    // --- Re-attest: one press at a time ----------------------------------------

    /**
     * Presses the button twice while the phone's records are looked at and once
     * more while the desktop is waited for, lets the desktop answer with
     * [answer], and presses once more after the outcome.
     *
     * @param started how many checks were started so far
     */
    private fun assertOneCheckAtATime(service: XKeyGattService?, started: AtomicInteger, answer: () -> Unit) {
        onLoadedDetail { activity ->
            DeviceDetailActivity::class.java.getDeclaredField("gattService")
                .apply { isAccessible = true }
                .set(activity, service)
            val root = activity.window.decorView
            val button = views(root).filterIsInstance<TextView>()
                .single { it.text.toString() == context.getString(R.string.device_reattest_button) }

            button.performClick()
            button.performClick()
            MainLooperWait.until("the desktop is asked") { started.get() > 0 }
            button.performClick()
            shadowOf(Looper.getMainLooper()).idle()
            assertTrue("the button stays enabled", button.isEnabled)
            assertEquals("one check while the desktop is waited for", 1, started.get())

            answer()
            MainLooperWait.until("the outcome is shown") {
                views(root).filterIsInstance<TextView>().any {
                    it.id == com.google.android.material.R.id.snackbar_text && isOutcome(it.text.toString())
                }
            }
            assertEquals("one check for the three presses", 1, started.get())

            button.performClick()
            MainLooperWait.until("a press after the outcome starts a check") { started.get() > 1 }
            shadowOf(Looper.getMainLooper()).idle()
            assertEquals("one check for the last press", 2, started.get())
        }
    }

    @Test
    fun `a second press while a connected desktop is checked starts nothing`() {
        enrolledDesktop()
        val started = AtomicInteger()
        val result = CompletableDeferred<AttestationHelper.AttestationResult>()
        val service = mockk<XKeyGattService>(relaxed = true) {
            every { getConnectedDevicePublicKeyHex() } returns DEVICE_KEY
            coEvery { requestDeviceAttestation(DEVICE_KEY) } coAnswers {
                started.incrementAndGet()
                result.await()
            }
        }

        assertOneCheckAtATime(service, started) {
            result.complete(AttestationHelper.AttestationResult.Failure("no answer"))
        }
    }

    @Test
    fun `a second press while the phone dials the desktop opens no second session`() {
        val desktop = enrolledDesktop()
        openedSession { request -> jsonResult(desktop.quoteFor(request.getJSONObject("params"))) }
        val started = AtomicInteger()
        val connected = CompletableDeferred<Boolean>()
        coEvery { anyConstructed<BleClient>().connect(any(), any(), any()) } coAnswers {
            started.incrementAndGet()
            connected.await()
        }

        assertOneCheckAtATime(service = null, started) { connected.complete(true) }
    }

    @Test
    fun `the paired list says a desktop is verified by this phone`() {
        storeCertificate()

        onList { list ->
            val texts = shownLabels(list).texts()
            assertEquals("shown: $texts", 1, texts.count { it == verified })
        }
    }

    @Test
    fun `the paired list does not verify an expired certificate`() {
        storeCertificate(notAfter = System.currentTimeMillis() - DAY_MS)

        onList { list -> assertNotVerified(list) }
    }

    @Test
    fun `the paired list does not verify a certificate with another trust level`() {
        storeCertificate(trustLevel = OTHER_LEVEL)

        onList { list -> assertNotVerified(list) }
    }

    @Test
    fun `the paired list calls a recent check current, not verified`() {
        storeCheck()

        onList { list ->
            assertNotVerified(list)
            val texts = shownLabels(list).texts()
            assertTrue("shown: $texts", context.getString(R.string.paired_devices_check_current) in texts)
        }
    }

    private fun assertNotVerified(list: RecyclerView) {
        val texts = shownLabels(list).texts()
        assertTrue(
            "nothing says verified or trusted; shown: $texts",
            texts.none { it.contains("verified", ignoreCase = true) || it.contains("trusted", ignoreCase = true) }
        )
    }

    /** At a narrow width and the largest font, both badges show their whole text inside the row. */
    @Test
    @Config(qualifiers = "w320dp-h1600dp")
    fun `both badges of a row stay whole on a narrow screen with a large font`() {
        RuntimeEnvironment.setFontScale(2f)
        storeCertificate()
        storeCheck()

        onList { list ->
            val labels = shownLabels(list)
            for (text in listOf(verified, context.getString(R.string.paired_devices_check_current))) {
                val badge = labels.single { it.text.toString() == text }
                val visible = Rect()
                assertTrue("\"$text\" is on the screen", badge.getGlobalVisibleRect(visible))
                assertEquals("\"$text\" is not cut off", badge.width, visible.width())
                assertEquals("\"$text\" is not cut off", badge.height, visible.height())
                val lines = requireNotNull(badge.layout) { "\"$text\" is not laid out" }
                val room = badge.width - badge.paddingLeft - badge.paddingRight
                for (line in 0 until lines.lineCount) {
                    assertTrue("\"$text\" fits its badge", lines.getLineWidth(line) <= room)
                    val end = lines.getLineEnd(line)
                    assertTrue("\"$text\" breaks only between words", end == text.length || text[end - 1] == ' ')
                }
                assertTrue(
                    "\"$text\" is as high as its lines",
                    lines.height <= badge.height - badge.paddingTop - badge.paddingBottom
                )
            }
        }
    }
}
