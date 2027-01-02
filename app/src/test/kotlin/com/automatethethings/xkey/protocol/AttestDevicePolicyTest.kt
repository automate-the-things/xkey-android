// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Copyright (c) 2026 Jeremy Hahn
 * Copyright (c) 2026 Automate The Things, LLC
 *
 * This file is part of xkey-android.
 *
 * xkey-android is dual-licensed:
 *
 * 1. GNU Affero General Public License, version 3 only (AGPL-3.0-only)
 *    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
 *
 * 2. Commercial License
 *    Contact licensing@automatethethings.com for commercial licensing options.
 */

package com.automatethethings.xkey.protocol

import android.app.KeyguardManager
import android.app.NotificationManager
import android.content.Context
import android.os.Looper
import android.util.Log
import com.automatethethings.xkey.audit.AuditLogger
import com.automatethethings.xkey.auth.BiometricActivityLauncher
import com.automatethethings.xkey.crypto.DeviceAttestationKey
import com.automatethethings.xkey.crypto.KeystoreManager
import com.automatethethings.xkey.enterprise.EffectivePolicy
import com.automatethethings.xkey.policy.PhonePolicy
import com.automatethethings.xkey.policy.PolicyPayload
import com.automatethethings.xkey.settings.AttestationBiometricPolicy
import com.automatethethings.xkey.settings.BiometricSettingsData
import com.automatethethings.xkey.settings.PairedDeviceRepository
import com.automatethethings.xkey.storage.XKeyDatabase
import com.automatethethings.xkey.testing.releaseMocks
import com.automatethethings.xkey.truststore.TestCertificates
import io.mockk.Runs
import io.mockk.every
import io.mockk.just
import io.mockk.mockk
import io.mockk.mockkObject
import io.mockk.mockkStatic
import io.mockk.verify
import java.math.BigInteger
import java.security.KeyPairGenerator
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec
import java.time.Instant
import java.util.Base64
import java.util.Date
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.test.UnconfinedTestDispatcher
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.test.setMain
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Before
import org.junit.Test

/**
 * The enterprise policy's trusted boot states gate `local.attestDevice`: a
 * boot state the policy does not accept is refused with
 * [ErrorCodes.ATTESTATION_FAILED] and one POLICY_DENIED row, before the
 * transcript is signed and before the pairing fingerprint is bound.
 *
 * This drives the real handler on JVM mocks, as
 * [AttestationPolicyCallerPeerTest] does, with the attestation key replaced
 * by a mock whose leaf carries a built attestation extension.
 */
@OptIn(ExperimentalCoroutinesApi::class)
class AttestDevicePolicyTest {

    private lateinit var handler: RequestHandler
    private lateinit var pairedDevices: PairedDeviceRepository
    private lateinit var attestationKey: DeviceAttestationKey
    private val policy = MutableStateFlow<EffectivePolicy>(EffectivePolicy.None)

    @Before
    fun setUp() {
        mockkStatic(Log::class)
        every { Log.v(any(), any<String>()) } returns 0
        every { Log.d(any(), any<String>()) } returns 0
        every { Log.i(any(), any<String>()) } returns 0
        every { Log.w(any(), any<String>()) } returns 0
        every { Log.e(any(), any<String>()) } returns 0
        every { Log.w(any(), any<String>(), any()) } returns 0
        every { Log.e(any(), any<String>(), any()) } returns 0

        mockkStatic(Looper::class)
        every { Looper.getMainLooper() } returns mockk(relaxed = true)

        mockkObject(XKeyDatabase.Companion)
        every { XKeyDatabase.getInstance(any()) } returns mockk(relaxed = true)

        mockkObject(AuditLogger)
        every { AuditLogger.logPolicyDenied(any(), any(), any(), any(), any(), any()) } just Runs

        Dispatchers.setMain(UnconfinedTestDispatcher())

        val context = mockk<Context>(relaxed = true)
        every { context.getSystemService(Context.KEYGUARD_SERVICE) } returns
            mockk<KeyguardManager>(relaxed = true)
        every { context.getSystemService(NotificationManager::class.java) } returns
            mockk<NotificationManager>(relaxed = true)

        pairedDevices = mockk(relaxed = true)
        every { pairedDevices.isDeviceKnown(any()) } answers { firstArg<String>() == PAIRED_PEER }

        attestationKey = mockk()
        every { attestationKey.sign(any()) } returns SIGNATURE

        handler = RequestHandler(
            context = context,
            keystoreManager = mockk<KeystoreManager>(relaxed = true),
            biometricLauncher = mockk<BiometricActivityLauncher>(relaxed = true),
            sessionAuthManager = null,
            pairedDeviceRepository = pairedDevices
        )
        handler.updateSettings(
            BiometricSettingsData(attestationBiometricPolicy = AttestationBiometricPolicy.NEVER)
        )
        handler.enterprisePolicy = policy
        handler.pinnedDeviceAttestationKey = attestationKey
    }

    @After
    fun tearDown() {
        Dispatchers.resetMain()
        releaseMocks()
    }

    // -----------------------------------------------------------------
    // Refused
    // -----------------------------------------------------------------

    @Test
    fun aLockedSelfSignedPhoneWithAnUnlistedKeyIsRefused() = runTest {
        policy.value = applied(listOf(OTHER_KEY_HEX))
        phoneReports(KeyDescriptionParser.BOOT_STATE_SELF_SIGNED, locked = true)

        val response = attest(AttestTranscript.PURPOSE_PAIR)

        val error = response.error
        assertNotNull("expected a refusal", error)
        assertEquals(ErrorCodes.ATTESTATION_FAILED, error!!.code)
        val reason = "enterprise policy does not accept boot state SELF_SIGNED " +
            "(bootloader locked: true, boot key not in phone_trusted_boot_keys)"
        assertEquals(reason, error.message)
        verify(exactly = 1) { AuditLogger.logPolicyDenied(any(), any(), any(), any(), any(), any()) }
        verify(exactly = 1) {
            AuditLogger.logPolicyDenied(any(), any(), PAIRED_PEER, any(), reason, MethodNames.LOCAL_ATTEST_DEVICE)
        }
        verify(exactly = 0) { attestationKey.sign(any()) }
        verify(exactly = 0) { pairedDevices.updateDeviceFingerprint(any(), any()) }
    }

    @Test
    fun anUnreadablePolicyRefusesAnUnverifiedPhone() = runTest {
        policy.value = EffectivePolicy.Unreadable
        phoneReports(KeyDescriptionParser.BOOT_STATE_UNVERIFIED, locked = true)

        val response = attest(AttestTranscript.PURPOSE_PAIR)

        assertEquals(ErrorCodes.ATTESTATION_FAILED, response.error?.code)
        assertEquals(
            "enterprise policy unreadable: only a verified boot state is accepted",
            response.error?.message
        )
        verify(exactly = 1) {
            AuditLogger.logPolicyDenied(any(), any(), any(), any(), any(), MethodNames.LOCAL_ATTEST_DEVICE)
        }
        verify(exactly = 0) { attestationKey.sign(any()) }
        verify(exactly = 0) { pairedDevices.updateDeviceFingerprint(any(), any()) }
    }

    // -----------------------------------------------------------------
    // Accepted
    // -----------------------------------------------------------------

    @Test
    fun aLockedSelfSignedPhoneWithItsKeyListedIsAttested() = runTest {
        policy.value = applied(listOf(OTHER_KEY_HEX, BOOT_KEY_HEX))
        phoneReports(KeyDescriptionParser.BOOT_STATE_SELF_SIGNED, locked = true)

        val response = attest(AttestTranscript.PURPOSE_PAIR)

        assertAttested(response)
        verify(exactly = 1) { attestationKey.sign(any()) }
        verify(exactly = 1) { pairedDevices.updateDeviceFingerprint(PAIRED_PEER, any()) }
    }

    @Test
    fun noPolicyChangesNothing() = runTest {
        policy.value = EffectivePolicy.None
        phoneReports(KeyDescriptionParser.BOOT_STATE_SELF_SIGNED, locked = true)

        assertAttested(attest(AttestTranscript.PURPOSE_PAIR))
        verify(exactly = 1) { pairedDevices.updateDeviceFingerprint(PAIRED_PEER, any()) }
    }

    @Test
    fun theBoundFingerprintIsLowerCaseHexAndTheLogShowsItsFirst16Digits() = runTest {
        phoneReports(
            KeyDescriptionParser.BOOT_STATE_SELF_SIGNED,
            locked = true,
            leafDer = TestCertificates.der(TestCertificates.ROOT_CA_A_PEM)
        )

        assertAttested(attest(AttestTranscript.PURPOSE_PAIR))
        verify(exactly = 1) {
            pairedDevices.updateDeviceFingerprint(
                PAIRED_PEER,
                "4bf2a0f4a903fa561528c7bd872d96101ce3f7d083ddcb6c494dab794cca3e91"
            )
        }
        verify(exactly = 1) {
            Log.i(any(), "Bound attested-key fingerprint for peer aa11aa11aa11aa11: 4bf2a0f4a903fa56...")
        }
    }

    @Test
    fun anAppliedPolicyWithNoBootKeyListChangesNothing() = runTest {
        policy.value = applied(null)
        phoneReports(KeyDescriptionParser.BOOT_STATE_SELF_SIGNED, locked = true)

        assertAttested(attest(AttestTranscript.PURPOSE_REATTEST))
    }

    // -----------------------------------------------------------------
    // Helpers
    // -----------------------------------------------------------------

    private fun assertAttested(response: Response) {
        assertNull("expected success: ${response.error?.message}", response.error)
        val result = response.result!!
        assertEquals(KeyDescriptionParser.BOOT_STATE_SELF_SIGNED, result.getInt("bootState"))
        assertEquals(true, result.getBoolean("deviceLocked"))
        assertEquals(Base64.getEncoder().encodeToString(SIGNATURE), result.getString("signature"))
        verify(exactly = 0) { AuditLogger.logPolicyDenied(any(), any(), any(), any(), any(), any()) }
    }

    /** The attestation key's leaf reports [state] and [locked] with [BOOT_KEY]. */
    private fun phoneReports(state: Int, locked: Boolean, leafDer: ByteArray = LEAF_DER) {
        val leaf = mockk<X509Certificate>()
        every { leaf.encoded } returns leafDer
        every { leaf.getExtensionValue(ATTESTATION_OID) } returns
            extension(rootOfTrust(BOOT_KEY, locked, state, ByteArray(32) { 0x11 }))
        every { attestationKey.chain() } returns listOf(leaf)
    }

    private suspend fun attest(purpose: String): Response {
        val nonce = ByteArray(AttestTranscript.BINDING_SIZE) { (it + 1).toByte() }
        val params = JSONObject()
            .put("protocolVersion", AttestTranscript.PROTOCOL_VERSION)
            .put("purpose", purpose)
            .put("nonce", Base64.getEncoder().encodeToString(nonce))
        val request = Request(id = 1, method = MethodNames.LOCAL_ATTEST_DEVICE, params = params).toJson()
        return Response.fromJson(handler.handleRawRequest(request, binding, PAIRED_PEER))
    }

    private fun applied(keys: List<String>?) = EffectivePolicy.Applied(
        PolicyPayload(
            policyVersion = 1,
            policySerial = 1,
            orgId = "org.example",
            notBefore = Instant.parse("2026-01-01T00:00:00Z"),
            expires = Instant.parse("2027-01-01T00:00:00Z"),
            organizationName = "Example Org",
            nextSoKeySpki = null,
            phone = PhonePolicy(phoneTrustedBootKeys = keys),
        )
    )

    // --- DER builders (as in KeyDescriptionParserTest) ---------------

    private fun length(size: Int): ByteArray = when {
        size < 0x80 -> byteArrayOf(size.toByte())
        size < 0x100 -> byteArrayOf(0x81.toByte(), size.toByte())
        else -> byteArrayOf(0x82.toByte(), (size shr 8).toByte(), size.toByte())
    }

    private fun tlv(tag: Int, content: ByteArray): ByteArray =
        byteArrayOf(tag.toByte()) + length(content.size) + content

    /** `[704]` in high-tag-number form: BF 85 40. */
    private fun rootOfTrustTag(content: ByteArray): ByteArray =
        byteArrayOf(0xBF.toByte(), 0x85.toByte(), 0x40) + length(content.size) + content

    private fun integer(value: Int): ByteArray = tlv(0x02, byteArrayOf(value.toByte()))

    private fun rootOfTrust(key: ByteArray, locked: Boolean, state: Int, hash: ByteArray): ByteArray =
        tlv(
            0x30,
            tlv(0x04, key) +
                tlv(0x01, byteArrayOf(if (locked) 0xFF.toByte() else 0x00)) +
                tlv(0x0A, byteArrayOf(state.toByte())) +
                tlv(0x04, hash)
        )

    /** OCTET STRING { KeyDescription } with the RootOfTrust in hardwareEnforced. */
    private fun extension(rootOfTrust: ByteArray): ByteArray {
        val fields = integer(200) +                // attestationVersion
            tlv(0x0A, byteArrayOf(1)) +            // attestationSecurityLevel (TEE)
            integer(200) +                         // keyMintVersion
            tlv(0x0A, byteArrayOf(1)) +            // keyMintSecurityLevel
            tlv(0x04, ByteArray(32) { 0x7E }) +    // attestationChallenge
            tlv(0x04, ByteArray(0)) +              // uniqueId
            tlv(0x30, ByteArray(0)) +              // softwareEnforced
            tlv(0x30, rootOfTrustTag(rootOfTrust)) // hardwareEnforced
        return tlv(0x04, tlv(0x30, fields))
    }

    private companion object {
        const val ATTESTATION_OID = "1.3.6.1.4.1.11129.2.1.17"
        const val PAIRED_PEER = "aa11aa11aa11aa11aa11aa11aa11aa11aa11aa11aa11aa11aa11aa11aa11aa11"

        /** The verified-boot key digest as KeyMint reports it (32 bytes). */
        val BOOT_KEY = ByteArray(32) { (0xC0 + it).toByte() }
        val BOOT_KEY_HEX = BOOT_KEY.joinToString("") { "%02x".format(it.toInt() and 0xff) }
        val OTHER_KEY_HEX = "ab".repeat(32)
        val SIGNATURE = ByteArray(64) { 0x5A }

        /** A real certificate's DER, for the attested-key fingerprint. */
        val LEAF_DER: ByteArray by lazy {
            val keyPair = KeyPairGenerator.getInstance("EC")
                .apply { initialize(ECGenParameterSpec("secp256r1")) }
                .generateKeyPair()
            val now = System.currentTimeMillis()
            JcaX509v3CertificateBuilder(
                X500Name("CN=Leaf"),
                BigInteger.ONE,
                Date(now - 60_000),
                Date(now + 3_600_000),
                X500Name("CN=Leaf"),
                keyPair.public
            ).build(JcaContentSignerBuilder("SHA256withECDSA").build(keyPair.private)).encoded
        }

        val binding = SessionBindingProvider {
            SessionBinding(ByteArray(32) { 1 }, ByteArray(32) { 2 }, ByteArray(0))
        }
    }
}
