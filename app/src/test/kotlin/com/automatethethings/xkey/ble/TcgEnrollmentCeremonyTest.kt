/*
 * Copyright (c) 2026 Jeremy Hahn
 * Copyright (c) 2026 Automate The Things, LLC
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
package com.automatethethings.xkey.ble

import android.content.Context
import android.util.Base64
import android.util.Log
import androidx.datastore.preferences.core.PreferenceDataStoreFactory
import com.automatethethings.xkey.audit.AuditLogger
import com.automatethethings.xkey.ca.AndroidCA
import com.automatethethings.xkey.ca.CertificateProfile
import com.automatethethings.xkey.ca.EnrolledDevice
import com.automatethethings.xkey.ca.EnrolledDeviceRepository
import com.automatethethings.xkey.ca.EnrollmentRefusal
import com.automatethethings.xkey.ca.InMemoryAuthority
import com.automatethethings.xkey.ca.IssuedCertificate
import com.automatethethings.xkey.ca.TcgDeviceIdentityName
import com.automatethethings.xkey.ca.TcgIdentityPair
import com.automatethethings.xkey.crypto.SoftwareTpm
import com.automatethethings.xkey.crypto.TpmAlg
import com.automatethethings.xkey.crypto.TpmPublicArea
import com.automatethethings.xkey.crypto.TpmTestStructures
import com.automatethethings.xkey.enterprise.EffectivePolicy
import com.automatethethings.xkey.enterprise.EnterprisePolicyGate
import com.automatethethings.xkey.enterprise.appliedPolicy
import com.automatethethings.xkey.policy.PhonePolicy
import com.automatethethings.xkey.protocol.ErrorCodes
import com.automatethethings.xkey.protocol.MethodNames
import com.automatethethings.xkey.protocol.ProtocolException
import com.automatethethings.xkey.protocol.RemoteActivateCredentialParams
import com.automatethethings.xkey.protocol.RemoteActivateCredentialResult
import com.automatethethings.xkey.protocol.RemoteGetAttestationQuoteParams
import com.automatethethings.xkey.protocol.RemoteGetTCGCSRIDevIDResult
import com.automatethethings.xkey.protocol.RemoteStoreEnrollmentCertsParams
import com.automatethethings.xkey.protocol.RemoteStoreEnrollmentCertsResult
import com.automatethethings.xkey.protocol.Response
import com.automatethethings.xkey.settings.InMemorySharedPreferences
import com.automatethethings.xkey.settings.PairedDeviceRepository
import com.automatethethings.xkey.settings.PeerNotPairedException
import com.automatethethings.xkey.settings.TrustedComputingSettingsRepository
import com.automatethethings.xkey.testing.ReleaseMocks
import com.automatethethings.xkey.truststore.IDevIDVerifier
import com.automatethethings.xkey.truststore.TrustStoreRepository
import io.mockk.Runs
import io.mockk.clearMocks
import io.mockk.coEvery
import io.mockk.every
import io.mockk.just
import io.mockk.mockk
import io.mockk.mockkObject
import io.mockk.mockkStatic
import io.mockk.slot
import io.mockk.verify
import io.mockk.verifyOrder
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.runBlocking
import org.bouncycastle.asn1.ASN1ObjectIdentifier
import org.bouncycastle.asn1.ASN1OctetString
import org.bouncycastle.asn1.ASN1Sequence
import org.bouncycastle.asn1.ASN1TaggedObject
import org.bouncycastle.asn1.ASN1UTF8String
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.AuthorityKeyIdentifier
import org.bouncycastle.asn1.x509.BasicConstraints
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.GeneralName
import org.bouncycastle.asn1.x509.GeneralNames
import org.bouncycastle.asn1.x509.KeyUsage
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509CertificateHolder
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.ByteArrayInputStream
import java.io.IOException
import java.math.BigInteger
import java.security.KeyPair
import java.security.MessageDigest
import java.security.PublicKey
import java.security.Security
import java.security.Signature
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.interfaces.RSAPublicKey
import java.time.Duration
import java.util.Date

/**
 * The whole TCG enrollment ceremony, run against [SoftwareTpm] answering each
 * request the way a desktop TPM would, with its EK certificate checked against
 * a real trust store that holds its vendor. The success case proves what is issued
 * and recorded; each refusal case breaks one thing the device proves and
 * checks that nothing is issued or enrolled, and the refusal is recorded once.
 */
class TcgEnrollmentCeremonyTest {

    private companion object {
        const val DEVICE_KEY = "a1b2c3d4"
        const val DEVICE_NAME = "desk"
        const val FINGERPRINT = "f1f2"

        /** The pairing a ceremony runs in when the store names none. */
        const val APPROVED_PAIRING = 7L
        val CA_BUNDLE = listOf(byteArrayOf(1, 2, 3))
    }

    @get:Rule
    val releaseMocks = ReleaseMocks()

    @get:Rule
    val tempFolder = TemporaryFolder()

    private var addedProvider = false

    private val ca = mockk<AndroidCA>()
    private val enrolledRepo = mockk<EnrolledDeviceRepository>(relaxed = true)
    private val pairedRepo = mockk<PairedDeviceRepository>(relaxed = true)

    /** (public key, profile) of each issuance, in order. */
    private val issued = mutableListOf<Pair<PublicKey, CertificateProfile>>()
    private val methods = mutableListOf<String>()
    private var storeParams: RemoteStoreEnrollmentCertsParams? = null

    @Before
    fun setUp() {
        addedProvider = Security.addProvider(BouncyCastleProvider()) != -1

        mockkStatic(Log::class)
        every { Log.d(any(), any()) } returns 0
        every { Log.i(any(), any()) } returns 0
        every { Log.w(any(), any<String>()) } returns 0
        every { Log.e(any(), any()) } returns 0
        every { Log.e(any(), any(), any()) } returns 0

        mockkStatic(Base64::class)
        every { Base64.encodeToString(any(), any()) } answers {
            java.util.Base64.getEncoder().encodeToString(firstArg())
        }
        every { Base64.decode(any<String>(), any()) } answers {
            java.util.Base64.getDecoder().decode(firstArg<String>())
        }

        mockkObject(AuditLogger)
        every {
            AuditLogger.logDeviceEnrollmentRefused(
                deviceId = any(), deviceName = any(), refusalCase = any(), detail = any()
            )
        } just Runs
        every { AuditLogger.logDeviceAttested(any(), any(), any(), any()) } just Runs
        every { AuditLogger.logDeviceUnpaired(any(), any()) } just Runs

        coEvery { ca.issueForPublicKey(any(), any(), any(), any()) } answers {
            val key = firstArg<PublicKey>()
            issued += key to thirdArg<CertificateProfile>()
            IssuedCertificate(
                certificate = "cert-${issued.size}".toByteArray(),
                chain = CA_BUNDLE,
                serialNumber = "0${issued.size}",
                subjectDN = secondArg<X500Name>().toString(),
                notAfter = Long.MAX_VALUE,
                fingerprint = "fp-${issued.size}"
            )
        }
        every { ca.getCABundle() } returns CA_BUNDLE
    }

    @After
    fun tearDown() {
        if (addedProvider) Security.removeProvider(BouncyCastleProvider.PROVIDER_NAME)
    }

    /** A real paired-device store that holds the desktop, never checked. */
    private fun pairedStore() = PairedDeviceRepository(InMemorySharedPreferences()).apply {
        addDevice(publicKeyHex = DEVICE_KEY, deviceName = DEVICE_NAME)
        updateDeviceFingerprint(DEVICE_KEY, FINGERPRINT)
    }

    /**
     * The CA certificate of the vendor root that signs [tpm]'s EK certificate,
     * with [keys] as its key. The TPM's own root certificate does not say that
     * it is a CA, so a trust store does not anchor to it.
     */
    private fun vendorCa(tpm: SoftwareTpm, keys: KeyPair = tpm.rootKeys): X509Certificate {
        val name = tpm.rootCertificate.subjectX500Principal
        val now = System.currentTimeMillis()
        val builder = JcaX509v3CertificateBuilder(
            name, BigInteger.ONE, Date(now - 60_000L), Date(now + 86_400_000L), name, keys.public
        )
            .addExtension(Extension.basicConstraints, true, BasicConstraints(true))
            .addExtension(Extension.keyUsage, true, KeyUsage(KeyUsage.keyCertSign))
        val signer = JcaContentSignerBuilder("SHA256withRSA").build(keys.private)
        return JcaX509CertificateConverter().getCertificate(builder.build(signer))
    }

    /** A real trust store that holds [trusted] and nothing else. */
    private fun trustStore(trusted: X509Certificate): TrustStoreRepository {
        val context = mockk<Context>()
        every { context.getDir("trust_store", Context.MODE_PRIVATE) } returns tempFolder.newFolder()
        return TrustStoreRepository(context, mockk()).also {
            runBlocking { it.importInternalCACertificate(trusted, "TPM vendor") }
        }
    }

    private fun ceremony(
        tpm: SoftwareTpm,
        stored: Boolean = true,
        isCurrent: () -> Boolean = { true },
        xkmsServerConfigured: suspend () -> Boolean = { false },
        tpmCertificateDays: suspend () -> Int = { CertificateProfile.DEFAULT_TPM_CERTIFICATE_DAYS },
        daysToIssueFor: suspend () -> Int? = { if (xkmsServerConfigured()) null else tpmCertificateDays() },
        // A request whose method is a key here throws that instead of answering.
        failOn: Map<String, Throwable> = emptyMap(),
        // A request whose method is a key here is answered with that reply.
        reply: Map<String, String> = emptyMap(),
        onboardingRequired: Boolean = false,
        paired: PairedDeviceRepository = pairedRepo,
        enrolled: EnrolledDeviceRepository = enrolledRepo,
        trusted: X509Certificate = vendorCa(tpm),
        issuer: AndroidCA = ca,
        // The policy in force, read each time the ceremony asks for the allowed banks.
        policy: () -> EffectivePolicy = { EffectivePolicy.None }
    ) = TcgEnrollmentCeremony(
        requester = { method, params ->
            methods += method
            failOn[method]?.let { throw it }
            reply[method]?.let { JSONObject(it) } ?: when (method) {
                MethodNames.REMOTE_GET_TCG_CSR_IDEVID -> tpm.enrollmentPackage().toJson()
                MethodNames.REMOTE_ACTIVATE_CREDENTIAL ->
                    RemoteActivateCredentialParams.fromJson(params).let {
                        RemoteActivateCredentialResult(
                            tpm.activateCredential(it.credentialBlob, it.encryptedSecret)
                        ).toJson()
                    }
                MethodNames.REMOTE_GET_ATTESTATION_QUOTE ->
                    RemoteGetAttestationQuoteParams.fromJson(params).let {
                        tpm.quote(it.nonce, requireNotNull(it.pcrBank), it.pcrIndices).toJson()
                    }
                MethodNames.REMOTE_STORE_ENROLLMENT_CERTS -> {
                    storeParams = RemoteStoreEnrollmentCertsParams.fromJson(params)
                    RemoteStoreEnrollmentCertsResult(stored = stored).toJson()
                }
                else -> error("unexpected request $method")
            }
        },
        ca = issuer,
        enrolledRepo = enrolled,
        pairedRepo = paired,
        // The pairing the desktop has as the ceremony is made, as its approval wrote it.
        pairing = paired.pairingGeneration(DEVICE_KEY) ?: APPROVED_PAIRING,
        idevidVerifier = IDevIDVerifier(trustStore(trusted)),
        isCurrent = isCurrent,
        xkmsServerConfigured = xkmsServerConfigured,
        daysToIssueFor = daysToIssueFor,
        allowedPcrBanks = { EnterprisePolicyGate.allowedPcrBanks(policy()) },
        onboardingRequired = onboardingRequired
    )

    // ---------------------------------------------------------------
    // Success
    // ---------------------------------------------------------------

    @Test
    fun `a genuine TPM is issued both certificates and enrolled`() {
        val tpm = SoftwareTpm()
        val enrolled = slot<EnrolledDevice>()
        every { enrolledRepo.enroll(capture(enrolled)) } just Runs

        runBlocking { ceremony(tpm).run(DEVICE_KEY, DEVICE_NAME) }

        assertEquals(
            listOf(
                MethodNames.REMOTE_GET_TCG_CSR_IDEVID,
                MethodNames.REMOTE_ACTIVATE_CREDENTIAL,
                MethodNames.REMOTE_GET_ATTESTATION_QUOTE,
                MethodNames.REMOTE_STORE_ENROLLMENT_CERTS
            ),
            methods
        )

        assertEquals(2, issued.size)
        assertArrayEquals(tpm.iakKeys.public.encoded, issued[0].first.encoded)
        assertArrayEquals(tpm.idevidKeys.public.encoded, issued[1].first.encoded)
        val tpmName = TcgDeviceIdentityName(tpm.ekCertificate)
        assertEquals(CertificateProfile.TcgIAK(tpmName), issued[0].second)
        assertEquals(CertificateProfile.TcgIDevID(tpmName), issued[1].second)

        val store = requireNotNull(storeParams)
        assertArrayEquals("cert-1".toByteArray(), store.iakCert)
        assertArrayEquals("cert-2".toByteArray(), store.idevidCert)
        assertEquals(1, store.chain!!.size)
        assertArrayEquals(CA_BUNDLE[0], store.chain!![0])

        val device = enrolled.captured
        assertEquals(DEVICE_KEY, device.deviceId)
        assertEquals(DEVICE_KEY, device.publicKeyHex)
        assertEquals(
            MessageDigest.getInstance("SHA-256").digest(tpm.ekCertificate.encoded)
                .joinToString("") { "%02x".format(it) },
            device.ekCertificateFingerprint
        )
        assertArrayEquals(tpm.ekCertificate.encoded, device.ekCertificateDER)
        assertArrayEquals("cert-1".toByteArray(), device.iakCertificateDER)
        assertArrayEquals("cert-2".toByteArray(), device.idevidCertificateDER)
        assertTrue(device.initialQuote!!.isNotEmpty())
        assertTrue(device.initialQuoteSignature!!.isNotEmpty())
        assertTrue(device.initialPCRs!!.isNotEmpty())
        assertNull(device.initialEventLog)
        assertEquals(TcgEnrollmentCeremony.TRUST_LEVEL_FULL_ATTESTATION, device.trustLevel)

        verify(exactly = 1) {
            pairedRepo.updateDeviceIDevID(
                publicKeyHex = DEVICE_KEY,
                certificateDER = match { it.contentEquals("cert-2".toByteArray()) },
                certificateChain = CA_BUNDLE,
                trustLevel = TcgEnrollmentCeremony.TRUST_LEVEL_FULL_ATTESTATION,
                subjectDN = any(),
                notAfter = Long.MAX_VALUE,
                quoteVerifiedAt = any()
            )
        }
        verify(exactly = 1) { AuditLogger.logDeviceAttested(DEVICE_KEY, DEVICE_NAME, any(), any()) }
        verify(exactly = 0) { enrolledRepo.recordRefusal(any()) }
    }

    @Test
    fun `a completed ceremony records when this phone checked the desktop, and no boot state`() {
        val store = pairedStore()

        val before = System.currentTimeMillis()
        runBlocking { ceremony(SoftwareTpm(), paired = store).run(DEVICE_KEY, DEVICE_NAME) }
        val after = System.currentTimeMillis()

        val device = store.getDevice(DEVICE_KEY)!!
        assertTrue(
            "checked at ${device.lastAttestationTime}, the ceremony ran from $before to $after",
            requireNotNull(device.lastAttestationTime) in before..after
        )
        assertEquals("tpm", device.securityLevel)
        assertNull("the quote names no boot hash", device.bootHashHex)
        assertFalse("no boot state was verified", device.bootStateVerified)
        assertEquals("the reconnect fingerprint stays", FINGERPRINT, device.deviceFingerprint)
        assertArrayEquals("cert-2".toByteArray(), device.idevidCertificateDER)
    }

    @Test
    fun `the enrolled record holds the attestation key's public area and the pairing the ceremony started in`() {
        val tpm = SoftwareTpm()
        val enrolled = slot<EnrolledDevice>()
        every { enrolledRepo.enroll(capture(enrolled)) } just Runs
        // The pairing changes once the desktop has been asked for something.
        every { pairedRepo.pairingGeneration(DEVICE_KEY) } answers { if (methods.isEmpty()) 7L else 8L }

        runBlocking { ceremony(tpm).run(DEVICE_KEY, DEVICE_NAME) }

        assertArrayEquals(tpm.iakPublicArea, enrolled.captured.iakPublicArea)
        assertEquals(7L, enrolled.captured.enrolledInPairing)
        assertArrayEquals(
            "the stored bytes are the certified key's",
            tpm.iakKeys.public.encoded,
            TpmPublicArea.parse(requireNotNull(enrolled.captured.iakPublicArea)).publicKey.encoded
        )
    }

    @Test
    fun `a ceremony that fails records no check`() {
        val failing = mapOf<String, (PairedDeviceRepository) -> TcgEnrollmentCeremony>(
            "before the quote" to {
                ceremony(
                    SoftwareTpm(), paired = it,
                    failOn = mapOf(MethodNames.REMOTE_ACTIVATE_CREDENTIAL to IOException("link lost"))
                )
            },
            "at the quote" to { ceremony(SoftwareTpm(quoteNonceOverride = ByteArray(32) { 0x5A }), paired = it) },
            "after the quote" to { ceremony(SoftwareTpm(), stored = false, paired = it) }
        )
        failing.forEach { (where, ceremony) ->
            val store = pairedStore()
            val before = store.getDevice(DEVICE_KEY)
            methods.clear()

            assertThrows(where, Exception::class.java) {
                runBlocking { ceremony(store).run(DEVICE_KEY, DEVICE_NAME) }
            }

            assertEquals(
                "$where: the quote was asked for",
                where != "before the quote",
                MethodNames.REMOTE_GET_ATTESTATION_QUOTE in methods
            )
            assertEquals("$where: the paired desktop's record is as it was", before, store.getDevice(DEVICE_KEY))
            assertNull(where, store.getDevice(DEVICE_KEY)!!.lastAttestationTime)
        }
    }

    @Test
    fun `a desktop that does not store the certificates is refused and not enrolled`() {
        val refusal = try {
            runBlocking { ceremony(SoftwareTpm(), stored = false).run(DEVICE_KEY, DEVICE_NAME) }
            fail("expected a refusal")
            error("unreachable")
        } catch (e: EnrollmentRefusedException) {
            e.refusal
        }

        assertTrue(refusal is EnrollmentRefusal.ActivationUnsupported)
        assertTrue(refusal.detail, refusal.detail.contains(MethodNames.REMOTE_STORE_ENROLLMENT_CERTS))
        assertTrue(refusal.detail, refusal.detail.contains("did not store"))
        // Both certificates were signed and handed back before the answer.
        assertEquals(2, issued.size)
        assertNotNull(storeParams)
        verify(exactly = 0) { enrolledRepo.enroll(any()) }
        verify(exactly = 0) { pairedRepo.updateDeviceIDevID(any(), any(), any(), any(), any(), any(), any()) }
        verify(exactly = 0) { AuditLogger.logDeviceAttested(any(), any(), any(), any()) }
        verify(exactly = 1) {
            AuditLogger.logDeviceEnrollmentRefused(
                deviceId = DEVICE_KEY, deviceName = DEVICE_NAME, refusalCase = any(), detail = any()
            )
        }
        verify(exactly = 1) { enrolledRepo.recordRefusal(match { it.deviceId == DEVICE_KEY }) }
        // Without a trusted computing requirement the pairing itself stands.
        verify(exactly = 0) { pairedRepo.removeDevice(any()) }
        verify(exactly = 0) { pairedRepo.removeDevice(any(), any()) }
    }

    @Test
    fun `with onboarding required a refused desktop is unpaired`() {
        try {
            runBlocking {
                ceremony(SoftwareTpm(), stored = false, onboardingRequired = true).run(DEVICE_KEY, DEVICE_NAME)
            }
            fail("expected a refusal")
        } catch (_: EnrollmentRefusedException) {
        }

        verify(exactly = 1) { pairedRepo.removeDevice(DEVICE_KEY, any()) }
        // Nothing was enrolled, so there is no enrolled record to remove.
        verify(exactly = 0) { enrolledRepo.enroll(any()) }
        verify(exactly = 0) { enrolledRepo.removeDevice(any()) }
        verify(exactly = 0) { enrolledRepo.removeRecordOfPairing(any(), any()) }
        verify(exactly = 1) {
            AuditLogger.logDeviceEnrollmentRefused(
                deviceId = DEVICE_KEY, deviceName = DEVICE_NAME, refusalCase = any(), detail = any()
            )
        }
    }

    @Test
    fun `with onboarding required a ceremony that fails after enrolling leaves no record`() {
        every {
            pairedRepo.updateDeviceIDevID(any(), any(), any(), any(), any(), any(), any())
        } throws IllegalStateException("store unavailable")

        try {
            runBlocking { ceremony(SoftwareTpm(), onboardingRequired = true).run(DEVICE_KEY, DEVICE_NAME) }
            fail("expected the failure to propagate")
        } catch (e: IllegalStateException) {
            assertEquals("store unavailable", e.message)
        }

        verify(exactly = 1) { enrolledRepo.enroll(any()) }
        verify(exactly = 1) { enrolledRepo.removeRecordOfPairing(DEVICE_KEY, any()) }
        verify(exactly = 1) { pairedRepo.removeDevice(DEVICE_KEY, any()) }
        verify(exactly = 0) { AuditLogger.logDeviceAttested(any(), any(), any(), any()) }
        verify(exactly = 1) {
            AuditLogger.logDeviceEnrollmentRefused(
                deviceId = DEVICE_KEY,
                deviceName = DEVICE_NAME,
                refusalCase = any(),
                detail = match { it.contains("did not complete") && it.contains("store unavailable") }
            )
        }
        verify(exactly = 1) { enrolledRepo.recordRefusal(match { it.deviceId == DEVICE_KEY }) }
    }

    @Test
    fun `with onboarding required an unexpected failure stores the refusal before unpairing`() {
        every {
            pairedRepo.updateDeviceIDevID(any(), any(), any(), any(), any(), any(), any())
        } throws IllegalStateException("store unavailable")

        try {
            runBlocking { ceremony(SoftwareTpm(), onboardingRequired = true).run(DEVICE_KEY, DEVICE_NAME) }
            fail("expected the failure to propagate")
        } catch (_: IllegalStateException) {
        }

        // A refusal is never stored beside the enrolled record it ends.
        verifyOrder {
            enrolledRepo.removeRecordOfPairing(DEVICE_KEY, any())
            enrolledRepo.recordRefusal(match { it.deviceId == DEVICE_KEY })
            pairedRepo.removeDevice(DEVICE_KEY, any())
        }
    }

    @Test
    fun `with onboarding required a desktop is unpaired also when its refusal cannot be stored`() {
        every {
            pairedRepo.updateDeviceIDevID(any(), any(), any(), any(), any(), any(), any())
        } throws IllegalStateException("store unavailable")
        every { enrolledRepo.recordRefusal(any()) } throws IllegalStateException("refusals unavailable")

        try {
            runBlocking { ceremony(SoftwareTpm(), onboardingRequired = true).run(DEVICE_KEY, DEVICE_NAME) }
            fail("expected the failure to propagate")
        } catch (e: IllegalStateException) {
            assertEquals("the ceremony's own failure is the one reported", "store unavailable", e.message)
        }

        verify(exactly = 1) { pairedRepo.removeDevice(DEVICE_KEY, any()) }
    }

    @Test
    fun `without onboarding required a ceremony that fails is not turned into a refusal`() {
        every {
            pairedRepo.updateDeviceIDevID(any(), any(), any(), any(), any(), any(), any())
        } throws IllegalStateException("store unavailable")

        try {
            runBlocking { ceremony(SoftwareTpm()).run(DEVICE_KEY, DEVICE_NAME) }
            fail("expected the failure to propagate")
        } catch (_: IllegalStateException) {
        }

        verify(exactly = 0) { enrolledRepo.removeDevice(any()) }
        verify(exactly = 0) { enrolledRepo.removeRecordOfPairing(any(), any()) }
        verify(exactly = 0) { pairedRepo.removeDevice(any()) }
        verify(exactly = 0) { pairedRepo.removeDevice(any(), any()) }
        verify(exactly = 0) {
            AuditLogger.logDeviceEnrollmentRefused(
                deviceId = any(), deviceName = any(), refusalCase = any(), detail = any()
            )
        }
    }

    /** Runs [ceremony], which must fail with an [IllegalStateException], and returns that failure. */
    private fun failureOf(ceremony: TcgEnrollmentCeremony): IllegalStateException =
        assertThrows(IllegalStateException::class.java) {
            runBlocking { ceremony.run(DEVICE_KEY, DEVICE_NAME) }
        }

    /** The refusal is audited once and handed to the store once. */
    private fun assertRefusedOnce(detail: String) {
        verify(exactly = 1) {
            AuditLogger.logDeviceEnrollmentRefused(
                deviceId = DEVICE_KEY, deviceName = DEVICE_NAME, refusalCase = any(),
                detail = match { it.contains(detail) }
            )
        }
        verify(exactly = 1) {
            enrolledRepo.recordRefusal(match { it.deviceId == DEVICE_KEY && it.refusal.detail.contains(detail) })
        }
    }

    @Test
    fun `an enrolled record that cannot be removed does not cost the refusal or the unpairing`() {
        every {
            pairedRepo.updateDeviceIDevID(any(), any(), any(), any(), any(), any(), any())
        } throws IllegalStateException("store unavailable")
        every { enrolledRepo.removeRecordOfPairing(any(), any()) } throws SecurityException("devices unreadable")

        val failure = failureOf(ceremony(SoftwareTpm(), onboardingRequired = true))

        assertEquals("store unavailable", failure.message)
        assertRefusedOnce("store unavailable")
        verify(exactly = 1) { pairedRepo.removeDevice(DEVICE_KEY, any()) }
    }

    @Test
    fun `with onboarding required an enrollment that cannot be stored is refused and unpaired`() {
        every { enrolledRepo.enroll(any()) } throws IllegalStateException("devices unreadable")

        val failure = failureOf(ceremony(SoftwareTpm(), onboardingRequired = true))

        assertEquals("devices unreadable", failure.message)
        assertRefusedOnce("devices unreadable")
        // enroll stored nothing, so there is no record to remove.
        verify(exactly = 0) { enrolledRepo.removeDevice(any()) }
        verify(exactly = 0) { enrolledRepo.removeRecordOfPairing(any(), any()) }
        verify(exactly = 1) { pairedRepo.removeDevice(DEVICE_KEY, any()) }
    }

    @Test
    fun `a refusal that cannot be stored still ends enrollment as a refusal, audited once`() {
        every { enrolledRepo.recordRefusal(any()) } throws SecurityException("refusals unreadable")

        for (onboardingRequired in listOf(false, true)) {
            clearMocks(pairedRepo, answers = false)
            clearMocks(enrolledRepo, answers = false)
            clearMocks(AuditLogger, answers = false)

            val refused = assertThrows(EnrollmentRefusedException::class.java) {
                runBlocking {
                    ceremony(SoftwareTpm(), stored = false, onboardingRequired = onboardingRequired)
                        .run(DEVICE_KEY, DEVICE_NAME)
                }
            }

            assertTrue(refused.refusal.detail, refused.refusal.detail.contains("did not store"))
            verify(exactly = 1) {
                AuditLogger.logDeviceEnrollmentRefused(
                    deviceId = any(), deviceName = any(), refusalCase = any(), detail = any()
                )
            }
            assertRefusedOnce("did not store")
            verify(exactly = if (onboardingRequired) 1 else 0) { pairedRepo.removeDevice(DEVICE_KEY, any()) }
        }
    }

    @Test
    fun `a desktop that cannot be unpaired does not replace the ceremony's own failure`() {
        val unpairing = SecurityException("paired devices unreadable")
        every { pairedRepo.removeDevice(any(), any()) } throws unpairing

        val refused = assertThrows(EnrollmentRefusedException::class.java) {
            runBlocking {
                ceremony(SoftwareTpm(), stored = false, onboardingRequired = true).run(DEVICE_KEY, DEVICE_NAME)
            }
        }
        assertEquals(listOf<Throwable>(unpairing), refused.suppressed.toList())

        every {
            pairedRepo.updateDeviceIDevID(any(), any(), any(), any(), any(), any(), any())
        } throws IllegalStateException("store unavailable")
        val failure = failureOf(ceremony(SoftwareTpm(), onboardingRequired = true))
        assertEquals("store unavailable", failure.message)
        assertEquals(listOf<Throwable>(unpairing), failure.suppressed.toList())
    }

    @Test
    fun `a ceremony runs once, and a second run changes nothing`() {
        val ceremony = ceremony(SoftwareTpm(), onboardingRequired = true)
        runBlocking { ceremony.run(DEVICE_KEY, DEVICE_NAME) }
        val asked = methods.toList()

        failureOf(ceremony)

        assertEquals("no further request", asked, methods)
        verify(exactly = 1) { enrolledRepo.enroll(any()) }
        verify(exactly = 0) { enrolledRepo.removeDevice(any()) }
        verify(exactly = 0) { enrolledRepo.removeRecordOfPairing(any(), any()) }
        verify(exactly = 0) { enrolledRepo.recordRefusal(any()) }
        verify(exactly = 0) { pairedRepo.removeDevice(any()) }
        verify(exactly = 0) { pairedRepo.removeDevice(any(), any()) }
        verify(exactly = 0) {
            AuditLogger.logDeviceEnrollmentRefused(
                deviceId = any(), deviceName = any(), refusalCase = any(), detail = any()
            )
        }
    }

    // ---------------------------------------------------------------
    // A failure and the pairing it belongs to
    // ---------------------------------------------------------------

    /** Unpairs the desktop and pairs it again, as a user does while a ceremony still runs. */
    private fun pairAgain(store: PairedDeviceRepository) {
        store.removeDevice(DEVICE_KEY)
        store.addDevice(publicKeyHex = DEVICE_KEY, deviceName = DEVICE_NAME)
    }

    /** The desktop is still paired, in the pairing after [first], and only the audit log names the failure. */
    private fun assertLaterPairingUntouched(store: PairedDeviceRepository, first: Long, detail: String) {
        assertEquals("the later pairing stays", first + 1, store.pairingGeneration(DEVICE_KEY))
        assertNotNull(store.getDevice(DEVICE_KEY))
        verify(exactly = 1) {
            AuditLogger.logDeviceEnrollmentRefused(
                deviceId = DEVICE_KEY, deviceName = DEVICE_NAME, refusalCase = any(),
                detail = match { it.contains(detail) }
            )
        }
        verify(exactly = 0) { enrolledRepo.recordRefusal(any()) }
        verify(exactly = 0) { enrolledRepo.removeDevice(any()) }
    }

    @Test
    fun `a refusal leaves a later pairing of the desktop in place`() {
        val store = pairedStore()
        val first = store.pairingGeneration(DEVICE_KEY)!!
        every { ca.getCABundle() } answers {
            pairAgain(store)
            CA_BUNDLE
        }

        val refused = assertThrows(EnrollmentRefusedException::class.java) {
            runBlocking {
                ceremony(SoftwareTpm(), stored = false, onboardingRequired = true, paired = store)
                    .run(DEVICE_KEY, DEVICE_NAME)
            }
        }

        assertTrue(refused.refusal.detail, refused.refusal.detail.contains("did not store"))
        assertLaterPairingUntouched(store, first, "did not store")
        verify(exactly = 0) { enrolledRepo.removeRecordOfPairing(any(), any()) }
    }

    @Test
    fun `another failure leaves a later pairing of the desktop in place`() {
        val store = pairedStore()
        val first = store.pairingGeneration(DEVICE_KEY)!!
        val ceremony = ceremony(
            SoftwareTpm(),
            isCurrent = {
                pairAgain(store)
                false
            },
            onboardingRequired = true,
            paired = store
        )

        assertThrows(PeerNotPairedException::class.java) {
            runBlocking { ceremony.run(DEVICE_KEY, DEVICE_NAME) }
        }

        assertLaterPairingUntouched(store, first, "did not complete")
        verify(exactly = 0) { enrolledRepo.removeRecordOfPairing(any(), any()) }
    }

    /**
     * Runs a ceremony over real stores that enrolls the desktop and then
     * fails, after the desktop was paired again and [inLaterPairing] ran with
     * the enrolled-device store and the later pairing's number. The later
     * pairing keeps its paired record and gets no refusal. Returns the
     * enrolled-device store.
     */
    private fun enrolledAfterLateFailure(
        inLaterPairing: (EnrolledDeviceRepository, Long) -> Unit = { _, _ -> }
    ): EnrolledDeviceRepository {
        val store = pairedStore()
        val enrolled = EnrolledDeviceRepository(InMemorySharedPreferences())
        val first = store.pairingGeneration(DEVICE_KEY)!!
        val thrown = IllegalStateException("audit unavailable")
        every { AuditLogger.logDeviceAttested(any(), any(), any(), any()) } answers {
            assertEquals("the ceremony enrolled", first, enrolled.getDevice(DEVICE_KEY)?.enrolledInPairing)
            pairAgain(store)
            inLaterPairing(enrolled, first + 1)
            throw thrown
        }

        val failure = failureOf(
            ceremony(SoftwareTpm(), onboardingRequired = true, paired = store, enrolled = enrolled)
        )

        assertSame("the original exception reaches the caller", thrown, failure)
        assertLaterPairingUntouched(store, first, "audit unavailable")
        assertNull(enrolled.lastRefusal(DEVICE_KEY))
        return enrolled
    }

    @Test
    fun `a failure after enrolling removes its own record also when the desktop was paired again`() {
        assertEquals(emptyList<EnrolledDevice>(), enrolledAfterLateFailure().getAllDevices())
    }

    @Test
    fun `a failure after enrolling leaves the enrolled record to a later pairing`() {
        var later: Long? = null
        val enrolled = enrolledAfterLateFailure { devices, pairing ->
            later = pairing
            devices.enroll(devices.getDevice(DEVICE_KEY)!!.copy(enrolledInPairing = pairing))
        }

        assertNotNull(later)
        assertEquals(listOf(later), enrolled.getAllDevices().map { it.enrolledInPairing })
    }

    @Test
    fun `a failure in the desktop's own pairing refuses and unpairs it`() {
        val store = pairedStore()

        assertThrows(EnrollmentRefusedException::class.java) {
            runBlocking {
                ceremony(SoftwareTpm(), stored = false, onboardingRequired = true, paired = store)
                    .run(DEVICE_KEY, DEVICE_NAME)
            }
        }

        assertRefusedOnce("did not store")
        assertNull(store.pairingGeneration(DEVICE_KEY))
    }

    @Test
    fun `a failure for a desktop unpaired and not paired again is still a refusal`() {
        val store = pairedStore()
        val ceremony = ceremony(
            SoftwareTpm(),
            isCurrent = {
                store.removeDevice(DEVICE_KEY)
                false
            },
            onboardingRequired = true,
            paired = store
        )

        assertThrows(PeerNotPairedException::class.java) {
            runBlocking { ceremony.run(DEVICE_KEY, DEVICE_NAME) }
        }

        assertRefusedOnce("did not complete")
        assertNull(store.pairingGeneration(DEVICE_KEY))
    }

    @Test
    fun `a desktop whose pairing was not known at the start is unpaired by the pairing its approval wrote`() {
        // Known only once the desktop has been asked for something.
        every { pairedRepo.pairingGeneration(DEVICE_KEY) } answers {
            if (methods.isEmpty()) null else APPROVED_PAIRING
        }

        assertThrows(EnrollmentRefusedException::class.java) {
            runBlocking {
                ceremony(SoftwareTpm(), stored = false, onboardingRequired = true).run(DEVICE_KEY, DEVICE_NAME)
            }
        }

        assertRefusedOnce("did not store")
        verify(exactly = 1) { pairedRepo.removeDevice(DEVICE_KEY, APPROVED_PAIRING) }
        verify(exactly = 0) { pairedRepo.removeDevice(any()) }
    }

    @Test
    fun `a desktop paired again before its ceremony starts keeps the later pairing`() {
        val store = pairedStore()
        val first = store.pairingGeneration(DEVICE_KEY)!!
        val ceremony = ceremony(SoftwareTpm(), stored = false, onboardingRequired = true, paired = store)
        pairAgain(store)

        assertThrows(EnrollmentRefusedException::class.java) {
            runBlocking { ceremony.run(DEVICE_KEY, DEVICE_NAME) }
        }

        assertLaterPairingUntouched(store, first, "did not store")
    }

    @Test
    fun `a pairing that cannot be read at the failure does not keep the desktop paired`() {
        every { pairedRepo.pairingGeneration(DEVICE_KEY) } answers {
            if (methods.isEmpty()) 7L else throw SecurityException("paired devices unreadable")
        }

        assertThrows(EnrollmentRefusedException::class.java) {
            runBlocking {
                ceremony(SoftwareTpm(), stored = false, onboardingRequired = true).run(DEVICE_KEY, DEVICE_NAME)
            }
        }

        assertRefusedOnce("did not store")
        verify(exactly = 1) { pairedRepo.removeDevice(DEVICE_KEY, 7L) }
    }

    @Test
    fun `a TPM with an ECC P-256 endorsement key is challenged and enrolled`() =
        assertEnrolled(SoftwareTpm(ecEndorsementKey = true, ecCurve = "secp256r1"))

    @Test
    fun `a TPM with an ECC P-384 endorsement key is challenged and enrolled`() =
        assertEnrolled(SoftwareTpm(ecEndorsementKey = true, ecCurve = "secp384r1"))

    @Test
    fun `a TPM with an RSA 3072 endorsement key is challenged and enrolled`() =
        assertEnrolled(SoftwareTpm(ekRsaBits = 3072))

    @Test
    fun `a TPM with an RSA 4096 endorsement key is challenged and enrolled`() =
        assertEnrolled(SoftwareTpm(ekRsaBits = 4096))

    @Test
    fun `a desktop that sends its TPM's TPMT_SIGNATUREs is enrolled`() =
        // The certification, the CSR self-signature and the quote arrive as
        // the TPM returned them, not as bare signatures.
        assertEnrolled(SoftwareTpm(tpmtSignatures = true))

    @Test
    fun `a desktop whose TPM signs RSA-PSS with the largest salt is enrolled`() =
        // The certification and the quote carry the largest salt the IAK's
        // modulus allows, not the digest-length one.
        assertEnrolled(SoftwareTpm(pssMaxSalt = true))

    /** Runs the ceremony against [tpm] under [policy] and checks it activated and was enrolled. */
    private fun assertEnrolled(tpm: SoftwareTpm, policy: EffectivePolicy = EffectivePolicy.None) {
        val enrolled = slot<EnrolledDevice>()
        every { enrolledRepo.enroll(capture(enrolled)) } just Runs

        runBlocking { ceremony(tpm, policy = { policy }).run(DEVICE_KEY, DEVICE_NAME) }

        assertEquals(
            listOf(
                MethodNames.REMOTE_GET_TCG_CSR_IDEVID,
                MethodNames.REMOTE_ACTIVATE_CREDENTIAL,
                MethodNames.REMOTE_GET_ATTESTATION_QUOTE,
                MethodNames.REMOTE_STORE_ENROLLMENT_CERTS
            ),
            methods
        )
        assertEquals(2, issued.size)
        assertArrayEquals(tpm.ekCertificate.encoded, enrolled.captured.ekCertificateDER)
        assertEquals(TcgEnrollmentCeremony.TRUST_LEVEL_FULL_ATTESTATION, enrolled.captured.trustLevel)
        verify(exactly = 1) { AuditLogger.logDeviceAttested(DEVICE_KEY, DEVICE_NAME, any(), any()) }
        verify(exactly = 0) { enrolledRepo.recordRefusal(any()) }
    }

    // ---------------------------------------------------------------
    // How long the certificates are valid
    // ---------------------------------------------------------------

    /** Runs [block] with the real settings, kept in a file of their own. */
    private fun withSettings(block: suspend (TrustedComputingSettingsRepository) -> Unit) = runBlocking {
        every { AuditLogger.logSettingsChanged(any(), any(), any()) } just Runs
        val job = Job()
        val file = tempFolder.newFolder().resolve("trusted_computing.preferences_pb")
        val store = PreferenceDataStoreFactory.create(scope = CoroutineScope(Dispatchers.IO + job)) { file }
        try {
            block(TrustedComputingSettingsRepository(store))
        } finally {
            job.cancelAndJoin()
        }
    }

    private fun daysOf(certificate: X509Certificate): Long {
        val valid = Duration.between(certificate.notBefore.toInstant(), certificate.notAfter.toInstant())
        assertEquals("whole days", Duration.ofDays(valid.toDays()), valid)
        return valid.toDays()
    }

    @Test
    fun `the certificates of a desktop's TPM keys are valid for one year by default`() = withSettings { settings ->
        val sent = certificatesFrom(
            InMemoryAuthority(mockk()), SoftwareTpm(),
            tpmCertificateDays = { settings.getSettings().tpmCertificateDays }
        )

        assertEquals(365L, daysOf(sent.iak))
        assertEquals(365L, daysOf(sent.idevid))
    }

    @Test
    fun `a changed number of days is used by the next enrollment`() = withSettings { settings ->
        val authority = InMemoryAuthority(mockk())
        for (days in listOf(30, 400, 1)) {
            settings.updateTpmCertificateDays(days)

            val sent = certificatesFrom(
                authority, SoftwareTpm(),
                tpmCertificateDays = { settings.getSettings().tpmCertificateDays }
            )

            assertEquals(days.toLong(), daysOf(sent.iak))
            assertEquals(days.toLong(), daysOf(sent.idevid))
        }
    }

    @Test
    fun `a certificate issued before the change keeps its dates`() = withSettings { settings ->
        val authority = InMemoryAuthority(mockk())
        val laterKey = "d4c3b2a1"
        val paired = pairedStore().apply { addDevice(publicKeyHex = laterKey, deviceName = "later") }
        val first = certificatesFrom(
            authority, SoftwareTpm(), paired = paired,
            tpmCertificateDays = { settings.getSettings().tpmCertificateDays }
        )
        val before = paired.getDevice(DEVICE_KEY)

        settings.updateTpmCertificateDays(30)
        val second = certificatesFrom(
            authority, SoftwareTpm(), paired = paired, deviceKey = laterKey,
            tpmCertificateDays = { settings.getSettings().tpmCertificateDays }
        )

        assertEquals(30L, daysOf(second.idevid))
        val kept = requireNotNull(paired.getDevice(DEVICE_KEY))
        assertEquals("the whole record stays", before, kept)
        val certificate = parse(requireNotNull(kept.idevidCertificateDER))
        assertEquals(first.idevid, certificate)
        assertEquals(365L, daysOf(certificate))
        // The record's date has milliseconds, the certificate's has none.
        assertEquals(certificate.notAfter.time / 1000, requireNotNull(kept.idevidNotAfter) / 1000)
        assertEquals(
            second.idevid.notAfter.time / 1000, requireNotNull(paired.getDevice(laterKey)?.idevidNotAfter) / 1000
        )
    }

    @Test
    fun `a validity past the authority's end is cut to it`() = withSettings { settings ->
        val authority = InMemoryAuthority(mockk())
        for (days in listOf(5000, Int.MAX_VALUE)) {
            settings.updateTpmCertificateDays(days)

            val sent = certificatesFrom(
                authority, SoftwareTpm(),
                tpmCertificateDays = { settings.getSettings().tpmCertificateDays }
            )

            assertEquals(authority.intermediate.notAfter, sent.iak.notAfter)
            assertEquals(authority.intermediate.notAfter, sent.idevid.notAfter)
        }
    }

    @Test
    fun `both certificates of one enrollment have the same validity when the setting changes during it`() {
        var reads = 0
        val ceremony = ceremony(
            SoftwareTpm(),
            tpmCertificateDays = {
                reads++
                assertEquals("read once everything is checked", MethodNames.REMOTE_GET_ATTESTATION_QUOTE, methods.last())
                // The setting changes as soon as the first certificate is issued.
                if (issued.isEmpty()) 30 else 90
            }
        )

        runBlocking { ceremony.run(DEVICE_KEY, DEVICE_NAME) }

        assertEquals(listOf(30, 30), issued.map { it.second.validityDays })
        assertEquals(1, reads)
    }

    // ---------------------------------------------------------------
    // The device name in the certificates
    // ---------------------------------------------------------------

    /** The certificates one ceremony sent to the desktop. */
    private class SentCertificates(val iak: X509Certificate, val idevid: X509Certificate)

    private fun parse(der: ByteArray) = CertificateFactory.getInstance("X.509")
        .generateCertificate(ByteArrayInputStream(der)) as X509Certificate

    /** Runs the ceremony of [tpm] with [authority] signing, and returns what the desktop got. */
    private fun certificatesFrom(
        authority: InMemoryAuthority,
        tpm: SoftwareTpm,
        deviceName: String = DEVICE_NAME,
        reply: Map<String, String> = emptyMap(),
        tpmCertificateDays: suspend () -> Int = { CertificateProfile.DEFAULT_TPM_CERTIFICATE_DAYS },
        deviceKey: String = DEVICE_KEY,
        paired: PairedDeviceRepository = pairedRepo
    ): SentCertificates {
        every { AuditLogger.logCertificateIssued(any(), any(), any()) } just Runs
        runBlocking {
            ceremony(
                tpm, reply = reply, issuer = authority.ca, tpmCertificateDays = tpmCertificateDays, paired = paired
            ).run(deviceKey, deviceName)
        }
        val sent = requireNotNull(storeParams)
        return SentCertificates(iak = parse(sent.iakCert), idevid = parse(sent.idevidCert))
    }

    private fun deviceNameIn(certificate: X509Certificate): List<GeneralName> =
        GeneralNames.fromExtensions(
            JcaX509CertificateHolder(certificate).extensions, Extension.subjectAlternativeName
        ).names.toList()

    private fun hexOf(bytes: ByteArray) = bytes.joinToString("") { "%02x".format(it) }

    /** The type and the decoded value of the two otherName entries, the only names in [certificate]. */
    private fun otherNamesIn(certificate: X509Certificate): List<Pair<String, ASN1Sequence>> {
        val names = deviceNameIn(certificate)
        assertEquals(listOf(GeneralName.otherName, GeneralName.otherName), names.map { it.tagNo })
        return names.map {
            val otherName = ASN1Sequence.getInstance(it.name)
            val value = ASN1TaggedObject.getInstance(otherName.getObjectAt(1)).explicitBaseObject
            otherName.getObjectAt(0).toString() to ASN1Sequence.getInstance(value)
        }
    }

    @Test
    fun `both certificates name the TPM of the verified endorsement certificate`() {
        val tpm = SoftwareTpm()
        val authority = InMemoryAuthority(mockk())

        val sent = certificatesFrom(authority, tpm)

        val ek = JcaX509CertificateHolder(tpm.ekCertificate)
        val vendor = GeneralNames.fromExtensions(ek.extensions, Extension.subjectAlternativeName).names
            .first { it.tagNo == GeneralName.directoryName }
            .let { X500Name.getInstance(it.name).getRDNs(ASN1ObjectIdentifier("2.23.133.2.1")) }
            .single().first.value.toString()
        val serial = listOf(
            vendor,
            hexOf(AuthorityKeyIdentifier.fromExtensions(ek.extensions).keyIdentifierOctets).uppercase(),
            tpm.ekCertificate.serialNumber.toString(16).uppercase().let { if (it.length % 2 == 0) it else "0$it" }
        ).joinToString(":")
        val digest = hexOf(MessageDigest.getInstance("SHA-256").digest(tpm.ekCertificate.encoded))
        for (certificate in listOf(sent.iak, sent.idevid)) {
            val (hardwareModule, permanentIdentifier) = otherNamesIn(certificate)
            assertEquals("1.3.6.1.5.5.7.8.4", hardwareModule.first)
            assertEquals("2.23.133.1.2", hardwareModule.second.getObjectAt(0).toString())
            val serialText = ASN1OctetString.getInstance(hardwareModule.second.getObjectAt(1)).octets
            assertEquals(serial, String(serialText, Charsets.US_ASCII))
            assertEquals("1.3.6.1.5.5.7.8.3", permanentIdentifier.first)
            assertEquals(digest, ASN1UTF8String.getInstance(permanentIdentifier.second.getObjectAt(0)).string)
            assertEquals("2.23.133.12.1", permanentIdentifier.second.getObjectAt(1).toString())
        }
        assertArrayEquals(tpm.iakKeys.public.encoded, sent.iak.publicKey.encoded)
        assertArrayEquals(tpm.idevidKeys.public.encoded, sent.idevid.publicKey.encoded)
        TcgIdentityPair.check(sent.idevid, sent.iak, authority.intermediate, authority.root)
    }

    @Test
    fun `a name the desktop sends changes nothing in the certificates' device name`() {
        val tpm = SoftwareTpm()
        val authority = InMemoryAuthority(mockk())
        val claim = "id:FFFFFFFF:00:01"
        val (certifyInfo, certifySig) = tpm.certify()
        val contents = TpmTestStructures.csrContents(
            prodModel = claim.toByteArray(),
            prodSerial = claim.toByteArray(),
            ekCert = tpm.ekCertificate.encoded,
            attestPub = tpm.iakPublicArea,
            signingPub = tpm.idevidPublicArea,
            sgnCertifyInfo = certifyInfo,
            sgnCertifyInfoSig = certifySig
        )
        val selfSignature = Signature.getInstance("SHA256withRSA").apply {
            initSign(tpm.idevidKeys.private)
            update(contents)
        }.sign()
        val claiming = tpm.enrollmentPackage().copy(
            csr = TpmTestStructures.packCsr(contents, selfSignature),
            platformManufacturer = claim,
            platformModel = claim,
            platformSerial = claim
        ).toJson()

        val sent = certificatesFrom(
            authority, tpm, deviceName = claim,
            reply = mapOf(MethodNames.REMOTE_GET_TCG_CSR_IDEVID to claiming.toString())
        )

        val expected = TcgDeviceIdentityName(tpm.ekCertificate).toGeneralNames()
        assertEquals(expected, deviceNameIn(sent.iak))
        assertEquals(expected, deviceNameIn(sent.idevid))
        TcgIdentityPair.check(sent.idevid, sent.iak, authority.intermediate, authority.root)
    }

    /** [tpm]'s EK certificate is trusted but cannot name it: refused with [reason], and no challenge sent. */
    private fun assertRefusedWithoutAName(tpm: SoftwareTpm, reason: String) {
        assertRefusedWith(
            tpm,
            EnrollmentRefusal.UntrustedEndorsement::class.java,
            detail = "the EK certificate does not name its TPM: $reason"
        )
        assertEquals(listOf(MethodNames.REMOTE_GET_TCG_CSR_IDEVID), methods)
        assertEquals(listOf("getTCGCSRIDevID"), tpm.calls)
    }

    @Test
    fun `an endorsement certificate without a vendor is refused before a challenge`() =
        assertRefusedWithoutAName(SoftwareTpm(ekVendor = null), "it names no TPM manufacturer")

    @Test
    fun `an endorsement certificate without a key identifier is refused before a challenge`() =
        assertRefusedWithoutAName(SoftwareTpm(ekKeyIdentifier = false), "it has no authority key identifier")

    @Test
    fun `an endorsement certificate without a positive serial number is refused before a challenge`() =
        assertRefusedWithoutAName(SoftwareTpm(ekSerial = BigInteger.ZERO), "it has no positive serial number")

    // ---------------------------------------------------------------
    // Refusals
    // ---------------------------------------------------------------

    @Test
    fun `a TPM whose vendor is not in the trust store is refused before any challenge`() {
        val tpm = SoftwareTpm()
        // Another CA under the vendor's name: only its key tells them apart.
        val stranger = vendorCa(tpm, TpmTestStructures.generateRsaKeyPair())

        assertRefusedWith(tpm, EnrollmentRefusal.UntrustedEndorsement::class.java, trusted = stranger)
        assertEquals(listOf(MethodNames.REMOTE_GET_TCG_CSR_IDEVID), methods)

        // The same TPM is enrolled once the store holds its vendor.
        runBlocking { ceremony(tpm).run(DEVICE_KEY, DEVICE_NAME) }
        assertEquals(2, issued.size)
        verify(exactly = 1) { enrolledRepo.enroll(any()) }
    }

    @Test
    fun `an activation answered with the wrong secret is refused`() =
        assertRefused(SoftwareTpm(wrongActivationSecret = true), EnrollmentRefusal.ActivationMismatch::class.java)

    @Test
    fun `an RSA 1024 endorsement key is outside the EK templates and is refused`() {
        assertRefused(
            SoftwareTpm(ekRsaBits = 1024),
            EnrollmentRefusal.ActivationUnsupported::class.java,
            detail = "endorsement key size 1024"
        )
        // Refused before any challenge was put to the device.
        assertEquals(listOf(MethodNames.REMOTE_GET_TCG_CSR_IDEVID), methods)
    }

    @Test
    fun `a quote echoing another nonce is refused`() =
        assertRefused(
            SoftwareTpm(quoteNonceOverride = ByteArray(32) { 0x5A }),
            EnrollmentRefusal.QuoteInvalid::class.java
        )

    @Test
    fun `a quote omitting a requested PCR is refused`() =
        assertRefused(
            SoftwareTpm(quoteDropIndex = 3),
            EnrollmentRefusal.QuoteInvalid::class.java,
            // The quote's own digest would also fail; the omission is caught first.
            detail = "omits PCRs [3]"
        )

    @Test
    fun `a quote with no PCR values is refused`() =
        assertRefused(SoftwareTpm(quoteNoPcrs = true), EnrollmentRefusal.QuoteInvalid::class.java)

    // ---------------------------------------------------------------
    // The PCR bank of the quote
    // ---------------------------------------------------------------

    private fun allowing(vararg banks: String) = appliedPolicy(PhonePolicy(allowedPcrBanks = setOf(*banks)))

    /** The state before any ceremony, for a test that runs several. */
    private fun forgetEarlierCeremonies() {
        clearMocks(enrolledRepo, pairedRepo, AuditLogger, answers = false)
        issued.clear()
        methods.clear()
        storeParams = null
    }

    /** A desktop that quotes [bank] is refused under [policy] with [detail], stored, before its TPM is asked anything. */
    private fun assertBankRefused(bank: String, policy: EffectivePolicy, detail: String) {
        forgetEarlierCeremonies()

        val refusal = assertRefusedWith(
            EnrolledDesktop.tpmQuoting(bank), EnrollmentRefusal.QuoteInvalid::class.java, policy = { policy }
        )

        assertEquals("$bank under $policy", detail, refusal.detail)
        assertEquals(
            "$bank under $policy: neither the activation nor a quote is asked for",
            listOf(MethodNames.REMOTE_GET_TCG_CSR_IDEVID),
            methods
        )
        verify(exactly = 1) { enrolledRepo.recordRefusal(match { it.refusal == refusal }) }
    }

    @Test
    fun `without a policy and without the field a quote over each SHA-2 bank is accepted`() {
        listOf(EffectivePolicy.None, appliedPolicy(PhonePolicy())).forEach { policy ->
            listOf("sha256", "sha384", "sha512").forEach { bank ->
                forgetEarlierCeremonies()
                assertEnrolled(EnrolledDesktop.tpmQuoting(bank), policy)
            }
        }
    }

    @Test
    fun `a policy that allows SHA-384 alone refuses a SHA-256 quote and accepts a SHA-384 one`() {
        assertBankRefused(
            "sha256", allowing("sha384"), "quote bank sha256 is not allowed by the policy (allowed: sha384)"
        )

        forgetEarlierCeremonies()
        assertEnrolled(EnrolledDesktop.tpmQuoting("sha384"), allowing("sha384"))
    }

    @Test
    fun `a desktop that quotes the SHA-1 bank is refused under every policy`() {
        val policies = listOf(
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
        )
        policies.forEach { assertBankRefused("sha1", it, "quote bank sha1 is never accepted") }
    }

    @Test
    fun `a policy that cannot be read allows no bank`() {
        listOf("sha256", "sha384", "sha512").forEach { bank ->
            assertBankRefused(
                bank,
                EffectivePolicy.Unreadable,
                "quote bank $bank is not allowed: the policy cannot be read, so no bank is"
            )
        }
    }

    @Test
    fun `a desktop whose attestation key has no PCR bank is refused before a challenge`() {
        val tpm = SoftwareTpm()
        // The package is sound and signed; only the IAK names itself with SM3-256.
        val iakArea = TpmTestStructures.rsaPublicArea(
            tpm.iakKeys.public as RSAPublicKey,
            TpmTestStructures.IAK_ATTRIBUTES,
            nameAlg = 0x0012,
            scheme = TpmAlg.RSAPSS
        )
        val (certifyInfo, certifySig) = tpm.certify()
        val contents = TpmTestStructures.csrContents(
            ekCert = tpm.ekCertificate.encoded,
            attestPub = iakArea,
            signingPub = tpm.idevidPublicArea,
            sgnCertifyInfo = certifyInfo,
            sgnCertifyInfoSig = certifySig
        )
        val selfSignature = Signature.getInstance("SHA256withRSA").apply {
            initSign(tpm.idevidKeys.private)
            update(contents)
        }.sign()
        val noBank = tpm.enrollmentPackage().copy(
            csr = TpmTestStructures.packCsr(contents, selfSignature),
            iakPublicKey = iakArea
        ).toJson()

        val refusal = assertRefusedWith(
            tpm,
            EnrollmentRefusal.MalformedPackage::class.java,
            reply = mapOf(MethodNames.REMOTE_GET_TCG_CSR_IDEVID to noBank.toString())
        )

        assertEquals("IAK names itself with hash 0x0012, which has no PCR bank", refusal.detail)
        assertEquals(
            "neither the activation nor a quote is asked for",
            listOf(MethodNames.REMOTE_GET_TCG_CSR_IDEVID),
            methods
        )
    }

    @Test
    fun `a policy that stops allowing the bank after the activation is refused before the quote`() {
        val refusal = assertRefusedWith(
            SoftwareTpm(),
            EnrollmentRefusal.QuoteInvalid::class.java,
            policy = {
                if (MethodNames.REMOTE_ACTIVATE_CREDENTIAL in methods) allowing("sha384") else allowing("sha256")
            }
        )

        assertEquals("quote bank sha256 is not allowed by the policy (allowed: sha384)", refusal.detail)
        assertEquals(
            "the activation is asked for, and no quote",
            listOf(MethodNames.REMOTE_GET_TCG_CSR_IDEVID, MethodNames.REMOTE_ACTIVATE_CREDENTIAL),
            methods
        )
    }

    @Test
    fun `an untrusted endorsement is the refusal also when the bank is not allowed`() {
        val tpm = EnrolledDesktop.tpmQuoting("sha1")

        assertRefusedWith(
            tpm,
            EnrollmentRefusal.UntrustedEndorsement::class.java,
            trusted = vendorCa(tpm, TpmTestStructures.generateRsaKeyPair())
        )
    }

    @Test
    fun `a bank that is not allowed is the refusal also when the trusted endorsement key is too small`() {
        // The verifier trusts this key's certificate; only its size is outside the EK templates.
        val refusal = assertRefusedWith(
            SoftwareTpm(ekRsaBits = 1024),
            EnrollmentRefusal.QuoteInvalid::class.java,
            policy = { allowing("sha384") }
        )

        assertEquals("quote bank sha256 is not allowed by the policy (allowed: sha384)", refusal.detail)
        assertEquals(
            "neither the activation nor a quote is asked for",
            listOf(MethodNames.REMOTE_GET_TCG_CSR_IDEVID),
            methods
        )
        verify(exactly = 1) { enrolledRepo.recordRefusal(any()) }
        verify(exactly = 1) { enrolledRepo.recordRefusal(match { it.refusal == refusal }) }
    }

    @Test
    fun `an IDevID certified by a key other than the IAK is refused`() =
        assertRefused(SoftwareTpm(certifiedByStranger = true), EnrollmentRefusal.SigningKeyNotCertified::class.java)

    @Test
    fun `an IAK public area that disagrees with the CSR is refused`() =
        assertRefused(SoftwareTpm(iakAreaDiffers = true), EnrollmentRefusal.MalformedPackage::class.java)

    @Test
    fun `an IDevID public area that disagrees with the CSR is refused`() =
        assertRefused(SoftwareTpm(idevidAreaDiffers = true), EnrollmentRefusal.MalformedPackage::class.java)

    @Test
    fun `a desktop unpaired during the ceremony is issued nothing`() {
        try {
            runBlocking { ceremony(SoftwareTpm(), isCurrent = { false }).run(DEVICE_KEY, DEVICE_NAME) }
            fail("an unpaired desktop must not be enrolled")
        } catch (e: PeerNotPairedException) {
            // expected
        }
        assertEquals(0, issued.size)
        assertNull(storeParams)
        verify(exactly = 0) { enrolledRepo.enroll(any()) }
        verify(exactly = 0) { pairedRepo.updateDeviceIDevID(any(), any(), any(), any(), any(), any(), any()) }
    }

    @Test
    fun `with onboarding required a ceremony cancelled before enroll refuses and unpairs the desktop`() {
        try {
            runBlocking {
                ceremony(
                    SoftwareTpm(),
                    failOn = mapOf(
                        MethodNames.REMOTE_ACTIVATE_CREDENTIAL to kotlinx.coroutines.CancellationException("unpaired")
                    ),
                    onboardingRequired = true
                ).run(DEVICE_KEY, DEVICE_NAME)
            }
            fail("the cancellation must propagate")
        } catch (e: kotlinx.coroutines.CancellationException) {
            assertEquals("unpaired", e.message)
        }

        assertEquals(0, issued.size)
        verify(exactly = 0) { enrolledRepo.enroll(any()) }
        verify(exactly = 0) { enrolledRepo.removeDevice(any()) }
        verify(exactly = 0) { enrolledRepo.removeRecordOfPairing(any(), any()) }
        verify(exactly = 1) { pairedRepo.removeDevice(DEVICE_KEY, any()) }
        verify(exactly = 1) {
            AuditLogger.logDeviceEnrollmentRefused(
                deviceId = DEVICE_KEY,
                deviceName = DEVICE_NAME,
                refusalCase = any(),
                detail = match { it.contains("did not complete") && it.contains("unpaired") }
            )
        }
        verify(exactly = 1) { enrolledRepo.recordRefusal(match { it.deviceId == DEVICE_KEY }) }
    }

    @Test
    fun `with onboarding required a desktop unpaired before enroll is refused and issued nothing`() {
        try {
            runBlocking {
                ceremony(SoftwareTpm(), isCurrent = { false }, onboardingRequired = true).run(DEVICE_KEY, DEVICE_NAME)
            }
            fail("an unpaired desktop must not be enrolled")
        } catch (e: PeerNotPairedException) {
            // expected
        }

        assertEquals(0, issued.size)
        assertNull(storeParams)
        verify(exactly = 0) { enrolledRepo.enroll(any()) }
        verify(exactly = 0) { enrolledRepo.removeDevice(any()) }
        verify(exactly = 0) { enrolledRepo.removeRecordOfPairing(any(), any()) }
        verify(exactly = 1) { pairedRepo.removeDevice(DEVICE_KEY, any()) }
        verify(exactly = 1) {
            AuditLogger.logDeviceEnrollmentRefused(
                deviceId = DEVICE_KEY,
                deviceName = DEVICE_NAME,
                refusalCase = any(),
                detail = match { it.contains("did not complete") }
            )
        }
        verify(exactly = 1) { enrolledRepo.recordRefusal(match { it.deviceId == DEVICE_KEY }) }
    }

    // ---------------------------------------------------------------
    // An xkms server configured during the ceremony
    // ---------------------------------------------------------------

    /** The full ceremony of a paired desktop, with a server configured once [method] was asked. */
    private fun runWithServerConfiguredAt(
        method: String,
        paired: PairedDeviceRepository,
        onboardingRequired: Boolean = false
    ) {
        try {
            runBlocking {
                ceremony(
                    SoftwareTpm(),
                    xkmsServerConfigured = { method in methods },
                    onboardingRequired = onboardingRequired,
                    paired = paired
                ).run(DEVICE_KEY, DEVICE_NAME)
            }
            fail("with an xkms server configured the ceremony must not complete")
        } catch (e: XkmsServerConfiguredException) {
            assertTrue("${e.message}", e.message!!.contains("xkms server is configured"))
        }
        assertEquals("the server is configured at the last request", method, methods.last())
    }

    /** Neither the enrollment list nor the paired record holds anything of the ceremony. */
    private fun assertNothingRecorded(paired: PairedDeviceRepository) {
        verify(exactly = 0) { enrolledRepo.enroll(any()) }
        verify(exactly = 0) { AuditLogger.logDeviceAttested(any(), any(), any(), any()) }
        val device = requireNotNull(paired.getDevice(DEVICE_KEY)) { "the desktop stays paired" }
        assertNull(device.idevidCertificateDER)
        assertNull(device.idevidTrustLevel)
        assertNull(device.lastAttestationTime)
    }

    @Test
    fun `with a server configured before the issuing step nothing is issued or recorded`() {
        val paired = pairedStore()

        runWithServerConfiguredAt(MethodNames.REMOTE_GET_ATTESTATION_QUOTE, paired)

        assertEquals(0, issued.size)
        assertNull("no certificate reaches the desktop", storeParams)
        assertNothingRecorded(paired)
    }

    @Test
    fun `the reading directly before the signing decides alone whether anything is issued`() {
        val paired = pairedStore()
        var readings = 0
        val ceremony = ceremony(
            SoftwareTpm(),
            xkmsServerConfigured = { error("asked before the certificates are issued") },
            daysToIssueFor = {
                readings++
                assertEquals("everything is checked", MethodNames.REMOTE_GET_ATTESTATION_QUOTE, methods.last())
                null
            },
            paired = paired
        )

        assertThrows(XkmsServerConfiguredException::class.java) {
            runBlocking { ceremony.run(DEVICE_KEY, DEVICE_NAME) }
        }

        assertEquals(1, readings)
        assertEquals(0, issued.size)
        assertNull("no certificate reaches the desktop", storeParams)
        assertFalse(MethodNames.REMOTE_STORE_ENROLLMENT_CERTS in methods)
        assertNothingRecorded(paired)
    }

    @Test
    fun `with a server configured while the certificates are issued the desktop is sent nothing`() {
        val paired = pairedStore()
        val ceremony = ceremony(SoftwareTpm(), xkmsServerConfigured = { issued.size == 2 }, paired = paired)

        assertThrows(XkmsServerConfiguredException::class.java) {
            runBlocking { ceremony.run(DEVICE_KEY, DEVICE_NAME) }
        }

        assertEquals(2, issued.size)
        assertNull("no certificate reaches the desktop", storeParams)
        assertFalse(MethodNames.REMOTE_STORE_ENROLLMENT_CERTS in methods)
        assertNothingRecorded(paired)
    }

    @Test
    fun `with a server configured between issuing and recording nothing is recorded`() {
        val paired = pairedStore()

        runWithServerConfiguredAt(MethodNames.REMOTE_STORE_ENROLLMENT_CERTS, paired)

        assertEquals(2, issued.size)
        assertNothingRecorded(paired)
    }

    @Test
    fun `with onboarding required a server configured before the issuing step refuses and unpairs the desktop`() {
        runWithServerConfiguredAt(MethodNames.REMOTE_GET_ATTESTATION_QUOTE, pairedRepo, onboardingRequired = true)

        assertEquals(0, issued.size)
        assertRefusedForTheServerAndUnpaired()
    }

    @Test
    fun `with onboarding required a server configured before recording refuses and unpairs the desktop`() {
        runWithServerConfiguredAt(MethodNames.REMOTE_STORE_ENROLLMENT_CERTS, pairedRepo, onboardingRequired = true)

        assertRefusedForTheServerAndUnpaired()
    }

    private fun assertRefusedForTheServerAndUnpaired() {
        verify(exactly = 0) { enrolledRepo.enroll(any()) }
        verify(exactly = 0) { pairedRepo.updateDeviceIDevID(any(), any(), any(), any(), any(), any(), any()) }
        verify(exactly = 1) { pairedRepo.removeDevice(DEVICE_KEY, any()) }
        verify(exactly = 1) {
            AuditLogger.logDeviceEnrollmentRefused(
                deviceId = DEVICE_KEY,
                deviceName = DEVICE_NAME,
                refusalCase = any(),
                detail = match { it.contains("xkms server is configured") }
            )
        }
        verify(exactly = 1) {
            enrolledRepo.recordRefusal(
                match { it.deviceId == DEVICE_KEY && it.refusal.detail.contains("xkms server is configured") }
            )
        }
    }

    @Test
    fun `a ceremony that cannot read whether a server is configured issues and records nothing`() {
        val paired = pairedStore()
        try {
            runBlocking {
                ceremony(
                    SoftwareTpm(),
                    xkmsServerConfigured = { throw java.io.IOException("settings unreadable") },
                    paired = paired
                ).run(DEVICE_KEY, DEVICE_NAME)
            }
            fail("unreadable settings must end the ceremony")
        } catch (e: java.io.IOException) {
            assertEquals("settings unreadable", e.message)
        }

        assertEquals(0, issued.size)
        assertNull(storeParams)
        assertNothingRecorded(paired)
    }

    // ---------------------------------------------------------------
    // Desktop error answers and unusable replies
    // ---------------------------------------------------------------

    private fun remoteError(code: Int, message: String) =
        ProtocolException("Remote error: $message", errorCode = code)

    @Test
    fun `a desktop with no TPM is refused as activation not completed`() {
        val refusal = assertRefusedWith(
            SoftwareTpm(),
            EnrollmentRefusal.ActivationUnsupported::class.java,
            failOn = mapOf(
                MethodNames.REMOTE_GET_TCG_CSR_IDEVID to
                    remoteError(ErrorCodes.ATTESTATION_UNSUPPORTED, "no TPM is configured on this host")
            )
        )
        assertEquals(
            "remote.getTCGCSRIDevID: desktop answered -32010 (attestation unsupported): " +
                "no TPM is configured on this host",
            refusal.detail
        )
        assertEquals(listOf(MethodNames.REMOTE_GET_TCG_CSR_IDEVID), methods)
        verify(exactly = 1) {
            AuditLogger.logDeviceEnrollmentRefused(
                deviceId = DEVICE_KEY,
                deviceName = DEVICE_NAME,
                refusalCase = refusal.auditName,
                detail = refusal.detail
            )
        }
    }

    @Test
    fun `a TPM without an EK certificate answered attestation unsupported stops enrollment`() {
        // The desktop's reply, read from the wire fixture as the phone reads
        // any reply, and thrown the way the phone's request path throws it.
        val text = javaClass.classLoader!!
            .getResourceAsStream("tcg-enrollment/remote.getTCGCSRIDevID.error.attestation-unsupported.json")
            .let { requireNotNull(it) { "missing error fixture" } }
            .use { it.readBytes().toString(Charsets.UTF_8) }
        val error = requireNotNull(Response.fromJson(text).error)
        assertEquals(ErrorCodes.ATTESTATION_UNSUPPORTED, error.code)

        val tpm = SoftwareTpm()
        val refusal = assertRefusedWith(
            tpm,
            EnrollmentRefusal.ActivationUnsupported::class.java,
            failOn = mapOf(
                MethodNames.REMOTE_GET_TCG_CSR_IDEVID to remoteError(error.code, error.message)
            )
        )
        // The recorded detail is the text the device screen shows under the
        // refusal: it says attestation is unsupported, with the desktop's code
        // and its reason.
        assertEquals(
            "remote.getTCGCSRIDevID: desktop answered -32010 (attestation unsupported): " +
                "the TPM has no endorsement key certificate",
            refusal.detail
        )
        // Nothing after the first request: no challenge, no quote, no store.
        assertEquals(listOf(MethodNames.REMOTE_GET_TCG_CSR_IDEVID), methods)
        assertEquals(emptyList<String>(), tpm.calls)
        verify(exactly = 1) { enrolledRepo.recordRefusal(match { it.refusal == refusal }) }
    }

    @Test
    fun `a request of another version is refused before a challenge`() =
        assertVersionRefused(
            structVer = 0x0200_0100,
            detail = "CSR structure version is 0x02000100, expected 0x01000100"
        )

    @Test
    fun `a request whose content has another version is refused before a challenge`() =
        assertVersionRefused(
            contentStructVer = 0x0000_0200,
            detail = "CSR content structure version is 0x00000200, expected 0x00000100"
        )

    /** A package that is genuine and correctly signed except for its version. */
    private fun assertVersionRefused(
        detail: String,
        structVer: Int = 0x0100_0100,
        contentStructVer: Int = 0x0000_0100
    ) {
        val tpm = SoftwareTpm()
        val (certifyInfo, certifySig) = tpm.certify()
        val contents = TpmTestStructures.csrContents(
            ekCert = tpm.ekCertificate.encoded,
            attestPub = tpm.iakPublicArea,
            signingPub = tpm.idevidPublicArea,
            sgnCertifyInfo = certifyInfo,
            sgnCertifyInfoSig = certifySig,
            structVer = contentStructVer
        )
        val selfSignature = Signature.getInstance("SHA256withRSA").apply {
            initSign(tpm.idevidKeys.private)
            update(contents)
        }.sign()
        val anotherVersion = RemoteGetTCGCSRIDevIDResult(
            csr = TpmTestStructures.packCsr(contents, selfSignature, structVer),
            ekCert = tpm.ekCertificate.encoded,
            iakPublicKey = tpm.iakPublicArea,
            idevidPublicKey = tpm.idevidPublicArea,
            platformManufacturer = "",
            platformModel = "",
            platformSerial = ""
        ).toJson()

        assertRefusedWith(
            tpm,
            EnrollmentRefusal.MalformedPackage::class.java,
            detail = detail,
            reply = mapOf(MethodNames.REMOTE_GET_TCG_CSR_IDEVID to anotherVersion.toString())
        )
        assertEquals(listOf(MethodNames.REMOTE_GET_TCG_CSR_IDEVID), methods)
    }

    @Test
    fun `a package without an EK certificate is refused before any challenge`() {
        // A success without ekCert, as the desktop must not send it: a CSR
        // that verifies but carries no EK certificate, and no ekCert alongside.
        val tpm = SoftwareTpm()
        val (certifyInfo, certifySig) = tpm.certify()
        val contents = TpmTestStructures.csrContents(
            attestPub = tpm.iakPublicArea,
            signingPub = tpm.idevidPublicArea,
            sgnCertifyInfo = certifyInfo,
            sgnCertifyInfoSig = certifySig
        )
        val selfSignature = Signature.getInstance("SHA256withRSA").apply {
            initSign(tpm.idevidKeys.private)
            update(contents)
        }.sign()
        val noEkCert = RemoteGetTCGCSRIDevIDResult(
            csr = TpmTestStructures.packCsr(contents, selfSignature),
            ekCert = null,
            iakPublicKey = tpm.iakPublicArea,
            idevidPublicKey = tpm.idevidPublicArea,
            platformManufacturer = "",
            platformModel = "",
            platformSerial = ""
        ).toJson()
        assertTrue(noEkCert.toString(), !noEkCert.has("ekCert"))

        assertRefusedWith(
            tpm,
            EnrollmentRefusal.UntrustedEndorsement::class.java,
            detail = "carries no EK certificate",
            reply = mapOf(MethodNames.REMOTE_GET_TCG_CSR_IDEVID to noEkCert.toString())
        )
        assertEquals(listOf(MethodNames.REMOTE_GET_TCG_CSR_IDEVID), methods)
    }

    @Test
    fun `an activation the desktop refuses is recorded`() {
        val refusal = assertRefusedWith(
            SoftwareTpm(),
            EnrollmentRefusal.ActivationUnsupported::class.java,
            failOn = mapOf(
                MethodNames.REMOTE_ACTIVATE_CREDENTIAL to
                    remoteError(ErrorCodes.ATTESTATION_FAILED, "TPM operation failed")
            )
        )
        assertTrue(refusal.detail, refusal.detail.contains(MethodNames.REMOTE_ACTIVATE_CREDENTIAL))
        assertTrue(refusal.detail, refusal.detail.contains("-32009"))
    }

    @Test
    fun `a quote the desktop refuses is recorded`() {
        val refusal = assertRefusedWith(
            SoftwareTpm(),
            EnrollmentRefusal.ActivationUnsupported::class.java,
            failOn = mapOf(
                MethodNames.REMOTE_GET_ATTESTATION_QUOTE to
                    remoteError(ErrorCodes.INVALID_ALGORITHM, "PCR bank sha1 does not match the IAK")
            )
        )
        assertTrue(refusal.detail, refusal.detail.contains(MethodNames.REMOTE_GET_ATTESTATION_QUOTE))
        assertTrue(refusal.detail, refusal.detail.contains("-32004"))
    }

    @Test
    fun `a desktop that never answers is recorded`() {
        val refusal = assertRefusedWith(
            SoftwareTpm(),
            EnrollmentRefusal.ActivationUnsupported::class.java,
            failOn = mapOf(
                MethodNames.REMOTE_GET_TCG_CSR_IDEVID to ProtocolException(
                    "Request timed out: ${MethodNames.REMOTE_GET_TCG_CSR_IDEVID}",
                    errorCode = ErrorCodes.INTERNAL_ERROR
                )
            )
        )
        assertTrue(refusal.detail, refusal.detail.contains("no answer from the desktop"))
        assertTrue(refusal.detail, refusal.detail.contains("Request timed out"))
    }

    @Test
    fun `a package reply missing its csr is malformed`() {
        val refusal = assertRefusedWith(
            SoftwareTpm(),
            EnrollmentRefusal.MalformedPackage::class.java,
            reply = mapOf(MethodNames.REMOTE_GET_TCG_CSR_IDEVID to "{}")
        )
        assertTrue(refusal.detail, refusal.detail.contains(MethodNames.REMOTE_GET_TCG_CSR_IDEVID))
        assertTrue(refusal.detail, refusal.detail.contains("'csr'"))
    }

    @Test
    fun `a quote reply that does not parse is an invalid quote`() {
        val refusal = assertRefusedWith(
            SoftwareTpm(),
            EnrollmentRefusal.QuoteInvalid::class.java,
            reply = mapOf(MethodNames.REMOTE_GET_ATTESTATION_QUOTE to """{"quoted":"!!"}""")
        )
        assertTrue(refusal.detail, refusal.detail.contains(MethodNames.REMOTE_GET_ATTESTATION_QUOTE))
        // The reply's own text is never copied into the detail.
        assertTrue(refusal.detail, !refusal.detail.contains("!!"))
    }

    @Test
    fun `a desktop that errors on storing the certificates is refused`() {
        val refusal = assertRefusedWith(
            SoftwareTpm(),
            EnrollmentRefusal.ActivationUnsupported::class.java,
            failOn = mapOf(
                MethodNames.REMOTE_STORE_ENROLLMENT_CERTS to
                    remoteError(ErrorCodes.ATTESTATION_FAILED, "TPM operation failed")
            ),
            // Step 6 has already issued both certificates.
            issuedBeforeRefusal = 2
        )
        assertTrue(refusal.detail, refusal.detail.contains(MethodNames.REMOTE_STORE_ENROLLMENT_CERTS))
        assertTrue(refusal.detail, refusal.detail.contains("-32009"))
    }

    @Test
    fun `a store reply that does not parse is refused`() {
        val refusal = assertRefusedWith(
            SoftwareTpm(),
            EnrollmentRefusal.ActivationUnsupported::class.java,
            reply = mapOf(MethodNames.REMOTE_STORE_ENROLLMENT_CERTS to """{"stored":"!!"}"""),
            issuedBeforeRefusal = 2
        )
        assertTrue(refusal.detail, refusal.detail.contains(MethodNames.REMOTE_STORE_ENROLLMENT_CERTS))
        // The reply's own text is never copied into the detail.
        assertTrue(refusal.detail, !refusal.detail.contains("!!"))
    }

    @Test
    fun `a store reply without stored is refused`() {
        val refusal = assertRefusedWith(
            SoftwareTpm(),
            EnrollmentRefusal.ActivationUnsupported::class.java,
            reply = mapOf(MethodNames.REMOTE_STORE_ENROLLMENT_CERTS to "{}"),
            issuedBeforeRefusal = 2
        )
        assertTrue(refusal.detail, refusal.detail.contains(MethodNames.REMOTE_STORE_ENROLLMENT_CERTS))
    }

    @Test
    fun `a desktop unpaired mid-request is not recorded`() {
        try {
            runBlocking {
                ceremony(
                    SoftwareTpm(),
                    failOn = mapOf(MethodNames.REMOTE_ACTIVATE_CREDENTIAL to PeerNotPairedException(DEVICE_KEY))
                ).run(DEVICE_KEY, DEVICE_NAME)
            }
            fail("an unpaired desktop must not be enrolled")
        } catch (e: PeerNotPairedException) {
            // expected
        }
        assertEquals(0, issued.size)
        verify(exactly = 0) { enrolledRepo.recordRefusal(any()) }
        verify(exactly = 0) { AuditLogger.logDeviceEnrollmentRefused(any(), any(), any(), any()) }
        verify(exactly = 0) { enrolledRepo.enroll(any()) }
    }

    @Test
    fun `a long desktop message is cut in the detail`() {
        val message = "x".repeat(1000)
        val refusal = assertRefusedWith(
            SoftwareTpm(),
            EnrollmentRefusal.ActivationUnsupported::class.java,
            failOn = mapOf(
                MethodNames.REMOTE_GET_TCG_CSR_IDEVID to remoteError(ErrorCodes.ATTESTATION_FAILED, message)
            )
        )
        val prefix = "remote.getTCGCSRIDevID: desktop answered -32009: "
        assertEquals(prefix + "x".repeat(TcgEnrollmentCeremony.DESKTOP_MESSAGE_LIMIT), refusal.detail)
    }

    private fun assertRefused(
        tpm: SoftwareTpm,
        expected: Class<out EnrollmentRefusal>,
        detail: String? = null
    ) {
        assertRefusedWith(tpm, expected, detail)
    }

    /** Runs the ceremony, checks it was refused as [expected], and returns the refusal. */
    private fun assertRefusedWith(
        tpm: SoftwareTpm,
        expected: Class<out EnrollmentRefusal>,
        detail: String? = null,
        failOn: Map<String, Throwable> = emptyMap(),
        reply: Map<String, String> = emptyMap(),
        // Certificates issued before the refusal: only a step 7 refusal has any.
        issuedBeforeRefusal: Int = 0,
        trusted: X509Certificate = vendorCa(tpm),
        policy: () -> EffectivePolicy = { EffectivePolicy.None }
    ): EnrollmentRefusal {
        val refusal = try {
            runBlocking {
                ceremony(tpm, failOn = failOn, reply = reply, trusted = trusted, policy = policy)
                    .run(DEVICE_KEY, DEVICE_NAME)
            }
            fail("expected a ${expected.simpleName} refusal")
            error("unreachable")
        } catch (e: EnrollmentRefusedException) {
            assertTrue(
                "expected ${expected.simpleName}, got ${e.refusal::class.java.simpleName}: ${e.refusal.detail}",
                expected.isInstance(e.refusal)
            )
            detail?.let { assertTrue("detail: ${e.refusal.detail}", e.refusal.detail.contains(it)) }
            e.refusal
        }
        assertEquals(issuedBeforeRefusal, issued.size)
        assertNull(storeParams)
        verify(exactly = 0) { enrolledRepo.enroll(any()) }
        verify(exactly = 0) { pairedRepo.updateDeviceIDevID(any(), any(), any(), any(), any(), any(), any()) }
        verify(exactly = 0) { AuditLogger.logDeviceAttested(any(), any(), any(), any()) }
        verify(exactly = 1) {
            AuditLogger.logDeviceEnrollmentRefused(
                deviceId = DEVICE_KEY, deviceName = DEVICE_NAME, refusalCase = any(), detail = any()
            )
        }
        verify(exactly = 1) { enrolledRepo.recordRefusal(match { it.deviceId == DEVICE_KEY }) }
        return refusal
    }
}
