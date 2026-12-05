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

import android.util.Base64
import android.util.Log
import com.automatethethings.xkey.audit.AuditLogger
import com.automatethethings.xkey.ca.AndroidCA
import com.automatethethings.xkey.ca.CertificateProfile
import com.automatethethings.xkey.ca.EnrolledDevice
import com.automatethethings.xkey.ca.EnrolledDeviceRepository
import com.automatethethings.xkey.ca.EnrollmentRefusal
import com.automatethethings.xkey.ca.IssuedCertificate
import com.automatethethings.xkey.crypto.SoftwareTpm
import com.automatethethings.xkey.protocol.MethodNames
import com.automatethethings.xkey.protocol.RemoteActivateCredentialParams
import com.automatethethings.xkey.protocol.RemoteActivateCredentialResult
import com.automatethethings.xkey.protocol.RemoteGetAttestationQuoteParams
import com.automatethethings.xkey.protocol.RemoteStoreEnrollmentCertsParams
import com.automatethethings.xkey.protocol.RemoteStoreEnrollmentCertsResult
import com.automatethethings.xkey.settings.PairedDeviceRepository
import com.automatethethings.xkey.settings.PeerNotPairedException
import com.automatethethings.xkey.testing.releaseMocks
import com.automatethethings.xkey.truststore.IDevIDVerificationResult
import com.automatethethings.xkey.truststore.IDevIDVerifier
import io.mockk.Runs
import io.mockk.coEvery
import io.mockk.every
import io.mockk.just
import io.mockk.mockk
import io.mockk.mockkObject
import io.mockk.mockkStatic
import io.mockk.slot
import io.mockk.verify
import kotlinx.coroutines.runBlocking
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Before
import org.junit.Test
import java.security.MessageDigest
import java.security.PublicKey
import java.security.Security

/**
 * The whole TCG enrollment ceremony, run against [SoftwareTpm] answering each
 * request the way a desktop TPM would. The success case proves what is issued
 * and recorded; each refusal case breaks one thing the device proves and
 * checks that nothing is issued or enrolled, and the refusal is recorded once.
 */
class TcgEnrollmentCeremonyTest {

    private companion object {
        const val DEVICE_KEY = "a1b2c3d4"
        const val DEVICE_NAME = "desk"
        val CA_BUNDLE = listOf(byteArrayOf(1, 2, 3))
    }

    private var addedProvider = false

    private val ca = mockk<AndroidCA>()
    private val enrolledRepo = mockk<EnrolledDeviceRepository>(relaxed = true)
    private val pairedRepo = mockk<PairedDeviceRepository>(relaxed = true)
    private val verifier = mockk<IDevIDVerifier>()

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
        coEvery { verifier.verify(any()) } returns
            IDevIDVerificationResult.Trusted("external-ca", "CN=Software TPM EK", Long.MAX_VALUE, "ek")
    }

    @After
    fun tearDown() {
        releaseMocks()
        if (addedProvider) Security.removeProvider(BouncyCastleProvider.PROVIDER_NAME)
    }

    private fun ceremony(
        tpm: SoftwareTpm,
        stored: Boolean = true,
        isCurrent: () -> Boolean = { true }
    ) = TcgEnrollmentCeremony(
        requester = { method, params ->
            methods += method
            when (method) {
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
        ca = ca,
        enrolledRepo = enrolledRepo,
        pairedRepo = pairedRepo,
        idevidVerifier = verifier,
        isCurrent = isCurrent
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
        issued.forEach { (_, profile) -> assertTrue(profile is CertificateProfile.IDevID) }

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
                notAfter = Long.MAX_VALUE
            )
        }
        verify(exactly = 1) { AuditLogger.logDeviceAttested(DEVICE_KEY, DEVICE_NAME, any(), any()) }
        verify(exactly = 0) { enrolledRepo.recordRefusal(any()) }
    }

    @Test
    fun `a desktop that does not store the certificates is still enrolled`() {
        runBlocking { ceremony(SoftwareTpm(), stored = false).run(DEVICE_KEY, DEVICE_NAME) }

        assertEquals(2, issued.size)
        verify(exactly = 1) { enrolledRepo.enroll(any()) }
        verify(exactly = 1) { AuditLogger.logDeviceAttested(DEVICE_KEY, DEVICE_NAME, any(), any()) }
    }

    // ---------------------------------------------------------------
    // Refusals
    // ---------------------------------------------------------------

    @Test
    fun `an activation answered with the wrong secret is refused`() =
        assertRefused(SoftwareTpm(wrongActivationSecret = true), EnrollmentRefusal.ActivationMismatch::class.java)

    @Test
    fun `an EC endorsement key cannot be challenged and is refused`() =
        assertRefused(SoftwareTpm(ecEndorsementKey = true), EnrollmentRefusal.ActivationUnsupported::class.java)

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
        verify(exactly = 0) { pairedRepo.updateDeviceIDevID(any(), any(), any(), any(), any(), any()) }
    }

    private fun assertRefused(
        tpm: SoftwareTpm,
        expected: Class<out EnrollmentRefusal>,
        detail: String? = null
    ) {
        try {
            runBlocking { ceremony(tpm).run(DEVICE_KEY, DEVICE_NAME) }
            fail("expected a ${expected.simpleName} refusal")
        } catch (e: EnrollmentRefusedException) {
            assertTrue(
                "expected ${expected.simpleName}, got ${e.refusal::class.java.simpleName}: ${e.refusal.detail}",
                expected.isInstance(e.refusal)
            )
            detail?.let { assertTrue("detail: ${e.refusal.detail}", e.refusal.detail.contains(it)) }
        }
        assertEquals(0, issued.size)
        assertNull(storeParams)
        verify(exactly = 0) { enrolledRepo.enroll(any()) }
        verify(exactly = 0) { pairedRepo.updateDeviceIDevID(any(), any(), any(), any(), any(), any()) }
        verify(exactly = 0) { AuditLogger.logDeviceAttested(any(), any(), any(), any()) }
        verify(exactly = 1) {
            AuditLogger.logDeviceEnrollmentRefused(
                deviceId = DEVICE_KEY, deviceName = DEVICE_NAME, refusalCase = any(), detail = any()
            )
        }
        verify(exactly = 1) { enrolledRepo.recordRefusal(match { it.deviceId == DEVICE_KEY }) }
    }
}
