// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Copyright (c) 2027 Jeremy Hahn
 * Copyright (c) 2027 Automate The Things, LLC
 *
 * This file is part of xKey.
 *
 * xKey is dual-licensed:
 *
 * 1. GNU Affero General Public License, version 3 only (AGPL-3.0-only)
 *    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
 *
 * 2. Commercial License
 *    Contact licensing@automatethethings.com for commercial licensing options.
 */
package com.automatethethings.xkey.ble

import android.content.Context
import android.util.Base64
import android.util.Log
import com.automatethethings.xkey.audit.AuditLogger
import com.automatethethings.xkey.ca.AndroidCA
import com.automatethethings.xkey.ca.CertificateProfile
import com.automatethethings.xkey.ca.EnrolledDeviceRepository
import com.automatethethings.xkey.ca.InMemoryAuthority
import com.automatethethings.xkey.ca.TcgIdentityPair
import com.automatethethings.xkey.crypto.SoftwareTpm
import com.automatethethings.xkey.policy.PhonePolicy
import com.automatethethings.xkey.protocol.AttestationHelper
import com.automatethethings.xkey.protocol.AttestationHelper.AttestationResult
import com.automatethethings.xkey.protocol.MethodNames
import com.automatethethings.xkey.protocol.RemoteActivateCredentialParams
import com.automatethethings.xkey.protocol.RemoteActivateCredentialResult
import com.automatethethings.xkey.protocol.RemoteGetAttestationQuoteParams
import com.automatethethings.xkey.protocol.RemoteStoreEnrollmentCertsParams
import com.automatethethings.xkey.protocol.RemoteStoreEnrollmentCertsResult
import com.automatethethings.xkey.settings.InMemorySharedPreferences
import com.automatethethings.xkey.settings.PairedDeviceRepository
import com.automatethethings.xkey.settings.TrustedComputingPolicy
import com.automatethethings.xkey.settings.TrustedComputingSettingsData
import com.automatethethings.xkey.testing.ReleaseMocks
import com.automatethethings.xkey.truststore.IDevIDVerifier
import com.automatethethings.xkey.truststore.TrustStoreRepository
import io.mockk.Runs
import io.mockk.coEvery
import io.mockk.every
import io.mockk.just
import io.mockk.mockk
import io.mockk.mockkObject
import io.mockk.mockkStatic
import kotlinx.coroutines.runBlocking
import org.bouncycastle.asn1.x509.BasicConstraints
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.KeyUsage
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.ByteArrayInputStream
import java.math.BigInteger
import java.security.MessageDigest
import java.security.Security
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.util.Date

/**
 * A desktop enrolled before its certificates named its TPM. Its ceremony was
 * the same but for the profile: both keys were certified with
 * [CertificateProfile.IDevID], which has no subjectAltName and no policies.
 */
class TcgEnrollmentEarlierFormTest {

    private companion object {
        const val DEVICE_KEY = "a1b2c3d4"
        const val DEVICE_NAME = "desk"
        const val SUBJECT_ALT_NAME = "2.5.29.17"
        const val CERTIFICATE_POLICIES = "2.5.29.32"
    }

    @get:Rule
    val releaseMocks = ReleaseMocks()

    @get:Rule
    val tempFolder = TemporaryFolder()

    private var addedProvider = false

    private val pairedPrefs = InMemorySharedPreferences()
    private val enrolledPrefs = InMemorySharedPreferences()

    /** The two stores, opened anew at each use, as after a restart of the app. */
    private val paired get() = PairedDeviceRepository(pairedPrefs)
    private val enrolled get() = EnrolledDeviceRepository(enrolledPrefs)

    private val tpm = SoftwareTpm()
    private lateinit var authority: InMemoryAuthority
    private var sent: RemoteStoreEnrollmentCertsParams? = null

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
        every { AuditLogger.logCertificateIssued(any(), any(), any()) } just Runs
        every { AuditLogger.logDeviceEnrollmentRefused(any(), any(), any(), any()) } just Runs
        every { AuditLogger.logDeviceAttested(any(), any(), any(), any()) } just Runs

        authority = InMemoryAuthority(mockk())
        paired.addDevice(publicKeyHex = DEVICE_KEY, deviceName = DEVICE_NAME)
        enroll(issuer = issuerOfTheEarlierForm())
    }

    @After
    fun tearDown() {
        if (addedProvider) Security.removeProvider(BouncyCastleProvider.PROVIDER_NAME)
    }

    /** The phone's authority as it was: the same signer, with the profile both keys had. */
    private fun issuerOfTheEarlierForm() = mockk<AndroidCA>().also {
        coEvery { it.issueForPublicKey(any(), any(), any(), any()) } coAnswers {
            authority.ca.issueForPublicKey(firstArg(), secondArg(), CertificateProfile.IDevID())
        }
        every { it.getCABundle() } answers { authority.ca.getCABundle() }
    }

    /** A real trust store that holds the vendor of [tpm] and nothing else. */
    private fun trustStore(): TrustStoreRepository {
        val name = tpm.rootCertificate.subjectX500Principal
        val now = System.currentTimeMillis()
        val vendor = JcaX509v3CertificateBuilder(
            name, BigInteger.ONE, Date(now - 60_000L), Date(now + 86_400_000L), name, tpm.rootKeys.public
        )
            .addExtension(Extension.basicConstraints, true, BasicConstraints(true))
            .addExtension(Extension.keyUsage, true, KeyUsage(KeyUsage.keyCertSign))
            .build(JcaContentSignerBuilder("SHA256withRSA").build(tpm.rootKeys.private))
        val context = mockk<Context>()
        every { context.getDir("trust_store", Context.MODE_PRIVATE) } returns tempFolder.newFolder()
        return TrustStoreRepository(context, mockk()).also {
            runBlocking {
                it.importInternalCACertificate(JcaX509CertificateConverter().getCertificate(vendor), "TPM vendor")
            }
        }
    }

    /** Runs the ceremony with [issuer] signing; the desktop says whether it [stores] the certificates. */
    private fun enroll(issuer: AndroidCA = authority.ca, stores: Boolean = true) = runBlocking {
        TcgEnrollmentCeremony(
            requester = { method, params ->
                when (method) {
                    MethodNames.REMOTE_GET_TCG_CSR_IDEVID -> tpm.enrollmentPackage().toJson()
                    MethodNames.REMOTE_ACTIVATE_CREDENTIAL ->
                        RemoteActivateCredentialParams.fromJson(params).let {
                            RemoteActivateCredentialResult(
                                tpm.activateCredential(it.credentialBlob, it.encryptedSecret)
                            ).toJson()
                        }
                    MethodNames.REMOTE_GET_ATTESTATION_QUOTE -> quote(RemoteGetAttestationQuoteParams.fromJson(params))
                    MethodNames.REMOTE_STORE_ENROLLMENT_CERTS -> {
                        sent = RemoteStoreEnrollmentCertsParams.fromJson(params)
                        RemoteStoreEnrollmentCertsResult(stored = stores).toJson()
                    }
                    else -> error("unexpected request $method")
                }
            },
            ca = issuer,
            enrolledRepo = enrolled,
            pairedRepo = paired,
            idevidVerifier = IDevIDVerifier(trustStore()),
            isCurrent = { true },
            xkmsServerConfigured = { false },
            daysToIssueFor = { CertificateProfile.DEFAULT_TPM_CERTIFICATE_DAYS },
            allowedPcrBanks = { PhonePolicy.PCR_BANKS },
            onboardingRequired = false
        ).run(DEVICE_KEY, DEVICE_NAME)
    }

    private fun quote(asked: RemoteGetAttestationQuoteParams) =
        tpm.quote(asked.nonce, requireNotNull(asked.pcrBank), asked.pcrIndices).toJson()

    /** The later check of the desktop, from the stored records. */
    private fun checkLater(): AttestationResult = runBlocking {
        val helper = AttestationHelper({ paired }, { enrolled }, { false }, { PhonePolicy.PCR_BANKS })
        helper.checkDesktop(DEVICE_KEY) { method, params ->
            assertEquals(MethodNames.REMOTE_GET_ATTESTATION_QUOTE, method)
            quote(RemoteGetAttestationQuoteParams.fromJson(params))
        }
    }

    private fun pairedRecord() = requireNotNull(paired.getDevice(DEVICE_KEY)) { "the desktop is not paired" }

    private fun enrolledRecord() =
        requireNotNull(enrolled.getDeviceByPublicKey(DEVICE_KEY)) { "the desktop is not enrolled" }

    private fun parse(der: ByteArray?) = CertificateFactory.getInstance("X.509")
        .generateCertificate(ByteArrayInputStream(requireNotNull(der))) as X509Certificate

    private fun storedCertificates() =
        listOf(enrolledRecord().iakCertificateDER, enrolledRecord().idevidCertificateDER).map(::parse)

    private fun assertEarlierForm() = storedCertificates().forEach {
        assertNull("no TPM's name", it.getExtensionValue(SUBJECT_ALT_NAME))
        assertNull("no policies", it.getExtensionValue(CERTIFICATE_POLICIES))
    }

    @Test
    fun `a desktop with certificates of the earlier form keeps its pairing and its record`() {
        assertEarlierForm()
        val pairing = requireNotNull(paired.pairingGeneration(DEVICE_KEY))
        val pairedBefore = pairedRecord()
        // Two records of one desktop are equal whatever they hold, so their stored text is compared.
        val enrolledBefore = enrolledRecord().toJson().toString()

        // It still counts as onboarded, and its later check still verifies.
        val settings = TrustedComputingSettingsData(
            enabled = true, requireTrustedIDevID = true, requireFullAttestation = true
        )
        assertNull(TrustedComputingPolicy.onboardingRefusal(settings, pairedRecord()))
        val checked = checkLater()
        assertTrue("$checked", checked is AttestationResult.Verified)

        // An enrollment the desktop does not complete enrolls nothing.
        assertThrows(EnrollmentRefusedException::class.java) { enroll(stores = false) }

        assertEquals(pairing, paired.pairingGeneration(DEVICE_KEY))
        assertEquals(enrolledBefore, enrolledRecord().toJson().toString())
        assertEarlierForm()
        assertEquals(
            "only the time of the check is new",
            pairedBefore.copy(lastAttestationTime = (checked as AttestationResult.Verified).verifiedAt),
            pairedRecord()
        )
    }

    @Test
    fun `the next enrollment gives the desktop certificates of the new form`() {
        assertEarlierForm()
        val pairing = paired.pairingGeneration(DEVICE_KEY)
        val earlier = storedCertificates()

        enroll()

        val (iak, idevid) = storedCertificates()
        assertEquals("the same keys", earlier.map { it.publicKey }, listOf(iak, idevid).map { it.publicKey })
        assertFalse("new certificates", iak in earlier || idevid in earlier)
        TcgIdentityPair.check(idevid, iak, authority.intermediate, authority.root)
        val digest = MessageDigest.getInstance("SHA-256").digest(tpm.ekCertificate.encoded)
            .joinToString("") { "%02x".format(it) }
        for (certificate in listOf(iak, idevid)) {
            val name = String(certificate.getExtensionValue(SUBJECT_ALT_NAME), Charsets.ISO_8859_1)
            assertTrue("the name is this TPM's", digest in name)
        }

        // The desktop was sent what is stored, and it is still the same pairing.
        val delivered = requireNotNull(sent)
        assertArrayEquals(iak.encoded, delivered.iakCert)
        assertArrayEquals(idevid.encoded, delivered.idevidCert)
        assertArrayEquals(idevid.encoded, pairedRecord().idevidCertificateDER)
        assertNotNull(pairing)
        assertEquals(pairing, paired.pairingGeneration(DEVICE_KEY))
        assertEquals(DEVICE_NAME, pairedRecord().deviceName)
    }
}
