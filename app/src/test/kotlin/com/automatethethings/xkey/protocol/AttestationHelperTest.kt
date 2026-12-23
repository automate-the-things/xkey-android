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
package com.automatethethings.xkey.protocol

import android.app.Application
import android.content.Context
import android.content.SharedPreferences
import android.util.Base64
import android.util.Log
import com.automatethethings.xkey.ble.BleClient
import com.automatethethings.xkey.ble.XKeyGattService
import com.automatethethings.xkey.remote.BidirectionalMessageRouter
import com.automatethethings.xkey.remote.ConnectedDesktop
import com.automatethethings.xkey.remote.ScriptedMessageSender
import com.automatethethings.xkey.settings.InMemorySharedPreferences
import com.automatethethings.xkey.settings.PairedDeviceData
import com.automatethethings.xkey.settings.PairedDeviceRepository
import com.automatethethings.xkey.tcp.TcpHsmServer
import com.automatethethings.xkey.testing.releaseMocks
import com.automatethethings.xkey.truststore.TrustStoreRepository
import com.automatethethings.xkey.truststore.VerificationResult
import io.mockk.coEvery
import io.mockk.every
import io.mockk.mockk
import io.mockk.mockkStatic
import io.mockk.slot
import io.mockk.verify
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.test.runTest
import org.bouncycastle.asn1.ASN1Integer
import org.bouncycastle.asn1.ASN1ObjectIdentifier
import org.bouncycastle.asn1.ASN1Sequence
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.BasicConstraints
import org.bouncycastle.asn1.x509.ExtendedKeyUsage
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.KeyPurposeId
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import org.json.JSONArray
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.math.BigInteger
import java.nio.ByteBuffer
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.util.Date

/**
 * Tests for [AttestationHelper] and [DesktopAttestationVerifier]: the phone
 * reports a desktop as verified only for a TPM quote over its own nonce,
 * signed by a certified key whose chain is in date, unbroken and anchored,
 * with PCR values that match the signed digest. Keys, certificates and the
 * TPMS_ATTEST are built here; the trust anchor is a fake unless a test says
 * otherwise.
 */
class AttestationHelperTest : DesktopQuotes() {

    private lateinit var helper: AttestationHelper
    private lateinit var client: BleClient

    /** The request the helper put on the wire, captured per call. */
    private val sentRequests = mutableListOf<ByteArray>()

    /** What the fake anchor answers, and the chains it was asked about. */
    private var anchorAnswer: AnchorCheck = AnchorCheck.Anchored
    private val anchorAsked = mutableListOf<List<ByteArray>>()

    private val verified = AttestationHelper.AttestationResult.Verified("tpm2", "ab".repeat(32), "cd".repeat(32))

    @Before
    fun setUp() {
        sentRequests.clear()
        anchorAsked.clear()
        anchorAnswer = AnchorCheck.Anchored

        mockkStatic(Base64::class)
        every { Base64.encodeToString(any(), any()) } answers {
            java.util.Base64.getEncoder().encodeToString(firstArg())
        }
        every { Base64.decode(any<String>(), any()) } answers {
            java.util.Base64.getDecoder().decode(firstArg<String>())
        }

        mockkStatic(Log::class)
        every { Log.d(any(), any()) } returns 0
        every { Log.i(any(), any()) } returns 0
        every { Log.w(any(), any<String>()) } returns 0
        every { Log.e(any(), any<String>()) } returns 0
        every { Log.e(any(), any<String>(), any<Throwable>()) } returns 0

        client = mockk()
        helper = AttestationHelper(
            mockk<Context>(relaxed = true),
            anchors = { chain ->
                anchorAsked.add(chain)
                anchorAnswer
            },
            clock = { now }
        )
    }

    @After
    fun tearDown() {
        releaseMocks()
    }

    // -------------------------------------------------------------------------
    // Request envelope
    // -------------------------------------------------------------------------

    @Test
    fun `the request is a jsonrpc 2_0 remote_attestDevice call`() = runTest {
        respondWith { tpmResult(it) }

        helper.requestLaptopAttestation(client)

        val request = sentRequest()
        assertEquals("2.0", request.getString("jsonrpc"))
        assertEquals("remote.attestDevice", request.getString("method"))
        assertTrue("the request must carry an id", request.has("id"))
        assertTrue("the request must carry params", request.has("params"))
    }

    @Test
    fun `the challenge nonce is 32 random bytes carried base64 in params`() = runTest {
        respondWith { tpmResult(it) }

        helper.requestLaptopAttestation(client)

        val nonce = java.util.Base64.getDecoder()
            .decode(sentRequest().getJSONObject("params").getString("nonce"))
        assertEquals(32, nonce.size)
        assertFalse("an all-zero nonce is not random", nonce.all { it == 0.toByte() })
    }

    @Test
    fun `each attestation request uses a fresh nonce`() = runTest {
        respondWith { tpmResult(it) }

        helper.requestLaptopAttestation(client)
        helper.requestLaptopAttestation(client)

        assertEquals(2, sentRequests.size)
        assertNotEquals(nonceOf(0), nonceOf(1))
    }

    // -------------------------------------------------------------------------
    // Verified: every check holds
    // -------------------------------------------------------------------------

    @Test
    fun `a good quote over the nonce, anchored, is verified`() = runTest {
        respondWith { tpmResult(it) }

        val result = helper.requestLaptopAttestation(client)

        val verified = result as AttestationHelper.AttestationResult.Verified
        assertEquals("tpm2", verified.format)
        assertEquals(hex(sha256(pcrs.getValue(0) + pcrs.getValue(7))), verified.pcrDigestHex)
        assertEquals(AttestedKeyFingerprint.hexOf(leaf), verified.deviceFingerprint)
        assertEquals("the anchor is asked once", 1, anchorAsked.size)
        assertEquals("about the whole chain", listOf(hex(leaf), hex(root)), anchorAsked.single().map { hex(it) })
    }

    @Test
    fun `a good quote signed as a TPMT_SIGNATURE is verified`() = runTest {
        respondWith { nonce ->
            val quote = quote(nonce)
            tpmResult(nonce, quote = quote, signature = tpmtEcdsa(sign(akKeys.private, quote)))
        }

        assertTrue(helper.requestLaptopAttestation(client) is AttestationHelper.AttestationResult.Verified)
    }

    @Test
    fun `a P-384 key that signs with SHA-256 is verified, bare and as a TPMT_SIGNATURE`() = runTest {
        val keys = ecKeys("secp384r1")
        assertVerifiedUnder(keys, "SHA-256") { quote -> sign(keys.private, quote) }
        assertVerifiedUnder(keys, "SHA-256") { quote -> tpmtEcdsa(sign(keys.private, quote), partSize = 48) }
    }

    @Test
    fun `an RSA key that signs with SHA-384 is verified, bare and as a TPMT_SIGNATURE`() = runTest {
        val keys = rsaKeys()
        assertVerifiedUnder(keys, "SHA-384") { quote -> sign(keys.private, quote, "SHA384withRSA") }
        assertVerifiedUnder(keys, "SHA-384") { quote ->
            tpmtRsa(sign(keys.private, quote, "SHA384withRSA"), hashAlg = 0x000C)
        }
    }

    @Test
    fun `a TPMT_SIGNATURE is checked only with the hash it names`() = runTest {
        val keys = rsaKeys()
        val leaf = certificate("CN=Test Attestation Key", keys, "CN=Test TPM Root CA", rootKeys.private)
        respondWith { nonce ->
            val quote = quote(nonce, pcrDigestName = "SHA-384")
            // Signed with SHA-384, declared as SHA-256.
            val signature = tpmtRsa(sign(keys.private, quote, "SHA384withRSA"), hashAlg = 0x000B)
            tpmResult(nonce, quote = quote, signature = signature, chain = listOf(leaf, root))
        }

        assertFailure("the quote signature does not verify under the attestation key")
    }

    @Test
    fun `the PCR digest is checked with the hash that verified the bare signature`() = runTest {
        val keys = ecKeys("secp384r1")
        val leaf = certificate("CN=Test Attestation Key", keys, "CN=Test TPM Root CA", rootKeys.private)
        respondWith { nonce ->
            val quote = quote(nonce, pcrDigestName = "SHA-384")
            tpmResult(nonce, quote = quote, signature = sign(keys.private, quote), chain = listOf(leaf, root))
        }

        assertFailure("the reported PCR values do not match the digest the quote signed")
    }

    @Test
    fun `the desktop's own boot claims do not decide the outcome`() = runTest {
        respondWith { tpmResult(it).put("bootStateVerified", false).put("securityLevel", "software") }

        assertTrue(helper.requestLaptopAttestation(client) is AttestationHelper.AttestationResult.Verified)
    }

    // -------------------------------------------------------------------------
    // Each check failing alone
    // -------------------------------------------------------------------------

    @Test
    fun `a bad quote signature is a failure`() = runTest {
        respondWith { nonce ->
            val quote = quote(nonce)
            tpmResult(nonce, quote = quote, signature = sign(ecKeys().private, quote))
        }

        assertFailure("the quote signature does not verify under the attestation key")
    }

    @Test
    fun `a quote over another nonce is a failure`() = runTest {
        respondWith { nonce -> tpmResult(nonce, quote = quote(ByteArray(32) { 0x11 })) }

        assertFailure("the quote is not bound to the nonce this phone sent")
        assertTrue("no anchor is consulted for a refused quote", anchorAsked.isEmpty())
    }

    @Test
    fun `a quote without TPM_GENERATED_VALUE is a malformed quote`() = runTest {
        respondWith { nonce -> tpmResult(nonce, quote = quote(nonce, magic = 0x12345678)) }

        assertFailureStartsWith("malformed quote")
    }

    @Test
    fun `a truncated quote is a malformed quote`() = runTest {
        respondWith { nonce -> tpmResult(nonce, quote = quote(nonce).copyOf(20)) }

        assertFailureStartsWith("malformed quote")
    }

    @Test
    fun `reported PCR values that do not hash to the signed digest are a failure`() = runTest {
        respondWith { nonce ->
            tpmResult(nonce, reportedPcrs = pcrs + (7 to sha256("another policy".toByteArray())))
        }

        assertFailure("the reported PCR values do not match the digest the quote signed")
    }

    @Test
    fun `reported PCRs other than the ones the quote covers are a failure`() = runTest {
        respondWith { nonce -> tpmResult(nonce, reportedPcrs = pcrs + (4 to sha256("extra".toByteArray()))) }

        assertFailure("the quote covers PCRs [0, 7] but values were reported for PCRs [0, 4, 7]")
    }

    @Test
    fun `an expired attestation key certificate is a failure`() = runTest {
        val expired = certificate(
            "CN=Test Attestation Key", akKeys, "CN=Test TPM Root CA", rootKeys.private,
            notBefore = Date(now.time - 10 * day), notAfter = Date(now.time - day)
        )
        respondWith { tpmResult(it, chain = listOf(expired, root)) }

        assertFailure("certificate 0 of the chain is not valid now")
    }

    @Test
    fun `a certificate not signed by the next one is a failure`() = runTest {
        // Same issuer name, different key: only the signature check can tell.
        val impostorKeys = ecKeys()
        val impostorRoot = certificate(
            "CN=Test TPM Root CA", impostorKeys, "CN=Test TPM Root CA", impostorKeys.private, ca = true
        )
        respondWith { tpmResult(it, chain = listOf(leaf, impostorRoot)) }

        assertFailure("certificate 0 of the chain is not signed by the next")
    }

    @Test
    fun `a certificate whose issuer is not the next one is a failure`() = runTest {
        val otherKeys = ecKeys()
        val otherRoot = certificate("CN=Other Root", otherKeys, "CN=Other Root", otherKeys.private, ca = true)
        respondWith { tpmResult(it, chain = listOf(leaf, otherRoot)) }

        assertFailure("certificate 0 of the chain was not issued by the next")
    }

    // -------------------------------------------------------------------------
    // What a desktop sends: its attestation key certificate and, beside it,
    // its endorsement key certificate, which issued nothing
    // -------------------------------------------------------------------------

    @Test
    fun `the desktop's attestation and endorsement key certificates with a bare signature are verified`() = runTest {
        respondWith { tpmResult(it, chain = listOf(leaf, ekCertificate)) }

        val result = helper.requestLaptopAttestation(client)

        assertTrue("$result", result is AttestationHelper.AttestationResult.Verified)
        assertEquals(
            AttestedKeyFingerprint.hexOf(leaf),
            (result as AttestationHelper.AttestationResult.Verified).deviceFingerprint
        )
        assertEquals("the anchor is asked about the path only", listOf(hex(leaf)), anchorAsked.single().map { hex(it) })
    }

    @Test
    fun `an endorsement key certificate sent first is not verified, whichever key signed`() = runTest {
        // The attestation key signed and its good path follows: still not taken for the first certificate.
        for (signer in listOf(akKeys, ekKeys)) {
            for (chain in listOf(listOf(ekCertificate, leaf, root), listOf(ekCertificate, ekCertificate))) {
                respondWith { nonce ->
                    val quote = quote(nonce)
                    tpmResult(nonce, quote = quote, signature = sign(signer.private, quote), chain = chain)
                }

                assertNotVerified(
                    "the desktop sent an endorsement key certificate first, where its attestation key's belongs"
                )
            }
        }
        assertTrue("no anchor is consulted", anchorAsked.isEmpty())
    }

    @Test
    fun `an endorsement key certificate before the end of the chain, or a second one, is a failure`() = runTest {
        val chains = listOf(
            listOf(leaf, ekCertificate, root),
            listOf(leaf, ekCertificate, ekCertificate),
            listOf(leaf, ekCertificate, root, ekCertificate)
        )
        for (chain in chains) {
            respondWith { tpmResult(it, chain = chain) }

            assertFailure("certificate 1 of the chain is an endorsement key certificate and not the last")
        }
        assertTrue("no anchor is consulted", anchorAsked.isEmpty())
    }

    @Test
    fun `an endorsement key certificate may follow the whole path while it is valid, and only then`() = runTest {
        respondWith { tpmResult(it, chain = listOf(leaf, root, ekCertificate)) }
        val result = helper.requestLaptopAttestation(client)
        assertTrue("$result", result is AttestationHelper.AttestationResult.Verified)
        assertEquals(listOf(hex(leaf), hex(root)), anchorAsked.single().map { hex(it) })

        val makerKey = ecKeys().private
        val expired = certificate(
            "CN=Test TPM EK", ekKeys, "CN=Test TPM Maker CA", makerKey, purpose = EK_CERTIFICATE_PURPOSE,
            notBefore = Date(now.time - 10 * day), notAfter = Date(now.time - day)
        )
        val early = certificate(
            "CN=Test TPM EK", ekKeys, "CN=Test TPM Maker CA", makerKey, purpose = EK_CERTIFICATE_PURPOSE,
            notBefore = Date(now.time + day)
        )
        for (ek in listOf(expired, early)) {
            respondWith { tpmResult(it, chain = listOf(leaf, root, ek)) }

            assertFailure("certificate 2 of the chain is not valid now")
        }
    }

    @Test
    fun `an endorsement key certificate does not anchor an unanchored attestation key`() = runTest {
        // The phone trusts whoever issued the endorsement key certificate, not
        // the attestation key's issuer.
        helper = AttestationHelper(
            mockk(relaxed = true),
            anchors = { chain ->
                if (chain.any { hex(it) == hex(ekCertificate) }) AnchorCheck.Anchored else AnchorCheck.NotAnchored("no")
            },
            clock = { now }
        )
        respondWith { tpmResult(it, chain = listOf(leaf, ekCertificate)) }

        assertNotVerified("no")
    }

    @Test
    fun `a tampered quote in the desktop's real shape is a failure`() = runTest {
        respondWith { nonce ->
            val signed = quote(nonce)
            val tampered = signed.copyOf().also { it[it.size - 1] = (it.last().toInt() xor 1).toByte() }
            tpmResult(
                nonce, quote = tampered, signature = sign(akKeys.private, signed), chain = listOf(leaf, ekCertificate)
            )
        }

        assertFailure("the quote signature does not verify under the attestation key")
    }

    @Test
    fun `an endorsement key certificate alone is not verified, even when its key signed`() = runTest {
        for (signer in listOf(akKeys, ekKeys)) {
            respondWith { nonce ->
                val quote = quote(nonce)
                tpmResult(nonce, quote = quote, signature = sign(signer.private, quote), chain = listOf(ekCertificate))
            }

            assertNotVerified("the desktop sent only an endorsement key certificate, none for its attestation key")
        }
        assertTrue("no anchor is consulted", anchorAsked.isEmpty())
    }

    @Test
    fun `a CA that carries the endorsement key purpose stays in the path`() = runTest {
        val keys = ecKeys()
        val ca = certificate(
            "CN=Other CA", keys, "CN=Other CA", keys.private, ca = true, purpose = EK_CERTIFICATE_PURPOSE
        )
        respondWith { tpmResult(it, chain = listOf(leaf, ca)) }

        assertFailure("certificate 0 of the chain was not issued by the next")
    }

    @Test
    fun `an unrelated certificate with another purpose is a failure`() = runTest {
        val keys = ecKeys()
        val extra = certificate(
            "CN=Other Key", keys, "CN=Test TPM Root CA", rootKeys.private, purpose = "1.3.6.1.5.5.7.3.2"
        )
        respondWith { tpmResult(it, chain = listOf(leaf, extra)) }

        assertFailure("certificate 0 of the chain was not issued by the next")
    }

    @Test
    fun `a chain entry that is not a certificate is a failure`() = runTest {
        respondWith { tpmResult(it, chain = listOf(leaf, byteArrayOf(1, 2, 3))) }

        assertFailure("certificate 1 of the chain is not a certificate")
    }

    // -------------------------------------------------------------------------
    // Not verified: nothing the phone can check, or no anchor
    // -------------------------------------------------------------------------

    @Test
    fun `a software attestation is not verified, whatever it claims`() = runTest {
        respondWith { tpmResult(it).put("format", "software").put("bootStateVerified", true) }

        val result = helper.requestLaptopAttestation(client)

        val notVerified = result as AttestationHelper.AttestationResult.NotVerified
        assertEquals("software", notVerified.format)
        assertTrue(notVerified.reason, notVerified.reason.contains("'software'"))
        assertTrue(anchorAsked.isEmpty())
    }

    @Test
    fun `a tpm2 result without a quote is not verified`() = runTest {
        respondWith { tpmResult(it).apply { remove("quoteData"); remove("quoteSignature") } }

        assertNotVerified("the desktop sent no TPM quote")
    }

    @Test
    fun `a quote without its signature is not verified`() = runTest {
        respondWith { tpmResult(it).apply { remove("quoteSignature") } }

        assertNotVerified("the desktop sent no TPM quote")
    }

    @Test
    fun `a quote without a certificate chain is not verified`() = runTest {
        respondWith { tpmResult(it, chain = emptyList()) }

        assertNotVerified("the desktop sent no attestation key certificate")
    }

    @Test
    fun `a good quote under an untrusted root is not verified`() = runTest {
        anchorAnswer = AnchorCheck.NotAnchored("no trusted CA")
        respondWith { tpmResult(it) }

        assertNotVerified("no trusted CA")
    }

    @Test
    fun `the trust store anchors only what it validates`() = runTest {
        val store = mockk<TrustStoreRepository>()
        val anchors = TrustStoreAttestationAnchors(store)
        val chain = listOf(leaf, root)

        coEvery { store.verifyIDevIDChain(chain) } returns VerificationResult.Valid("trusted")
        assertEquals(AnchorCheck.Anchored, anchors.check(chain))

        coEvery { store.verifyIDevIDChain(chain) } returns VerificationResult.Invalid("no path")
        assertTrue(anchors.check(chain) is AnchorCheck.NotAnchored)

        coEvery { store.verifyIDevIDChain(chain) } returns VerificationResult.SelfSigned
        assertTrue(anchors.check(chain) is AnchorCheck.NotAnchored)

        coEvery { store.verifyIDevIDChain(chain) } returns VerificationResult.NoTrustAnchors
        assertTrue(anchors.check(chain) is AnchorCheck.NotAnchored)

        coEvery { store.verifyIDevIDChain(chain) } throws IllegalStateException("store unreadable")
        assertTrue(anchors.check(chain) is AnchorCheck.NotAnchored)
    }

    @Test
    fun `a good quote whose root only the chain itself vouches for is not verified`() = runTest {
        // The phone's trust store holds no CA: the chain's own root is not trusted.
        val store = mockk<TrustStoreRepository>()
        coEvery { store.verifyIDevIDChain(any()) } returns VerificationResult.NoTrustAnchors
        helper = AttestationHelper(mockk(relaxed = true), TrustStoreAttestationAnchors(store), clock = { now })
        respondWith { tpmResult(it) }

        assertNotVerified("the phone's trust store holds no CA to anchor the attestation key")
    }

    // -------------------------------------------------------------------------
    // Recording
    // -------------------------------------------------------------------------

    @Test
    fun `only a verified outcome is recorded, with the phone's findings and no fingerprint`() {
        val repository = mockk<PairedDeviceRepository>()
        every { repository.updateDeviceAttestation(any(), any(), any(), any(), any(), any()) } returns true
        val notVerified = AttestationHelper.AttestationResult.NotVerified("x", "software")
        val failure = AttestationHelper.AttestationResult.Failure("x")

        assertEquals(notVerified, recordDesktopAttestation(repository, "aa", 3L, notVerified))
        assertEquals(failure, recordDesktopAttestation(repository, "aa", 3L, failure))
        verify(exactly = 0) { repository.updateDeviceAttestation(any(), any(), any(), any(), any(), any()) }

        assertEquals(verified, recordDesktopAttestation(repository, "aa", 3L, verified))
        verify(exactly = 1) {
            repository.updateDeviceAttestation("aa", 3L, "ab".repeat(32), "hardware", false, null)
        }
    }

    @Test
    fun `a verified outcome for an unknown desktop is a failure and records nothing`() {
        val repository = PairedDeviceRepository(InMemorySharedPreferences())

        for (pairing in listOf(null, 0L)) {
            assertEquals(notThisPairing, recordDesktopAttestation(repository, "aa", pairing, verified))
        }
        assertTrue(repository.getAllDevices().isEmpty())
    }

    @Test
    fun `a verified outcome with no pairing records is a failure`() {
        assertEquals(
            AttestationHelper.AttestationResult.Failure(
                "the attestation could not be stored: the pairing records are not available"
            ),
            recordDesktopAttestation(null, "aa", 0L, verified)
        )
    }

    @Test
    fun `a desktop attested over the phone's own connection is recorded`() = runTest {
        val repository = pairedRepository()
        respondWith { tpmResult(it) }

        val outcome = attestPairedDesktop(repository, "aa") { helper.requestLaptopAttestation(client) }

        assertTrue("$outcome", outcome is AttestationHelper.AttestationResult.Verified)
        assertTrue(repository.getDevice("aa")!!.lastAttestationTime!! > 0)
    }

    @Test
    fun `an answer to a challenge from before the desktop was paired again is not recorded`() = runTest {
        val repository = pairedRepository()
        respondWith { nonce ->
            repository.removeDevice("aa")
            repository.addDevice("aa", "workstation")
            tpmResult(nonce)
        }

        val outcome = attestPairedDesktop(repository, "aa") { helper.requestLaptopAttestation(client) }

        assertEquals(notThisPairing, outcome)
        assertNull(repository.getDevice("aa")!!.lastAttestationTime)
    }

    @Test
    fun `an answer to a challenge from before the desktop was paired is not recorded`() = runTest {
        val repository = PairedDeviceRepository(InMemorySharedPreferences())
        respondWith { nonce ->
            repository.addDevice("aa", "workstation")
            tpmResult(nonce)
        }

        val outcome = attestPairedDesktop(repository, "aa") { helper.requestLaptopAttestation(client) }

        assertEquals(notThisPairing, outcome)
        assertNull(repository.getDevice("aa")!!.lastAttestationTime)
    }

    @Test
    fun `a store that throws on a verified answer is a storage failure`() = runTest {
        val prefs = InMemorySharedPreferences()
        val failing = FailingPreferences(prefs)
        val repository = pairedRepository(failing)
        for (failure in listOf<FailingPreferences.() -> Unit>({ failStrings = true }, { failEdits = true })) {
            respondWith { nonce -> tpmResult(nonce).also { failing.failure() } }

            val outcome = attestPairedDesktop(repository, "aa") { helper.requestLaptopAttestation(client) }

            assertEquals(notUpdated, outcome)
            assertNull(PairedDeviceRepository(prefs).getDevice("aa")!!.lastAttestationTime)
            failing.failStrings = false
            failing.failEdits = false
        }
    }

    @Test
    fun `a store that throws before the challenge is a storage failure and sends none`() = runTest {
        val failing = FailingPreferences()
        val repository = pairedRepository(failing)
        failing.failSets = true
        respondWith { tpmResult(it) }

        val outcome = attestPairedDesktop(repository, "aa") { helper.requestLaptopAttestation(client) }

        assertEquals(
            AttestationHelper.AttestationResult.Failure(
                "the attestation could not be stored: the pairing records could not be read"
            ),
            outcome
        )
        assertTrue("no challenge is sent", sentRequests.isEmpty())
    }

    @Test
    fun `a store error is logged by its kind alone`() {
        val lines = mutableListOf<String>()
        every { Log.e(any(), capture(lines)) } returns 0
        val repository = mockk<PairedDeviceRepository>()
        every { repository.updateDeviceAttestation(any(), any(), any(), any(), any(), any()) } throws
            SecurityException("record of aa", IllegalStateException("secret"))

        assertEquals(notUpdated, recordDesktopAttestation(repository, "aa", 0L, verified))

        assertEquals(
            listOf(
                "Attestation not stored, the pairing records could not be updated: " +
                    "java.lang.SecurityException from java.lang.IllegalStateException"
            ),
            lines
        )
    }

    @Test
    fun `cancellation in the store is passed on, not reported as a storage failure`() = runTest {
        val repository = mockk<PairedDeviceRepository>()
        val cancelled = CancellationException("screen closed")
        every { repository.pairingGeneration(any()) } throws cancelled
        every { repository.updateDeviceAttestation(any(), any(), any(), any(), any(), any()) } throws cancelled

        val reading = runCatching { attestPairedDesktop(repository, "aa") { verified } }.exceptionOrNull()
        val writing = runCatching { recordDesktopAttestation(repository, "aa", 0L, verified) }.exceptionOrNull()

        assertTrue("$reading", reading is CancellationException)
        assertTrue("$writing", writing is CancellationException)
    }

    private val notUpdated = AttestationHelper.AttestationResult.Failure(
        "the attestation could not be stored: the pairing records could not be updated"
    )

    private val notThisPairing = AttestationHelper.AttestationResult.Failure(
        "the attestation could not be stored: the desktop was paired again or is no longer paired"
    )

    private fun pairedRepository(prefs: SharedPreferences = InMemorySharedPreferences()) =
        PairedDeviceRepository(prefs).apply { addDevice("aa", "workstation") }

    // -------------------------------------------------------------------------
    // Cancellation
    // -------------------------------------------------------------------------

    @Test
    fun `cancellation is passed on, not reported as a failure`() = runTest {
        coEvery { client.sendRequest(any()) } throws CancellationException("screen closed")

        val thrown = runCatching { helper.requestLaptopAttestation(client) }.exceptionOrNull()

        assertTrue("$thrown", thrown is CancellationException)
    }

    @Test
    fun `a wait the client reports as failed because the caller was cancelled is no failure`() = runTest {
        // BleClient wraps whatever ends its wait, a cancelled caller too.
        coEvery { client.sendRequest(any()) } coAnswers {
            try {
                awaitCancellation()
            } catch (e: CancellationException) {
                throw IOException("Request failed", e)
            }
        }
        var outcome: AttestationHelper.AttestationResult? = null
        val attestation = launch(start = CoroutineStart.UNDISPATCHED) {
            outcome = helper.requestLaptopAttestation(client)
        }

        attestation.cancelAndJoin()

        assertNull("a cancelled caller gets no outcome", outcome)
    }

    // -------------------------------------------------------------------------
    // Envelope failures
    // -------------------------------------------------------------------------

    @Test
    fun `a response echoing a different nonce is rejected as a replay`() = runTest {
        respondWith { tpmResult(ByteArray(32) { 0x5A }) }

        assertFailure("Nonce mismatch - attestation rejected")
    }

    @Test
    fun `a jsonrpc error response surfaces its message`() = runTest {
        respondWithRaw {
            JSONObject().put(
                "error",
                JSONObject().put("code", -32601).put("message", "method not supported")
            )
        }

        assertFailure("method not supported")
    }

    @Test
    fun `an error response without a message falls back to Unknown error`() = runTest {
        respondWithRaw { JSONObject().put("error", JSONObject().put("code", -32000)) }

        assertFailure("Unknown error")
    }

    @Test
    fun `a response with neither result nor error is a failure, not a crash`() = runTest {
        respondWithRaw { JSONObject().put("jsonrpc", "2.0").put("id", 1) }

        assertTrue(helper.requestLaptopAttestation(client) is AttestationHelper.AttestationResult.Failure)
    }

    @Test
    fun `a result missing a mandatory field is a failure, not a crash`() = runTest {
        respondWith { tpmResult(it).apply { remove("format") } }

        assertTrue(helper.requestLaptopAttestation(client) is AttestationHelper.AttestationResult.Failure)
    }

    @Test
    fun `a PCR index that is not a PCR is a failure, not a crash`() = runTest {
        respondWith { tpmResult(it).put("platformPcrs", JSONObject().put("boot", b64(pcrs.getValue(0)))) }

        assertTrue(helper.requestLaptopAttestation(client) is AttestationHelper.AttestationResult.Failure)
    }

    @Test
    fun `a PCR index spelled another way or out of range is refused`() = runTest {
        // Each is refused as an index, not only for differing from the quote's PCRs.
        for (index in listOf("07", "+7", "-1", "24", "-0", " 7", "")) {
            respondWith { nonce ->
                tpmResult(nonce).apply { getJSONObject("platformPcrs").put(index, b64(pcrs.getValue(7))) }
            }

            assertFailure("platformPcrs names PCR '$index'")
        }
    }

    @Test
    fun `7 and 07 together are refused in either order`() {
        val good = b64(pcrs.getValue(7))
        val other = b64(sha256("another policy".toByteArray()))
        for (reported in listOf(linkedMapOf("7" to good, "07" to other), linkedMapOf("07" to other, "7" to good))) {
            val refused = runCatching {
                DesktopAttestationEvidence.decode("tpm2", emptyList(), reported, null, null)
            }.exceptionOrNull()

            assertTrue("$reported: $refused", refused is IllegalArgumentException)
            assertEquals("platformPcrs names PCR '07'", refused!!.message)
        }
    }

    @Test
    fun `a non-JSON response body is a failure, not a crash`() = runTest {
        coEvery { client.sendRequest(any()) } answers {
            sentRequests.add(firstArg())
            "not json at all".toByteArray()
        }

        assertTrue(helper.requestLaptopAttestation(client) is AttestationHelper.AttestationResult.Failure)
    }

    @Test
    fun `a transport failure is reported as its message`() = runTest {
        coEvery { client.sendRequest(any()) } throws IOException("BLE link dropped")

        assertFailure("BLE link dropped")
    }

    @Test
    fun `a transport failure with no message falls back to Unknown error`() = runTest {
        coEvery { client.sendRequest(any()) } throws IOException()

        assertFailure("Unknown error")
    }

    // -------------------------------------------------------------------------
    // Helpers
    // -------------------------------------------------------------------------

    private suspend fun assertFailure(reason: String) {
        val result = helper.requestLaptopAttestation(client)
        assertEquals(reason, (result as AttestationHelper.AttestationResult.Failure).reason)
    }

    private suspend fun assertFailureStartsWith(prefix: String) {
        val result = helper.requestLaptopAttestation(client)
        val reason = (result as AttestationHelper.AttestationResult.Failure).reason
        assertTrue(reason, reason.startsWith(prefix))
    }

    private suspend fun assertNotVerified(reason: String) {
        val result = helper.requestLaptopAttestation(client)
        assertEquals(reason, (result as AttestationHelper.AttestationResult.NotVerified).reason)
    }

    /**
     * A quote by a certified [keys], its PCR digest made with [digestName] and
     * signed by [signature], is verified and yields that digest.
     */
    private suspend fun assertVerifiedUnder(keys: KeyPair, digestName: String, signature: (ByteArray) -> ByteArray) {
        val leaf = certificate("CN=Test Attestation Key", keys, "CN=Test TPM Root CA", rootKeys.private)
        respondWith { nonce ->
            val quote = quote(nonce, pcrDigestName = digestName)
            tpmResult(nonce, quote = quote, signature = signature(quote), chain = listOf(leaf, root))
        }

        val result = helper.requestLaptopAttestation(client)

        assertTrue("$result", result is AttestationHelper.AttestationResult.Verified)
        val expected = MessageDigest.getInstance(digestName).digest(pcrs.getValue(0) + pcrs.getValue(7))
        assertEquals(hex(expected), (result as AttestationHelper.AttestationResult.Verified).pcrDigestHex)
    }

    /** Answers every request with `{"result": <build(challengeNonce)>}`. */
    private fun respondWith(build: (ByteArray) -> JSONObject) {
        respondWithRaw { nonce -> JSONObject().put("result", build(nonce)) }
    }

    /** Answers every request with the exact envelope [build] returns. */
    private fun respondWithRaw(build: (ByteArray) -> JSONObject) {
        val captured = slot<ByteArray>()
        coEvery { client.sendRequest(capture(captured)) } answers {
            sentRequests.add(captured.captured)
            val nonce = java.util.Base64.getDecoder().decode(
                JSONObject(String(captured.captured, Charsets.UTF_8))
                    .getJSONObject("params")
                    .getString("nonce")
            )
            build(nonce).toString().toByteArray(Charsets.UTF_8)
        }
    }

    private fun sentRequest(index: Int = 0): JSONObject =
        JSONObject(String(sentRequests[index], Charsets.UTF_8))

    private fun nonceOf(index: Int): String =
        sentRequest(index).getJSONObject("params").getString("nonce")
}

/**
 * [XKeyGattService.attestDesktop], the path a connected desktop is attested on:
 * the service verifies the answer, stores a verified one, and says so only when
 * it was stored.
 *
 * The service is built without `create()`. The connected desktop is a mocked
 * [TcpHsmServer] whose session is a [ScriptedMessageSender]; the pairing records
 * are real, over preferences held in memory.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34], application = Application::class)
class DesktopAttestationServiceTest : DesktopQuotes() {

    private val peer = "aa01"
    private val prefs = InMemorySharedPreferences()
    private lateinit var service: XKeyGattService
    private lateinit var sender: ScriptedMessageSender

    @Before
    fun setUp() {
        service = Robolectric.buildService(XKeyGattService::class.java).get()
        service.attestationAnchors = DesktopAttestationAnchors { AnchorCheck.Anchored }
        service.attestationClock = { now }

        val requests = mockk<RequestHandler>()
        every { requests.getConnectedDevicePublicKeyHex() } returns peer
        val router = BidirectionalMessageRouter(requests)
        sender = ScriptedMessageSender(router).apply { confirmedPeer = peer }
        val desktop = ConnectedDesktop(peer, sender, router)
        val tcp = mockk<TcpHsmServer>()
        every { tcp.connectedDesktop(any()) } returns desktop
        every { tcp.confirmedPeerKeyHex() } returns peer

        PairedDeviceRepository(prefs).addDevice(peer, "workstation")
        setField("requestHandler", requests)
        setField("tcpHsmServer", tcp)
        setField("pairedDeviceRepository", PairedDeviceRepository(prefs))
    }

    @After
    fun tearDown() {
        releaseMocks()
    }

    @Test
    fun `a verified answer is stored and reported verified`() = runBlocking {
        answerWith { tpmResult(it) }

        val outcome = service.attestDesktop(peer)

        assertTrue("$outcome", outcome is AttestationHelper.AttestationResult.Verified)
        val stored = storedDevice()
        assertTrue(stored.lastAttestationTime!! > 0)
        assertEquals((outcome as AttestationHelper.AttestationResult.Verified).pcrDigestHex, stored.bootHashHex)
        assertTrue(service.requestDeviceAttestation(peer))
    }

    @Test
    fun `an answer with the endorsement key certificate beside the attestation key's is stored`() = runBlocking {
        answerWith { tpmResult(it, chain = listOf(leaf, ekCertificate)) }

        val outcome = service.attestDesktop(peer)

        assertTrue("$outcome", outcome is AttestationHelper.AttestationResult.Verified)
        assertTrue(storedDevice().lastAttestationTime!! > 0)
    }

    @Test
    fun `an answer with only an endorsement key certificate stores nothing`() = runBlocking {
        answerWith { tpmResult(it, chain = listOf(ekCertificate)) }

        val outcome = service.attestDesktop(peer)

        assertTrue("$outcome", outcome is AttestationHelper.AttestationResult.NotVerified)
        assertNull(storedDevice().lastAttestationTime)
    }

    @Test
    fun `a tampered quote is refused and stores nothing`() = runBlocking {
        answerWith { nonce ->
            val signed = quote(nonce)
            val tampered = signed.copyOf().also { it[it.size - 1] = (it.last().toInt() xor 1).toByte() }
            tpmResult(nonce, quote = tampered, signature = sign(akKeys.private, signed))
        }

        assertEquals(
            AttestationHelper.AttestationResult.Failure(
                "the quote signature does not verify under the attestation key"
            ),
            service.attestDesktop(peer)
        )
        assertNull(storedDevice().lastAttestationTime)
    }

    @Test
    fun `a verified answer with no pairing records is a failure`() = runBlocking {
        setField("pairedDeviceRepository", null)
        answerWith { tpmResult(it) }

        assertStoreFailure(service.attestDesktop(peer))
        assertNull(storedDevice().lastAttestationTime)
    }

    @Test
    fun `a verified answer from a desktop no longer paired is a failure`() = runBlocking {
        PairedDeviceRepository(prefs).removeDevice(peer)
        setField("pairedDeviceRepository", PairedDeviceRepository(prefs))
        answerWith { tpmResult(it) }

        assertStoreFailure(service.attestDesktop(peer))
        assertTrue(PairedDeviceRepository(prefs).getAllDevices().isEmpty())
    }

    @Test
    fun `an answer that arrives after the desktop was paired again stores nothing`() = runBlocking {
        answerWith { nonce ->
            PairedDeviceRepository(prefs).apply {
                removeDevice(peer)
                addDevice(peer, "workstation")
            }
            tpmResult(nonce)
        }

        assertStoreFailure(service.attestDesktop(peer))
        assertNull(storedDevice().lastAttestationTime)
    }

    @Test
    fun `a store that throws on a verified answer, or before the challenge, is a storage failure`() = runBlocking {
        val failing = FailingPreferences(prefs)
        setField("pairedDeviceRepository", PairedDeviceRepository(failing))
        answerWith { nonce -> tpmResult(nonce).also { failing.failEdits = true } }

        assertStoreFailure(service.attestDesktop(peer))
        assertEquals("the challenge was sent", 1, sender.sent.size)

        failing.failSets = true
        assertStoreFailure(service.attestDesktop(peer))
        assertEquals("no challenge is sent", 1, sender.sent.size)
        assertNull(storedDevice().lastAttestationTime)
    }

    @Test
    fun `a cancelled attestation is cancelled, not a failure`() = runBlocking {
        sender.neverReply()
        var outcome: AttestationHelper.AttestationResult? = null
        val attestation = launch(start = CoroutineStart.UNDISPATCHED) { outcome = service.attestDesktop(peer) }
        assertEquals("the request is out", 1, sender.sent.size)

        attestation.cancelAndJoin()

        assertNull("a cancelled caller gets no outcome", outcome)
    }

    private fun assertStoreFailure(outcome: AttestationHelper.AttestationResult) {
        assertTrue("$outcome", outcome is AttestationHelper.AttestationResult.Failure)
        val reason = (outcome as AttestationHelper.AttestationResult.Failure).reason
        assertTrue(reason, reason.startsWith("the attestation could not be stored"))
    }

    /** The desktop answers `remote.attestDevice` with [build] over the nonce it was sent. */
    private fun answerWith(build: (ByteArray) -> JSONObject) = sender.replyWith { request ->
        val nonce = java.util.Base64.getDecoder().decode(request.params!!.getString("nonce"))
        JSONObject().put("id", request.id).put("result", build(nonce)).toString()
    }

    /** The desktop's record as a later start of the app reads it. */
    private fun storedDevice(): PairedDeviceData = PairedDeviceRepository(prefs).getDevice(peer)!!

    private fun setField(name: String, value: Any?) =
        XKeyGattService::class.java.getDeclaredField(name).apply { isAccessible = true }.set(service, value)
}

/** Preferences that throw when told to, as encrypted ones do when their key is lost. */
private class FailingPreferences(
    private val stored: SharedPreferences = InMemorySharedPreferences()
) : SharedPreferences by stored {
    var failStrings = false
    var failSets = false
    var failEdits = false

    override fun getString(key: String, defValue: String?): String? {
        if (failStrings) throw SecurityException("could not decrypt")
        return stored.getString(key, defValue)
    }

    override fun getStringSet(key: String, defValues: Set<String>?): Set<String>? {
        if (failSets) throw SecurityException("could not decrypt")
        return stored.getStringSet(key, defValues)
    }

    override fun edit(): SharedPreferences.Editor {
        if (failEdits) throw SecurityException("could not encrypt")
        return stored.edit()
    }
}

/** The keys, certificates and quotes of a desktop that attests itself with a TPM. */
abstract class DesktopQuotes {

    protected val now = Date(1_800_000_000_000L)
    protected val day = 24L * 60 * 60 * 1000

    protected val rootKeys = ecKeys()
    protected val akKeys = ecKeys()
    protected val root =
        certificate("CN=Test TPM Root CA", rootKeys, "CN=Test TPM Root CA", rootKeys.private, ca = true)
    protected val leaf = certificate("CN=Test Attestation Key", akKeys, "CN=Test TPM Root CA", rootKeys.private)

    /** The TPM's endorsement key certificate, issued by a TPM maker's CA the desktop does not send. */
    protected val ekKeys = ecKeys()
    protected val ekCertificate =
        certificate("CN=Test TPM EK", ekKeys, "CN=Test TPM Maker CA", ecKeys().private, purpose = EK_CERTIFICATE_PURPOSE)

    protected val pcrs = mapOf(
        0 to sha256("firmware".toByteArray()),
        7 to sha256("secure boot policy".toByteArray())
    )

    /**
     * A `remote.attestDevice` result: by default a good quote over [nonce] by
     * the attestation key, its chain and the PCR values it covers. The boot
     * claims are set to look good; they must never count.
     */
    protected fun tpmResult(
        nonce: ByteArray,
        quote: ByteArray = quote(nonce),
        signature: ByteArray = sign(akKeys.private, quote),
        chain: List<ByteArray> = listOf(leaf, root),
        reportedPcrs: Map<Int, ByteArray> = pcrs
    ): JSONObject = JSONObject()
        .put("format", "tpm2")
        .put("securityLevel", "hardware")
        .put("nonce", b64(nonce))
        .put("certificateChain", JSONArray(chain.map { b64(it) }))
        .put("platformPcrs", JSONObject(reportedPcrs.entries.associate { (i, v) -> i.toString() to b64(v) }))
        .put("quoteData", b64(quote))
        .put("quoteSignature", b64(signature))
        .put("bootHashHex", "00".repeat(32))
        .put("bootStateVerified", true)

    /**
     * A TPMS_ATTEST quote over [extraData] covering [pcrs] in the SHA-256
     * bank, their digest made with [pcrDigestName], the signing hash.
     */
    protected fun quote(
        extraData: ByteArray,
        magic: Int = 0xFF544347.toInt(),
        pcrDigestName: String = "SHA-256"
    ): ByteArray {
        val out = ByteArrayOutputStream()
        fun u16(v: Int) = out.write(ByteBuffer.allocate(2).putShort(v.toShort()).array())
        fun u32(v: Int) = out.write(ByteBuffer.allocate(4).putInt(v).array())
        fun b2(v: ByteArray) {
            u16(v.size)
            out.write(v)
        }

        u32(magic)
        u16(0x8018) // TPM_ST_ATTEST_QUOTE
        b2(byteArrayOf(0x00, 0x0B) + ByteArray(32) { 0x42 }) // qualifiedSigner
        b2(extraData)
        out.write(ByteArray(17)) // clockInfo
        out.write(ByteArray(8)) // firmwareVersion
        u32(1) // one PCR selection
        u16(0x000B) // SHA-256 bank
        val bitmap = ByteArray(3)
        pcrs.keys.forEach { bitmap[it / 8] = (bitmap[it / 8].toInt() or (1 shl (it % 8))).toByte() }
        out.write(bitmap.size)
        out.write(bitmap)
        val values = pcrs.keys.sorted().fold(ByteArray(0)) { acc, i -> acc + pcrs.getValue(i) }
        b2(MessageDigest.getInstance(pcrDigestName).digest(values))
        return out.toByteArray()
    }

    protected fun sign(key: PrivateKey, data: ByteArray, algorithm: String = "SHA256withECDSA"): ByteArray =
        Signature.getInstance(algorithm).run {
            initSign(key)
            update(data)
            sign()
        }

    /** [signature] (RSA PKCS#1) as a TPMT_SIGNATURE that names [hashAlg]. */
    protected fun tpmtRsa(signature: ByteArray, hashAlg: Int): ByteArray =
        ByteBuffer.allocate(6 + signature.size)
            .putShort(0x0014) // TPM_ALG_RSASSA
            .putShort(hashAlg.toShort())
            .putShort(signature.size.toShort())
            .put(signature)
            .array()

    /** [der] (an ECDSA signature) as a TPMT_SIGNATURE with SHA-256, r and s [partSize] bytes. */
    protected fun tpmtEcdsa(der: ByteArray, partSize: Int = 32): ByteArray {
        val seq = ASN1Sequence.getInstance(der)
        fun unsigned(i: Int): ByteArray {
            val v = (seq.getObjectAt(i) as ASN1Integer).positiveValue.toByteArray()
            return if (v.size > partSize) v.copyOfRange(v.size - partSize, v.size) else ByteArray(partSize - v.size) + v
        }
        val out = ByteArrayOutputStream()
        fun u16(v: Int) = out.write(ByteBuffer.allocate(2).putShort(v.toShort()).array())
        u16(0x0018) // TPM_ALG_ECDSA
        u16(0x000B) // SHA-256
        for (part in listOf(unsigned(0), unsigned(1))) {
            u16(part.size)
            out.write(part)
        }
        return out.toByteArray()
    }

    protected fun ecKeys(curve: String = "secp256r1"): KeyPair =
        KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec(curve)) }.generateKeyPair()

    protected fun rsaKeys(): KeyPair =
        KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.generateKeyPair()

    protected fun certificate(
        subject: String,
        keys: KeyPair,
        issuer: String,
        issuerKey: PrivateKey,
        ca: Boolean = false,
        notBefore: Date = Date(now.time - day),
        notAfter: Date = Date(now.time + 365 * day),
        purpose: String? = null
    ): ByteArray {
        val builder = JcaX509v3CertificateBuilder(
            X500Name(issuer),
            BigInteger.valueOf(System.nanoTime()),
            notBefore,
            notAfter,
            X500Name(subject),
            keys.public
        ).addExtension(Extension.basicConstraints, true, BasicConstraints(ca))
        purpose?.let {
            val usage = ExtendedKeyUsage(KeyPurposeId.getInstance(ASN1ObjectIdentifier(it)))
            builder.addExtension(Extension.extendedKeyUsage, false, usage)
        }
        val signer = JcaContentSignerBuilder("SHA256withECDSA").build(issuerKey)
        return JcaX509CertificateConverter().getCertificate(builder.build(signer)).encoded
    }

    protected fun b64(bytes: ByteArray): String = java.util.Base64.getEncoder().encodeToString(bytes)

    protected fun sha256(bytes: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(bytes)

    protected fun hex(bytes: ByteArray): String = bytes.joinToString("") { "%02x".format(it) }

    protected companion object {
        const val EK_CERTIFICATE_PURPOSE = "2.23.133.8.1"
    }
}
