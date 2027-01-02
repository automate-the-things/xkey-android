// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Copyright (c) 2025 Jeremy Hahn
 * Copyright (c) 2025 Automate The Things, LLC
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
package com.automatethethings.xkey.password

import com.automatethethings.xkey.password.KeyUseEvidence.Answer
import com.automatethethings.xkey.password.KeyUseEvidence.Evidence
import com.automatethethings.xkey.password.KeyUseEvidence.NotVerified
import com.automatethethings.xkey.password.KeyUseEvidence.Reason
import com.automatethethings.xkey.password.KeyUseEvidence.Verified
import com.automatethethings.xkey.password.MakerCertificates.Issued
import java.security.KeyPair
import java.security.MessageDigest
import java.security.cert.CertPathValidator
import java.security.cert.CertificateFactory
import java.security.cert.PKIXParameters
import java.security.cert.TrustAnchor
import java.security.cert.X509Certificate
import java.util.Base64
import kotlin.random.Random
import org.bouncycastle.asn1.DERIA5String
import org.bouncycastle.asn1.x509.BasicConstraints
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.KeyUsage
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.bouncycastle.util.encoders.Hex
import org.junit.Assert.assertEquals
import org.junit.Test

/** Unit tests for [KeyUseEvidence]: the chain to a root, the formats and input that is no evidence. */
class KeyUseEvidenceTest {

    private val root = MakerCertificates.authority()
    private val card = MakerCertificates.authority("CN=Example PIV Attestation", issuer = root, pathLength = 0)
    private val pair = MakerCertificates.ecKeyPair()
    private val factor = VaultKeySeal.parsePublicKey(publicKey = pair.public.encoded)
    private val slot = slot(card)

    private fun slot(issuer: Issued, signer: KeyPair = issuer.pair, extensions: List<Extension> = emptyList()) =
        MakerCertificates.issue(
            subject = "CN=Example PIV Attestation 9a",
            issuer = issuer,
            pair = pair,
            signer = signer,
            extensions = listOf(POLICY) + extensions
        )

    private fun evidence(slot: Issued, vararg chain: Issued) =
        Evidence(KeyUseEvidence.FORMAT_PIV, slot.der, chain.map { it.der })

    private fun check(evidence: Evidence, vararg roots: Issued): Answer =
        KeyUseEvidence.check(evidence, factor, roots.map { it.certificate })

    private fun assertRefused(message: String, answer: Answer, reason: Reason = Reason.NOT_VERIFIED) =
        assertEquals(message, NotVerified(reason), answer)

    private fun verified(root: Issued, needsPin: Boolean = true) = Verified(
        KeyUseEvidence.FORMAT_PIV,
        needsPin,
        Hex.toHexString(MessageDigest.getInstance("SHA-256").digest(root.der))
    )

    @Test
    fun `a chain to a listed root verifies and the answer names the root`() {
        val other = MakerCertificates.authority("CN=Example Other Root")
        assertEquals("root sent", verified(root), check(evidence(slot, card, root), other, root))
        assertEquals("root not sent", verified(root), check(evidence(slot, card), other, root))
        assertEquals("a listed authority below the root", verified(card), check(evidence(slot, card, root), card))

        val batch = MakerCertificates.authority("CN=Example Batch", issuer = root)
        val batchCard = MakerCertificates.authority("CN=Example Batch Card", issuer = batch)
        val batchSlot = slot(batchCard)
        assertEquals("two authorities", verified(root), check(evidence(batchSlot, batchCard, batch), root))
    }

    @Test
    fun `two roots of one name are told apart by their keys`() {
        val twin = MakerCertificates.authority()
        assertEquals(verified(root), check(evidence(slot, card), twin, root))
        assertRefused("the twin alone", check(evidence(slot, card), twin))
    }

    @Test
    fun `a chain to no listed root does not pass`() {
        val other = MakerCertificates.authority("CN=Example Other Root")
        assertRefused("another root", check(evidence(slot, card, root), other))
        assertRefused("no root", check(evidence(slot, card, root)))
        assertRefused("card's certificate missing", check(evidence(slot), root))
        assertRefused("wrong order", check(evidence(slot, root, card), root))

        val forged = slot(card, signer = MakerCertificates.ecKeyPair())
        assertRefused("signed by another key", check(evidence(forged, card), root))
        val forgedCard = MakerCertificates.issue(
            "CN=Example PIV Attestation", root, constraints = BasicConstraints(0), signer = MakerCertificates.ecKeyPair()
        )
        assertRefused("card signed by another key", check(evidence(slot(forgedCard), forgedCard), root))
    }

    @Test
    fun `a statement that is itself a listed root does not pass`() {
        val own = MakerCertificates.issue(
            "CN=Example Maker Root", pair = pair, constraints = BasicConstraints(true), extensions = listOf(POLICY)
        )
        assertRefused("self-signed", check(evidence(own), own))
        assertRefused("self-signed, sent twice", check(evidence(own, own), own))
        assertRefused("listed beside its root", check(evidence(slot, card, root), slot, root))
    }

    @Test
    fun `a listed certificate that is no authority now is no root`() {
        fun checkUnder(constraints: BasicConstraints?, usage: Int? = null, from: Long = -2, to: Long = 2): Answer {
            val listed = MakerCertificates.issue(
                "CN=Example Maker Root",
                constraints = constraints,
                usage = usage,
                notBefore = MakerCertificates.inDays(from),
                notAfter = MakerCertificates.inDays(to)
            )
            return check(evidence(slot(listed), listed), listed).also {
                if (it is Verified) assertEquals(verified(listed), it)
            }
        }

        val authority = BasicConstraints(true)
        assertEquals("no key usage", Verified::class, checkUnder(authority)::class)
        assertEquals("signs certificates", Verified::class, checkUnder(authority, KeyUsage.keyCertSign)::class)
        assertRefused("no constraints", checkUnder(null))
        assertRefused("not an authority", checkUnder(BasicConstraints(false)))
        assertRefused("does not sign certificates", checkUnder(authority, KeyUsage.digitalSignature))
        assertRefused("expired", checkUnder(authority, from = -2, to = -1))
        assertRefused("not yet valid", checkUnder(authority, from = 1, to = 2))
    }

    @Test
    fun `the root's path length holds`() {
        val short = MakerCertificates.authority("CN=Example Short Root", pathLength = 0)
        assertEquals("nothing between", verified(short), check(evidence(slot(short)), short))
        val between = MakerCertificates.authority("CN=Example Between", issuer = short)
        assertRefused("one between", check(evidence(slot(between), between), short))
    }

    @Test
    fun `a certificate in the chain that is no authority or is expired does not pass`() {
        val leafCard = MakerCertificates.issue("CN=Example Card", root, constraints = BasicConstraints(false))
        assertRefused("not an authority", check(evidence(slot(leafCard), leafCard), root))
        val plainCard = MakerCertificates.issue("CN=Example Card", root)
        assertRefused("no constraints", check(evidence(slot(plainCard), plainCard), root))
        val oldCard = MakerCertificates.issue(
            "CN=Example Card",
            root,
            constraints = BasicConstraints(true),
            notBefore = MakerCertificates.inDays(-2),
            notAfter = MakerCertificates.inDays(-1)
        )
        assertRefused("expired", check(evidence(slot(oldCard), oldCard), root))
    }

    @Test
    fun `extensions the validator does not know pass only when they are not critical`() {
        // A card's firmware, serial number and form factor, as Yubico places them.
        val unknown = listOf(
            MakerCertificates.extension("1.3.6.1.4.1.41482.3.3", byteArrayOf(5, 7, 1)),
            MakerCertificates.extension("1.3.6.1.4.1.41482.3.7", byteArrayOf(2, 4, 1, 2, 3, 4)),
            MakerCertificates.extension("1.3.6.1.4.1.41482.3.9", byteArrayOf(1))
        )
        val critical = MakerCertificates.extension(
            "1.3.6.1.4.1.41482.3.10", DERIA5String("x").encoded, critical = true
        )

        val marked = MakerCertificates.authority("CN=Example Marked Card", issuer = root, extensions = unknown)
        val markedSlot = slot(marked, extensions = unknown)
        assertEquals(verified(root), check(evidence(markedSlot, marked), root))
        assertBouncyCastleAccepts(listOf(markedSlot.certificate, marked.certificate))

        assertRefused("critical in the slot's", check(evidence(slot(card, extensions = listOf(critical)), card), root))
        val strict = MakerCertificates.authority("CN=Example Card", issuer = root, extensions = listOf(critical))
        assertRefused("critical in the card's", check(evidence(slot(strict), strict), root))
    }

    /** Bouncy Castle's validator, which Android's is derived from, reads the same path. */
    private fun assertBouncyCastleAccepts(path: List<X509Certificate>) {
        val params = PKIXParameters(setOf(TrustAnchor(root.certificate, null))).apply { isRevocationEnabled = false }
        CertPathValidator.getInstance("PKIX", BouncyCastleProvider())
            .validate(CertificateFactory.getInstance("X.509").generateCertPath(path), params)
    }

    @Test
    fun `a certificate that is not one DER certificate is malformed`() {
        val pem = "-----BEGIN CERTIFICATE-----\n${Base64.getMimeEncoder().encodeToString(slot.der)}\n" +
            "-----END CERTIFICATE-----\n"
        val chain = listOf(card.der)
        fun piv(statement: ByteArray, chain: List<ByteArray>) =
            check(Evidence(KeyUseEvidence.FORMAT_PIV, statement, chain), root)

        assertRefused("PEM", piv(pem.toByteArray(), chain), Reason.MALFORMED)
        assertRefused("a byte after it", piv(slot.der + 0, chain), Reason.MALFORMED)
        assertRefused("two in one", piv(slot.der + card.der, chain), Reason.MALFORMED)
        assertRefused("empty", piv(ByteArray(0), chain), Reason.MALFORMED)
        assertRefused("a byte after one of the chain", piv(slot.der, listOf(card.der + 0)), Reason.MALFORMED)
        assertRefused("empty in the chain", piv(slot.der, listOf(card.der, ByteArray(0))), Reason.MALFORMED)
    }

    private val passkey =
        PasswordVaultCredential.Passkey(MadeRegistration.CREDENTIAL_ID, ByteArray(32), ByteArray(32), MadeRegistration.RP_ID)
    private val registration: ByteArray by lazy {
        MadeRegistration.document(MadeRegistration(MakerCertificates.authenticator(root)).attestation()).toByteArray()
    }

    private fun checkBoth(evidence: Evidence): List<Answer> = listOf(
        KeyUseEvidence.check(evidence, factor, listOf(root.certificate)),
        KeyUseEvidence.check(evidence, passkey, listOf(root.certificate))
    )

    @Test
    fun `an unknown format does not pass`() {
        for (format in listOf("pkcs11", "", "PIV", "piv ", "WebAuthn", "packed")) {
            for (evidence in listOf(
                Evidence(format, slot.der, listOf(card.der)), Evidence(format, registration, emptyList())
            )) {
                checkBoth(evidence).forEach { assertRefused("format '$format'", it, Reason.UNKNOWN_FORMAT) }
            }
        }
    }

    @Test
    fun `evidence of one kind of factor does not pass for the other`() {
        val (piv, pivForPasskey) = checkBoth(evidence(slot, card))
        assertEquals("a slot for its key", verified(root), piv)
        assertRefused("a slot for a passkey", pivForPasskey)
        val (webAuthnForKey, webAuthn) = checkBoth(webAuthn(registration))
        assertEquals("a registration for its passkey", Verified::class, webAuthn::class)
        assertRefused("a registration for a key", webAuthnForKey)
    }

    @Test
    fun `no root verifies nothing`() {
        assertRefused("a slot", KeyUseEvidence.check(evidence(slot, card), factor, emptyList()))
        assertRefused("a registration", KeyUseEvidence.check(webAuthn(registration), passkey, emptyList()))
    }

    private fun webAuthn(document: ByteArray) = Evidence(KeyUseEvidence.FORMAT_WEBAUTHN, document, emptyList())

    private fun piv(statement: ByteArray) = Evidence(KeyUseEvidence.FORMAT_PIV, statement, listOf(card.der))

    private fun assertNoneVerifies(message: String, evidence: Evidence) = checkBoth(evidence).forEach {
        assertEquals("$message: $it", NotVerified::class, it::class)
    }

    @Test
    fun `random input is refused and never throws another error`() {
        val random = Random(SEED)
        repeat(RANDOM_INPUTS) {
            val bytes = random.nextBytes(random.nextInt(MAX_RANDOM_BYTES))
            assertNoneVerifies("random statement $it", piv(bytes))
            assertNoneVerifies("random document $it", webAuthn(bytes))
            assertNoneVerifies("random chain $it", Evidence(KeyUseEvidence.FORMAT_PIV, slot.der, listOf(bytes)))
            assertNoneVerifies("random attestation $it", attestation(bytes))
            assertNoneVerifies("random authenticator data $it", authenticatorData(bytes))
        }

        val attestation = MadeRegistration(MakerCertificates.authenticator(root)).attestation()
        for (size in slot.der.indices) assertNoneVerifies("slot cut at $size", piv(slot.der.copyOf(size)))
        for (size in registration.indices) {
            assertNoneVerifies("document cut at $size", webAuthn(registration.copyOf(size)))
        }
        for (size in attestation.indices) {
            assertNoneVerifies("attestation cut at $size", attestation(attestation.copyOf(size)))
        }

        // A changed byte may lie outside what is signed, so only that nothing is thrown is asked.
        fun changed(good: ByteArray, at: Int) = good.clone().also { it[at] = random.nextInt().toByte() }
        for (at in slot.der.indices) checkBoth(piv(changed(slot.der, at)))
        for (at in registration.indices) checkBoth(webAuthn(changed(registration, at)))
        for (at in attestation.indices) checkBoth(attestation(changed(attestation, at)))
    }

    @Test
    fun `input nested past the limits is malformed`() {
        val arrays = ByteArray(DEEP) { 0x81.toByte() } + 0
        val maps = ByteArray(DEEP) { 0xA1.toByte() }
        // DER of indefinite length nests without a size for each level.
        val sequences = ByteArray(DEEP * 2) { if (it % 2 == 0) 0x30 else 0x80.toByte() }
        val key = MadeRegistration.COSE_KEY
        val json = String(registration)
        val clientData = MadeRegistration(MakerCertificates.authenticator(root), clientData = "[".repeat(DEEP))
        val nested = listOf(
            "arrays of CBOR" to attestation(arrays),
            "maps of CBOR" to attestation(maps),
            "arrays as the key" to authenticatorData(good(arrays, flags = 0x45)),
            "arrays as the extensions" to authenticatorData(good(key + arrays, flags = 0xC5)),
            "arrays of JSON" to webAuthn("[".repeat(DEEP).toByteArray()),
            "objects of JSON" to webAuthn("{\"a\":".repeat(DEEP).toByteArray()),
            "a member of JSON" to webAuthn(
                json.replaceFirst("{", "{\"a\":${"[".repeat(DEEP)}${"]".repeat(DEEP)},").toByteArray()
            ),
            "client data" to webAuthn(
                MadeRegistration.document(clientData.attestation(), clientData.clientData).toByteArray()
            )
        )
        for ((message, evidence) in nested) {
            assertRefused(message, KeyUseEvidence.check(evidence, passkey, listOf(root.certificate)), Reason.MALFORMED)
        }
        assertRefused("sequences of DER", check(piv(sequences), root), Reason.MALFORMED)
    }

    /** A registration document around the attestation object [bytes]. */
    private fun attestation(bytes: ByteArray) = webAuthn(MadeRegistration.document(bytes).toByteArray())

    /** A registration document around the authenticator data [bytes], which its signature does not cover. */
    private fun authenticatorData(bytes: ByteArray): Evidence =
        attestation(MadeRegistration(MakerCertificates.authenticator(root)).attestation(authenticatorData = bytes))

    private fun good(afterCredentialId: ByteArray, flags: Int): ByteArray = MadeRegistration(
        MakerCertificates.authenticator(root), flags = flags, afterCredentialId = afterCredentialId
    ).authenticatorData

    private companion object {
        /** PIN policy `once`, touch policy `never`. */
        val POLICY = MakerCertificates.extension(PivKeyEvidence.POLICY_EXTENSION, byteArrayOf(2, 1))

        const val SEED = 760
        const val RANDOM_INPUTS = 300
        const val MAX_RANDOM_BYTES = 400
        const val DEEP = 20_000
    }
}
