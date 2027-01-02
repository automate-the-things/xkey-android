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

import androidx.test.ext.junit.runners.AndroidJUnit4
import com.automatethethings.xkey.password.KeyUseEvidence.Answer
import com.automatethethings.xkey.password.KeyUseEvidence.Evidence
import com.automatethethings.xkey.password.KeyUseEvidence.NotVerified
import com.automatethethings.xkey.password.KeyUseEvidence.Reason
import com.automatethethings.xkey.password.KeyUseEvidence.Verified
import java.io.ByteArrayInputStream
import java.math.BigInteger
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec
import java.time.Duration
import java.util.Base64
import java.util.Date
import java.util.concurrent.atomic.AtomicLong
import org.bouncycastle.asn1.ASN1ObjectIdentifier
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.BasicConstraints
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import org.bouncycastle.util.encoders.Hex
import org.junit.Assert.assertEquals
import org.junit.Test
import org.junit.runner.RunWith

/**
 * [KeyUseEvidence] with Android's own certificate reader and path validator:
 * they must give the answers `KeyUseEvidenceTest` expects of the JVM's.
 */
@RunWith(AndroidJUnit4::class)
class KeyUseEvidenceInstrumentedTest {

    private class Issued(val certificate: X509Certificate, val pair: KeyPair) {
        val der: ByteArray get() = certificate.encoded
    }

    private val serials = AtomicLong(1)
    private val pair = newPair()
    private val factor = VaultKeySeal.parsePublicKey(publicKey = pair.public.encoded)
    private val root = authority("CN=Example Maker Root")
    private val card = authority("CN=Example Card", root)
    private val slot = slot(card)

    private fun newPair(): KeyPair =
        KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()

    private fun inDays(days: Long) = Date(System.currentTimeMillis() + Duration.ofDays(days).toMillis())

    /** A certificate signed by [issuer], or by itself without one; [signer] signs instead of the issuer's key. */
    private fun issue(
        subject: String,
        issuer: Issued?,
        pair: KeyPair = newPair(),
        extensions: List<Extension> = emptyList(),
        notAfter: Date = inDays(1),
        signer: KeyPair = issuer?.pair ?: pair
    ): Issued {
        val name = X500Name(subject)
        val issuerName = issuer?.let { X500Name.getInstance(it.certificate.subjectX500Principal.encoded) } ?: name
        val serial = BigInteger.valueOf(serials.getAndIncrement())
        val builder = JcaX509v3CertificateBuilder(issuerName, serial, inDays(-2), notAfter, name, pair.public)
        extensions.forEach { builder.addExtension(it) }
        val der = builder.build(JcaContentSignerBuilder("SHA256withECDSA").build(signer.private)).encoded
        val certificate = CertificateFactory.getInstance("X.509").generateCertificate(ByteArrayInputStream(der))
        return Issued(certificate as X509Certificate, pair)
    }

    private fun authority(
        subject: String,
        issuer: Issued? = null,
        constraints: BasicConstraints = BasicConstraints(true),
        extensions: List<Extension> = emptyList(),
        notAfter: Date = inDays(1),
        signer: KeyPair? = null
    ): Issued {
        val pair = newPair()
        return issue(
            subject = subject,
            issuer = issuer,
            pair = pair,
            extensions = listOf(Extension(Extension.basicConstraints, true, constraints.encoded)) + extensions,
            notAfter = notAfter,
            signer = signer ?: issuer?.pair ?: pair
        )
    }

    private fun slot(issuer: Issued, extensions: List<Extension> = emptyList()): Issued =
        issue("CN=Example Slot 9a", issuer, pair, listOf(PIN_ONCE) + extensions)

    private fun check(root: Issued, slot: Issued, vararg chain: Issued): Answer = KeyUseEvidence.check(
        Evidence(KeyUseEvidence.FORMAT_PIV, slot.der, chain.map { it.der }), factor, listOf(root.certificate)
    )

    private fun verified(root: Issued) = Verified(
        KeyUseEvidence.FORMAT_PIV,
        needsPin = true,
        rootSha256 = Hex.toHexString(MessageDigest.getInstance("SHA-256").digest(root.der))
    )

    private fun assertRefused(message: String, answer: Answer, reason: Reason = Reason.NOT_VERIFIED) =
        assertEquals(message, NotVerified(reason), answer)

    @Test
    fun aChainToAListedRootVerifies() {
        assertEquals("root not sent", verified(root), check(root, slot, card))
        assertEquals("root sent", verified(root), check(root, slot, card, root))
        assertEquals("a listed authority below the root", verified(card), check(card, slot, card, root))
    }

    @Test
    fun aChainThatDoesNotHoldIsRefused() {
        assertRefused("another root", check(authority("CN=Example Other Root"), slot, card))
        assertRefused("another root of the same name", check(authority("CN=Example Maker Root"), slot, card))
        assertRefused("card's certificate missing", check(root, slot))
        assertRefused("wrong order", check(root, slot, root, card))
        assertRefused("the statement is the listed root", check(slot, slot))

        val forged = authority("CN=Example Card", root, signer = newPair())
        assertRefused("card signed by another key", check(root, slot(forged), forged))
        val leaf = authority("CN=Example Card", root, constraints = BasicConstraints(false))
        assertRefused("card is no authority", check(root, slot(leaf), leaf))
        val expired = authority("CN=Example Card", root, notAfter = inDays(-1))
        assertRefused("card is expired", check(root, slot(expired), expired))
    }

    @Test
    fun aRootsPathLengthHolds() {
        val short = authority("CN=Example Short Root", constraints = BasicConstraints(0))
        assertEquals("nothing between", verified(short), check(short, slot(short)))
        val between = authority("CN=Example Between", short)
        assertRefused("one between", check(short, slot(between), between))
    }

    @Test
    fun anUnknownExtensionPassesOnlyWhenItIsNotCritical() {
        val known = Extension(ASN1ObjectIdentifier("1.3.6.1.4.1.41482.3.3"), false, byteArrayOf(5, 7, 1))
        val marked = authority("CN=Example Card", root, extensions = listOf(known))
        assertEquals(verified(root), check(root, slot(marked, listOf(known)), marked))

        val critical = Extension(ASN1ObjectIdentifier("1.3.6.1.4.1.41482.3.10"), true, byteArrayOf(5, 0))
        assertRefused("critical in the slot's", check(root, slot(card, listOf(critical)), card))
        val strict = authority("CN=Example Card", root, extensions = listOf(critical))
        assertRefused("critical in the card's", check(root, slot(strict), strict))
    }

    @Test
    fun aStatementThatIsNotOneDerCertificateIsMalformed() {
        val pem = "-----BEGIN CERTIFICATE-----\n${Base64.getMimeEncoder().encodeToString(slot.der)}\n" +
            "-----END CERTIFICATE-----\n"
        val statements = mapOf(
            "PEM" to pem.toByteArray(),
            "a byte after it" to slot.der + 0,
            "cut" to slot.der.copyOf(slot.der.size - 1),
            "empty" to ByteArray(0)
        )
        for ((message, statement) in statements) {
            val evidence = Evidence(KeyUseEvidence.FORMAT_PIV, statement, listOf(card.der))
            val answer = KeyUseEvidence.check(evidence, factor, listOf(root.certificate))
            assertRefused(message, answer, Reason.MALFORMED)
        }
    }

    private companion object {
        /** PIN policy `once`, touch policy `never`. */
        val PIN_ONCE = Extension(ASN1ObjectIdentifier(PivKeyEvidence.POLICY_EXTENSION), false, byteArrayOf(2, 1))
    }
}
