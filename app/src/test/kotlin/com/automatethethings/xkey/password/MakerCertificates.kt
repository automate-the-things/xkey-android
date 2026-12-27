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
package com.automatethethings.xkey.password

import java.io.ByteArrayInputStream
import java.math.BigInteger
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec
import java.time.Duration
import java.util.Date
import java.util.concurrent.atomic.AtomicLong
import org.bouncycastle.asn1.ASN1ObjectIdentifier
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.BasicConstraints
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.KeyUsage
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder

/** Certificates of makers of cards and authenticators that exist only in the tests. */
internal object MakerCertificates {

    /** A certificate with its key. */
    class Issued(val certificate: X509Certificate, val pair: KeyPair) {
        val der: ByteArray get() = certificate.encoded
        val name: X500Name get() = X500Name.getInstance(certificate.subjectX500Principal.encoded)
    }

    private val serials = AtomicLong(1)

    fun ecKeyPair(curve: String = "secp256r1"): KeyPair =
        KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec(curve)) }.generateKeyPair()

    fun rsaKeyPair(): KeyPair = KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.generateKeyPair()

    /** A time [days] from now. */
    fun inDays(days: Long): Date = Date(System.currentTimeMillis() + Duration.ofDays(days).toMillis())

    fun extension(oid: String, value: ByteArray, critical: Boolean = false): Extension =
        Extension(ASN1ObjectIdentifier(oid), critical, value)

    /**
     * A certificate for [pair] signed by [issuer], or by itself without one.
     * [constraints] and [usage] are left out when null. [signer] signs instead of
     * the issuer's key, for a certificate that only names its issuer.
     */
    fun issue(
        subject: String,
        issuer: Issued? = null,
        pair: KeyPair = ecKeyPair(),
        constraints: BasicConstraints? = null,
        usage: Int? = null,
        extensions: List<Extension> = emptyList(),
        notBefore: Date = inDays(-1),
        notAfter: Date = inDays(1),
        signer: KeyPair = issuer?.pair ?: pair
    ): Issued {
        val name = X500Name(subject)
        val serial = BigInteger.valueOf(serials.getAndIncrement())
        val builder =
            JcaX509v3CertificateBuilder(issuer?.name ?: name, serial, notBefore, notAfter, name, pair.public)
        constraints?.let { builder.addExtension(Extension.basicConstraints, true, it) }
        usage?.let { builder.addExtension(Extension.keyUsage, true, KeyUsage(it)) }
        extensions.forEach { builder.addExtension(it) }
        val algorithm = if (signer.private.algorithm == "RSA") "SHA256withRSA" else "SHA256withECDSA"
        val der = builder.build(JcaContentSignerBuilder(algorithm).build(signer.private)).encoded
        return Issued(read(der), pair)
    }

    /** A maker's authority: a root without [issuer], an intermediate with one. */
    fun authority(
        subject: String = "CN=Example Maker Root",
        issuer: Issued? = null,
        pathLength: Int? = null,
        extensions: List<Extension> = emptyList(),
        pair: KeyPair = ecKeyPair()
    ): Issued = issue(
        subject = subject,
        issuer = issuer,
        pair = pair,
        constraints = if (pathLength == null) BasicConstraints(true) else BasicConstraints(pathLength),
        usage = KeyUsage.keyCertSign or KeyUsage.cRLSign,
        extensions = extensions
    )

    private fun read(der: ByteArray): X509Certificate =
        CertificateFactory.getInstance("X.509").generateCertificate(ByteArrayInputStream(der)) as X509Certificate
}
