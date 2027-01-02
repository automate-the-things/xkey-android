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

import com.automatethethings.xkey.crypto.CborEncoder
import java.io.ByteArrayInputStream
import java.math.BigInteger
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.Signature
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

    /** An authenticator's certificate as WebAuthn section 8.2.1 asks for it. */
    fun authenticator(
        issuer: Issued,
        subject: String = "C=SE,O=Example,OU=Authenticator Attestation,CN=Example Authenticator",
        pair: KeyPair = ecKeyPair(),
        constraints: BasicConstraints? = BasicConstraints(false),
        extensions: List<Extension> = emptyList()
    ): Issued = issue(subject, issuer, pair, constraints, extensions = extensions)

    fun read(der: ByteArray): X509Certificate =
        CertificateFactory.getInstance("X.509").generateCertificate(ByteArrayInputStream(der)) as X509Certificate
}

/**
 * A passkey's registration as an authenticator and a browser make it. Each part
 * has a good value and can be given another; what the authenticator signs is
 * signed after that, so a test changes one part and nothing else.
 */
internal class MadeRegistration(
    authenticator: MakerCertificates.Issued,
    rpId: String = RP_ID,
    credentialId: ByteArray = CREDENTIAL_ID,
    flags: Int = USER_PRESENT or USER_VERIFIED or CREDENTIAL_DATA,
    afterCredentialId: ByteArray = COSE_KEY,
    clientData: String = clientData(),
    private val format: String = "packed",
    private val algorithm: Any? = ES256,
    signatureName: String = "SHA256withECDSA",
    private val certificates: List<ByteArray>? = listOf(authenticator.der),
    signer: KeyPair = authenticator.pair
) {
    val clientData: ByteArray = clientData.toByteArray()

    val authenticatorData: ByteArray = sha256(rpId.toByteArray()) + flags.toByte() + ByteArray(4) + AAGUID +
        byteArrayOf((credentialId.size shr 8).toByte(), credentialId.size.toByte()) + credentialId + afterCredentialId

    val signature: ByteArray = Signature.getInstance(signatureName).run {
        initSign(signer.private)
        update(authenticatorData + sha256(this@MadeRegistration.clientData))
        sign()
    }

    fun attestation(
        authenticatorData: ByteArray = this.authenticatorData,
        signature: ByteArray = this.signature
    ): ByteArray {
        val statement = linkedMapOf("alg" to algorithm, "sig" to signature)
        certificates?.let { statement["x5c"] = it }
        return CborEncoder.encode(
            mapOf(
                "fmt" to format,
                "attStmt" to if (format == "none") emptyMap<String, Any>() else statement,
                "authData" to authenticatorData
            )
        )
    }

    companion object {
        const val RP_ID = "example.com"
        const val USER_PRESENT = 0x01
        const val USER_VERIFIED = 0x04
        const val CREDENTIAL_DATA = 0x40
        const val EXTENSION_DATA = 0x80
        const val ES256 = -7
        const val RS256 = -257
        val CREDENTIAL_ID = ByteArray(32) { it.toByte() }
        val AAGUID = ByteArray(16) { (0xA0 + it).toByte() }
        val COSE_KEY: ByteArray = CborEncoder.encodeCOSEEC2Key(ByteArray(32) { 1 }, ByteArray(32) { 2 })

        fun clientData(type: String = "webauthn.create") =
            """{"type":"$type","challenge":"AAECAw","origin":"https://$RP_ID","crossOrigin":false}"""

        fun sha256(bytes: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(bytes)

        fun base64Url(bytes: ByteArray): String = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)

        /** The registration document. */
        fun document(
            attestation: ByteArray,
            clientData: ByteArray = clientData().toByteArray(),
            id: ByteArray = CREDENTIAL_ID,
            rawId: ByteArray = id
        ): String = """{"id":"${base64Url(id)}","rawId":"${base64Url(rawId)}","type":"public-key",""" +
            """"authenticatorAttachment":"cross-platform","response":{"attestationObject":"${base64Url(attestation)}",""" +
            """"clientDataJSON":"${base64Url(clientData)}","transports":["usb"]}}"""
    }
}
