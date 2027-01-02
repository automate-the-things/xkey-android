// SPDX-License-Identifier: AGPL-3.0-only
package com.automatethethings.xkey.tlsproof

import java.io.ByteArrayInputStream
import java.math.BigInteger
import java.security.PublicKey
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.time.Instant
import java.time.ZoneOffset
import java.time.format.DateTimeFormatter

/** The DER this module writes and reads: definite lengths and tag numbers below 31 only. */
object Der {
    const val INTEGER = 0x02
    const val BIT_STRING = 0x03
    const val OCTET_STRING = 0x04
    const val OID = 0x06
    const val ENUMERATED = 0x0A
    const val UTF8_STRING = 0x0C
    const val UTC_TIME = 0x17
    const val SEQUENCE = 0x30
    const val SET = 0x31

    class Value(val tag: Int, val content: ByteArray) {
        fun children(): List<Value> = read(content)
    }

    fun write(tag: Int, vararg parts: ByteArray): ByteArray {
        val content = parts.fold(ByteArray(0), ByteArray::plus)
        val length = when {
            content.size < 0x80 -> byteArrayOf(content.size.toByte())
            else -> BigInteger.valueOf(content.size.toLong()).toByteArray().dropWhile { it == 0.toByte() }.toByteArray()
                .let { byteArrayOf((0x80 or it.size).toByte()) + it }
        }
        return byteArrayOf(tag.toByte()) + length + content
    }

    /** The values in [bytes], one after the other. Throws IllegalArgumentException when they are not DER. */
    fun read(bytes: ByteArray): List<Value> {
        val values = mutableListOf<Value>()
        var at = 0
        while (at < bytes.size) {
            require(at + 2 <= bytes.size) { "DER ends inside a header" }
            val tag = bytes[at].toInt() and 0xFF
            require(tag and 0x1F != 0x1F) { "DER tag above 30" }
            var length = bytes[at + 1].toInt() and 0xFF
            at += 2
            if (length >= 0x80) {
                val size = length and 0x7F
                require(size in 1..3 && at + size <= bytes.size) { "DER length of $size bytes" }
                length = 0
                repeat(size) { length = (length shl 8) or (bytes[at++].toInt() and 0xFF) }
            }
            require(at + length <= bytes.size) { "DER value of $length bytes, ${bytes.size - at} present" }
            values += Value(tag, bytes.copyOfRange(at, at + length))
            at += length
        }
        return values
    }
}

/** What the Keystore attestation extension of a key's certificate says. */
class Attestation(val version: Int, val attestationLevel: String, val keyLevel: String, val challenge: ByteArray) {
    companion object {
        private const val EXTENSION = "1.3.6.1.4.1.11129.2.1.17"
        private val LEVELS = listOf("software", "trusted environment", "StrongBox")

        /** The attestation in [certificate], or null when it has no such extension. */
        fun of(certificate: X509Certificate): Attestation? =
            certificate.getExtensionValue(EXTENSION)?.let { parse(Der.read(it).single().content) }

        /** Reads a KeyDescription: version, level, KeyMint version, KeyMint level, challenge, then fields not read here. */
        fun parse(description: ByteArray): Attestation {
            val fields = Der.read(description).single().children()
            require(fields.size >= 5 && fields[4].tag == Der.OCTET_STRING) { "not a KeyDescription" }
            return Attestation(
                BigInteger(fields[0].content).toInt(), level(fields[1]), level(fields[3]), fields[4].content
            )
        }

        private fun level(value: Der.Value): String {
            require(value.tag == Der.ENUMERATED) { "not a security level" }
            val number = BigInteger(value.content).toInt()
            return LEVELS.getOrNull(number) ?: "level $number"
        }
    }
}

object Certificates {
    private const val ECDSA_WITH_SHA256 = "2A8648CE3D040302"
    private const val COMMON_NAME = "550403"

    /** The certificate of [key], named [subject], signed by [issuer] with SHA256withECDSA through [sign]. */
    fun issue(key: PublicKey, subject: String, issuer: String, sign: (ByteArray) -> ByteArray): X509Certificate {
        val algorithm = Der.write(Der.SEQUENCE, Der.write(Der.OID, bytes(ECDSA_WITH_SHA256)))
        val body = Der.write(
            Der.SEQUENCE,
            Der.write(0xA0, Der.write(Der.INTEGER, byteArrayOf(2))),
            Der.write(Der.INTEGER, BigInteger.valueOf(System.nanoTime()).abs().add(BigInteger.ONE).toByteArray()),
            algorithm,
            name(issuer),
            Der.write(Der.SEQUENCE, time(Instant.now().minusSeconds(DAY)), time(Instant.now().plusSeconds(30 * DAY))),
            name(subject),
            key.encoded,
        )
        val der = Der.write(Der.SEQUENCE, body, algorithm, Der.write(Der.BIT_STRING, byteArrayOf(0), sign(body)))
        return CertificateFactory.getInstance("X.509")
            .generateCertificate(ByteArrayInputStream(der)) as X509Certificate
    }

    private const val DAY = 86_400L

    private fun name(text: String) = Der.write(
        Der.SEQUENCE,
        Der.write(
            Der.SET,
            Der.write(
                Der.SEQUENCE, Der.write(Der.OID, bytes(COMMON_NAME)),
                Der.write(Der.UTF8_STRING, text.toByteArray())
            )
        )
    )

    private fun time(at: Instant) = Der.write(
        Der.UTC_TIME, DateTimeFormatter.ofPattern("yyMMddHHmmss'Z'").withZone(ZoneOffset.UTC).format(at).toByteArray()
    )

    private fun bytes(hex: String) = hex.chunked(2).map { it.toInt(16).toByte() }.toByteArray()
}
