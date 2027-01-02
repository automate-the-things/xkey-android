// SPDX-License-Identifier: AGPL-3.0-only
package com.automatethethings.xkey.tlsproof

import java.math.BigInteger
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Test

class CertificatesTest {

    private fun pair(curve: String) = KeyPairGenerator.getInstance("EC").run {
        initialize(ECGenParameterSpec(curve))
        generateKeyPair()
    }

    @Test
    fun `a certificate holds the key and verifies under its issuer`() {
        val issuer = pair("secp256r1")
        for (curve in listOf("secp256r1", "secp384r1")) {
            val key = pair(curve).public
            val certificate = Certificates.issue(key, "subject", "issuer") { body ->
                Signature.getInstance("SHA256withECDSA").run {
                    initSign(issuer.private)
                    update(body)
                    sign()
                }
            }
            certificate.verify(issuer.public)
            certificate.checkValidity()
            assertArrayEquals(key.encoded, certificate.publicKey.encoded)
            assertEquals("CN=subject", certificate.subjectX500Principal.name)
            assertEquals("CN=issuer", certificate.issuerX500Principal.name)
            assertNull(Attestation.of(certificate))
        }
    }

    private fun description(level: Int, challenge: ByteArray) = Der.write(
        Der.SEQUENCE,
        Der.write(Der.INTEGER, BigInteger.valueOf(300).toByteArray()),
        Der.write(Der.ENUMERATED, byteArrayOf(1)),
        Der.write(Der.INTEGER, byteArrayOf(41)),
        Der.write(Der.ENUMERATED, byteArrayOf(level.toByte())),
        Der.write(Der.OCTET_STRING, challenge),
        Der.write(Der.OCTET_STRING),
        // An authorization list with a tag above 30, which only these unread fields have.
        Der.write(Der.SEQUENCE, byteArrayOf(0xBF.toByte(), 0x85.toByte(), 0x3D, 0x01, 0x00)),
        Der.write(Der.SEQUENCE),
    )

    @Test
    fun `an attestation's levels and challenge are read`() {
        val challenge = ByteArray(200) { it.toByte() }
        val read = Attestation.parse(description(2, challenge))
        assertEquals(300, read.version)
        assertEquals("trusted environment", read.attestationLevel)
        assertEquals("StrongBox", read.keyLevel)
        assertArrayEquals(challenge, read.challenge)
        assertEquals("software", Attestation.parse(description(0, challenge)).keyLevel)
        assertEquals("level 7", Attestation.parse(description(7, challenge)).keyLevel)
    }

    @Test
    fun `cut or wrong DER is refused, never read as something`() {
        val whole = description(1, ByteArray(200))
        for (size in 0 until whole.size) {
            assertThrows("$size bytes", RuntimeException::class.java) { Attestation.parse(whole.copyOf(size)) }
        }
        assertThrows(IllegalArgumentException::class.java) { Attestation.parse(Der.write(Der.SEQUENCE)) }
        assertThrows(IllegalArgumentException::class.java) { Der.read(byteArrayOf(0x04, 0x80.toByte())) }
    }
}
