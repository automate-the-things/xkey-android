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

import java.math.BigInteger
import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.interfaces.ECPrivateKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECPrivateKeySpec
import java.security.spec.X509EncodedKeySpec
import java.util.Date
import org.bouncycastle.asn1.ASN1Primitive
import org.bouncycastle.asn1.DERNull
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers
import org.bouncycastle.asn1.pkcs.RSAPublicKey
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.AlgorithmIdentifier
import org.bouncycastle.asn1.x509.Certificate
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.crypto.agreement.ECDHBasicAgreement
import org.bouncycastle.crypto.digests.SHA256Digest
import org.bouncycastle.crypto.encodings.OAEPEncoding
import org.bouncycastle.crypto.engines.RSABlindedEngine
import org.bouncycastle.crypto.macs.HMac
import org.bouncycastle.crypto.params.AsymmetricKeyParameter
import org.bouncycastle.crypto.params.ECPrivateKeyParameters
import org.bouncycastle.crypto.params.ECPublicKeyParameters
import org.bouncycastle.crypto.params.KeyParameter
import org.bouncycastle.crypto.util.PrivateKeyFactory
import org.bouncycastle.crypto.util.PublicKeyFactory
import org.bouncycastle.crypto.util.SubjectPublicKeyInfoFactory
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import org.bouncycastle.util.BigIntegers
import org.bouncycastle.util.encoders.Hex
import org.json.JSONObject
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Unit tests for [VaultKeySeal]: go-xkms's vector for the key factor, round
 * trips opened with Bouncy Castle's own primitives as the desktop would, and
 * the keys it refuses.
 */
class VaultKeySealTest {

    private val vectors = JSONObject(
        checkNotNull(javaClass.getResourceAsStream("/usb-vault/usb_vault_vectors.json"))
            .use { it.readBytes() }.toString(Charsets.UTF_8)
    )
    private val rfc5903 = vectors.getJSONObject("rfc5903")
    private val keyFactor = vectors.getJSONObject("key_factor")
    private val responder = Hex.decode(rfc5903.getString("responder_public_pkix"))

    /** RFC 5903 section 8.1's initiator, the vector's ephemeral key. */
    private fun initiator(): KeyPair {
        val i = BigInteger(RFC5903_I.replace(" ", ""), 16)
        val factory = KeyFactory.getInstance("EC")
        val public = factory.generatePublic(X509EncodedKeySpec(Hex.decode(rfc5903.getString("initiator_public_pkix"))))
        val curve = (public as java.security.interfaces.ECPublicKey).params
        return KeyPair(public, factory.generatePrivate(ECPrivateKeySpec(i, curve)))
    }

    private fun ecKeyPair(curve: String): KeyPair =
        KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec(curve)) }.generateKeyPair()

    private fun rsaKeyPair(bits: Int): KeyPair =
        KeyPairGenerator.getInstance("RSA").apply { initialize(bits) }.generateKeyPair()

    private fun certificate(pair: KeyPair, signature: String): ByteArray {
        val name = X500Name("CN=example.com")
        return JcaX509v3CertificateBuilder(name, BigInteger.ONE, Date(0), Date(1000), name, pair.public)
            .build(JcaContentSignerBuilder(signature).build(pair.private)).encoded
    }

    private fun hmac(key: ByteArray, message: ByteArray): ByteArray = HMac(SHA256Digest()).run {
        init(KeyParameter(key))
        update(message, 0, message.size)
        ByteArray(macSize).also { doFinal(it, 0) }
    }

    /** The desktop's side of an EC seal: ECDH, then RFC 5869 written out for one block. */
    private fun openEc(private: ECPrivateKeyParameters, fingerprint: String, challenge: ByteArray): ByteArray {
        val z = ECDHBasicAgreement().run {
            init(private)
            BigIntegers.asUnsignedByteArray(fieldSize, calculateAgreement(PublicKeyFactory.createKey(challenge)))
        }
        val info = "xkms/staticpw/vault/v1/key-secret|ECDH-ES+HKDF-SHA256|$fingerprint"
        return hmac(hmac(ByteArray(32), z), info.toByteArray(Charsets.UTF_8) + 1)
    }

    private fun assertRefused(publicKey: ByteArray? = null, certificate: ByteArray? = null) {
        assertThrows(VaultCredentialInvalidException::class.java) {
            VaultKeySeal.parsePublicKey(publicKey = publicKey, certificate = certificate)
        }
    }

    @Test
    fun `the RFC 5903 scalar is the vector's initiator`() {
        val private = initiator().private as ECPrivateKey
        val domain = (PublicKeyFactory.createKey(responder) as ECPublicKeyParameters).parameters
        val public = ECPublicKeyParameters(domain.g.multiply(private.s), domain)

        assertEquals(
            rfc5903.getString("initiator_public_pkix"),
            Hex.toHexString(SubjectPublicKeyInfoFactory.createSubjectPublicKeyInfo(public).encoded)
        )
        assertEquals(rfc5903.getString("initiator_public_pkix"), keyFactor.getString("challenge_pkix"))
    }

    @Test
    fun `the key factor vector is reproduced`() {
        val requests = vectors.getJSONArray("requests")
        val request = (0 until requests.length()).map { requests.getJSONObject(it) }
            .single { it.getString("name") == "enroll key factor" }
        val params = JSONObject(request.getString("json")).getJSONObject("params")
        val credential = PasswordVaultCredential.fromJson(params, enrolling = true) as PasswordVaultCredential.Key

        val key = VaultKeySeal.parsePublicKey(credential.publicKey, credential.certificate)
        assertEquals(keyFactor.getString("fingerprint"), VaultKeySeal.fingerprint(key))
        assertArrayEquals(responder, key.encoded)

        val sealed = VaultKeySeal.seal(key, initiator())

        assertEquals(keyFactor.getString("algorithm"), key.algorithm)
        assertEquals(keyFactor.getString("algorithm"), sealed.algorithm)
        assertEquals(keyFactor.getString("challenge_pkix"), Hex.toHexString(sealed.challenge))
        assertEquals(keyFactor.getString("check"), Hex.toHexString(sealed.check))
        assertEquals(keyFactor.getString("check"), Hex.toHexString(VaultKeySeal.check(sealed.secret)))
    }

    @Test
    fun `an EC seal opens with the private key on every supported curve`() {
        for (curve in listOf("secp256r1", "secp384r1", "secp521r1")) {
            val pair = ecKeyPair(curve)
            val key = VaultKeySeal.parsePublicKey(publicKey = pair.public.encoded)

            val first = VaultKeySeal.seal(key)
            val second = VaultKeySeal.seal(key)

            assertEquals(curve, "ECDH-ES+HKDF-SHA256", first.algorithm)
            assertEquals(curve, 32, first.secret.size)
            val private = PrivateKeyFactory.createKey(pair.private.encoded) as ECPrivateKeyParameters
            val opened = openEc(private, VaultKeySeal.fingerprint(key), first.challenge)
            assertArrayEquals(curve, first.secret, opened)
            assertArrayEquals(curve, hmac(opened, CHECK_MESSAGE), first.check)
            assertFalse(curve, first.challenge.contentEquals(second.challenge))
            assertFalse(curve, first.secret.contentEquals(second.secret))
        }
    }

    @Test
    fun `an RSA seal opens with Bouncy Castle's OAEP`() {
        val pair = rsaKeyPair(2048)
        val key = VaultKeySeal.parsePublicKey(publicKey = pair.public.encoded)

        val first = VaultKeySeal.seal(key)
        val second = VaultKeySeal.seal(key)

        assertEquals("RSA-OAEP-256", first.algorithm)
        assertEquals("RSA-OAEP-256", key.algorithm)
        assertEquals(256, first.challenge.size)
        val opened = openRsa(PrivateKeyFactory.createKey(pair.private.encoded), first.challenge)
        assertEquals(32, opened.size)
        assertArrayEquals(first.secret, opened)
        assertArrayEquals(hmac(opened, CHECK_MESSAGE), first.check)
        assertFalse(first.secret.contentEquals(second.secret))
    }

    private fun openRsa(private: AsymmetricKeyParameter, challenge: ByteArray): ByteArray =
        OAEPEncoding(RSABlindedEngine(), SHA256Digest(), SHA256Digest(), null).run {
            init(false, private)
            processBlock(challenge, 0, challenge.size)
        }

    @Test
    fun `a certificate yields its key's fingerprint, expired or not`() {
        for ((pair, signature) in listOf(
            ecKeyPair("secp384r1") to "SHA384withECDSA",
            rsaKeyPair(2048) to "SHA256withRSA"
        )) {
            val fromCertificate = VaultKeySeal.parsePublicKey(certificate = certificate(pair, signature))
            val fromSpki = VaultKeySeal.parsePublicKey(publicKey = pair.public.encoded)

            assertArrayEquals(pair.public.encoded, fromCertificate.encoded)
            assertEquals(VaultKeySeal.fingerprint(fromSpki), VaultKeySeal.fingerprint(fromCertificate))
        }
    }

    @Test
    fun `an unsupported key is refused`() {
        val bouncyCastle = BouncyCastleProvider()
        assertRefused(publicKey = rsaKeyPair(1024).public.encoded)
        assertRefused(certificate = certificate(rsaKeyPair(1024), "SHA256withRSA"))
        assertRefused(publicKey = KeyPairGenerator.getInstance("Ed25519").generateKeyPair().public.encoded)
        for (curve in listOf("secp256k1", "secp224r1", "brainpoolP256r1")) {
            val pair = KeyPairGenerator.getInstance("EC", bouncyCastle)
                .apply { initialize(ECGenParameterSpec(curve)) }.generateKeyPair()
            assertRefused(publicKey = pair.public.encoded)
        }
    }

    @Test
    fun `an RSA key whose exponent encrypts nothing is refused`() {
        val modulus = (rsaKeyPair(2048).public as java.security.interfaces.RSAPublicKey).modulus
        val algorithm = AlgorithmIdentifier(PKCSObjectIdentifiers.rsaEncryption, DERNull.INSTANCE)
        fun spki(exponent: Long) =
            SubjectPublicKeyInfo(algorithm, RSAPublicKey(modulus, BigInteger.valueOf(exponent))).encoded

        assertRefused(publicKey = spki(1))
        assertRefused(publicKey = spki(2))
        assertRefused(publicKey = spki((1L shl 31) + 1))
        VaultKeySeal.parsePublicKey(publicKey = spki(3))
    }

    @Test
    fun `a malformed key is refused`() {
        assertRefused()
        assertRefused(publicKey = responder, certificate = responder)
        assertRefused(publicKey = ByteArray(0))
        assertRefused(publicKey = "not a key".toByteArray(Charsets.UTF_8))
        assertRefused(publicKey = byteArrayOf(0x02, 0x01, 0x01))
        assertRefused(publicKey = responder.copyOf(responder.size - 1))
        assertRefused(publicKey = responder + 0)
        assertRefused(certificate = ByteArray(0))
        assertRefused(certificate = responder)
        assertRefused(publicKey = certificate(ecKeyPair("secp256r1"), "SHA256withECDSA"))
        val ec = SubjectPublicKeyInfo.getInstance(responder).algorithm
        assertRefused(publicKey = SubjectPublicKeyInfo(ec, ByteArray(0)).encoded)
        assertRefused(publicKey = SubjectPublicKeyInfo(ec, ByteArray(1)).encoded)
        // One bit off the curve.
        assertRefused(publicKey = responder.clone().also { it[it.size - 1] = (it.last().toInt() xor 1).toByte() })
    }

    @Test
    fun `a second encoding of a key is refused, so it has one fingerprint`() {
        val public = PublicKeyFactory.createKey(responder) as ECPublicKeyParameters
        val info = SubjectPublicKeyInfo.getInstance(responder)

        assertRefused(publicKey = SubjectPublicKeyInfo(info.algorithm, public.q.getEncoded(true)).encoded)
    }

    @Test
    fun `a certificate that is BER and not DER is refused`() {
        val der = certificate(rsaKeyPair(2048), "SHA256withRSA")
        VaultKeySeal.parsePublicKey(certificate = der)
        // The outer SEQUENCE's header is 30 82 and two length bytes.
        val body = der.copyOfRange(4, der.size)
        val indefinite = byteArrayOf(0x30, 0x80.toByte()) + body + ByteArray(2)
        val paddedLength = byteArrayOf(0x30, 0x83.toByte(), 0, der[2], der[3]) + body

        for (ber in listOf(indefinite, paddedLength)) {
            assertArrayEquals(der, Certificate.getInstance(ASN1Primitive.fromByteArray(ber)).getEncoded("DER"))
            assertRefused(certificate = ber)
        }
    }

    @Test
    fun `an ephemeral key of another curve, or for an RSA key, is refused`() {
        val ec = VaultKeySeal.parsePublicKey(publicKey = responder)
        val rsa = VaultKeySeal.parsePublicKey(publicKey = rsaKeyPair(2048).public.encoded)

        assertThrows(IllegalArgumentException::class.java) { VaultKeySeal.seal(ec, ecKeyPair("secp384r1")) }
        assertThrows(IllegalArgumentException::class.java) { VaultKeySeal.seal(rsa, ecKeyPair("secp256r1")) }
    }

    @Test
    fun `zero wipes the secret and it is in no text form`() {
        val sealed = VaultKeySeal.seal(VaultKeySeal.parsePublicKey(publicKey = responder))
        assertFalse(sealed.toString().contains(Hex.toHexString(sealed.secret)))

        sealed.zero()

        assertTrue(sealed.secret.all { it == 0.toByte() })
    }

    private companion object {
        /** The published test scalar i of RFC 5903 section 8.1. */
        const val RFC5903_I = "C88F01F5 10D9AC3F 70A292DA A2316DE5 44E9AAB8 AFE84049 C62A9C57 862D1433"

        val CHECK_MESSAGE = "xkms/staticpw/vault/v1/key-check".toByteArray(Charsets.UTF_8)
    }
}
