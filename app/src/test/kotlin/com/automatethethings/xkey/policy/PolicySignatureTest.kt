package com.automatethethings.xkey.policy

import java.math.BigInteger
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import org.bouncycastle.asn1.ASN1Integer
import org.bouncycastle.asn1.ASN1Sequence
import org.bouncycastle.util.BigIntegers
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class PolicySignatureTest {

    private val p256Order =
        BigInteger("FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551", 16)

    private val soKey = ecKeyPair("secp256r1")
    private val otherKey = ecKeyPair("secp256r1")

    private fun ecKeyPair(curve: String): KeyPair =
        KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec(curve)) }.generateKeyPair()

    /** Signs like the policy signer: SHA256withECDSA, written as 64-byte r||s. */
    private fun signRaw(key: KeyPair, message: ByteArray): ByteArray {
        val der = Signature.getInstance("SHA256withECDSA").run {
            initSign(key.private)
            update(message)
            sign()
        }
        val seq = ASN1Sequence.getInstance(der)
        val r = ASN1Integer.getInstance(seq.getObjectAt(0)).positiveValue
        val s = ASN1Integer.getInstance(seq.getObjectAt(1)).positiveValue
        return rawOf(r, s)
    }

    private fun rawOf(r: BigInteger, s: BigInteger): ByteArray =
        BigIntegers.asUnsignedByteArray(32, r) + BigIntegers.asUnsignedByteArray(32, s)

    /** The SPKI DER header of an uncompressed P-256 point; the 64 bytes of x||y follow. */
    private val p256SpkiPrefix = "3059301306072a8648ce3d020106082a8648ce3d03010703420004"

    private fun hexBytes(hex: String): ByteArray =
        ByteArray(hex.length / 2) { hex.substring(2 * it, 2 * it + 2).toInt(16).toByte() }

    private fun p256Spki(x: BigInteger, y: BigInteger): ByteArray =
        hexBytes(p256SpkiPrefix) + BigIntegers.asUnsignedByteArray(32, x) + BigIntegers.asUnsignedByteArray(32, y)

    @Test
    fun generatedP256KeyIsP256Spki() {
        assertTrue(PolicySignature.isP256Spki(soKey.public.encoded))
        assertTrue(PolicySignature.isP256Spki(otherKey.public.encoded))
    }

    @Test
    fun allZeroPointIsNotP256Spki() {
        val spki = hexBytes(p256SpkiPrefix + "0".repeat(128))

        assertFalse(PolicySignature.isP256Spki(spki))
        assertFalse(PolicySignature.verify(signingInput, signRaw(soKey, signingInput), spki))
    }

    @Test
    fun pointOffTheCurveIsNotP256Spki() {
        val w = (soKey.public as ECPublicKey).w
        val p256P = BigInteger("FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF", 16)

        // The same encoding with the key's own point reads, so only the point is refused below.
        assertTrue(PolicySignature.isP256Spki(p256Spki(w.affineX, w.affineY)))
        assertFalse(PolicySignature.isP256Spki(p256Spki(w.affineX, w.affineY.add(BigInteger.ONE).mod(p256P))))
        assertFalse(PolicySignature.isP256Spki(p256Spki(w.affineX.add(BigInteger.ONE).mod(p256P), w.affineY)))
    }

    /** Bytes to sign that are no JSON: the check takes them as they are. */
    private val signingInput = "eyJhIjoxfQ.eyJiIjoyfQ".toByteArray(Charsets.US_ASCII)

    @Test
    fun `a signature over the signed bytes verifies`() {
        val signature = signRaw(soKey, signingInput)

        assertTrue(PolicySignature.verify(signingInput, signature, soKey.public.encoded))
        assertFalse(PolicySignature.verify(signingInput, signature, otherKey.public.encoded))
        // Low-S is not required: n - s is the same signature and verifies too.
        val r = BigInteger(1, signature.copyOfRange(0, 32))
        val s = BigInteger(1, signature.copyOfRange(32, 64))
        assertTrue(PolicySignature.verify(signingInput, rawOf(r, p256Order.subtract(s)), soKey.public.encoded))
    }

    @Test
    fun `a changed byte of the signed bytes does not verify`() {
        val signature = signRaw(soKey, signingInput)

        for (i in signingInput.indices) {
            val changed = signingInput.copyOf().also { it[i] = (it[i].toInt() xor 1).toByte() }
            assertFalse("byte $i", PolicySignature.verify(changed, signature, soKey.public.encoded))
        }
        assertFalse(PolicySignature.verify(signingInput.copyOf(signingInput.size - 1), signature, soKey.public.encoded))
        assertFalse(PolicySignature.verify(signingInput + 0, signature, soKey.public.encoded))
        assertFalse(PolicySignature.verify(ByteArray(0), signature, soKey.public.encoded))
        for (i in signature.indices) {
            val changed = signature.copyOf().also { it[i] = (it[i].toInt() xor 1).toByte() }
            assertFalse("signature byte $i", PolicySignature.verify(signingInput, changed, soKey.public.encoded))
        }
    }

    @Test
    fun `a signature of another length or with r or s out of range does not verify`() {
        val good = signRaw(soKey, signingInput)
        val der = Signature.getInstance("SHA256withECDSA").run {
            initSign(soKey.private)
            update(signingInput)
            sign()
        }
        for (bad in listOf(ByteArray(0), good.copyOf(63), good + 0, der)) {
            assertFalse("${bad.size} bytes", PolicySignature.verify(signingInput, bad, soKey.public.encoded))
        }

        val r = BigInteger(1, good.copyOfRange(0, 32))
        val s = BigInteger(1, good.copyOfRange(32, 64))
        val max = BigInteger.ONE.shiftLeft(256).subtract(BigInteger.ONE)
        for (outOfRange in listOf(BigInteger.ZERO, p256Order, max)) {
            assertFalse("r=$outOfRange",
                PolicySignature.verify(signingInput, rawOf(outOfRange, s), soKey.public.encoded))
            assertFalse("s=$outOfRange",
                PolicySignature.verify(signingInput, rawOf(r, outOfRange), soKey.public.encoded))
        }
    }

    @Test
    fun `a key that is not P-256 does not verify`() {
        val signature = signRaw(soKey, signingInput)
        val rsa = KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.generateKeyPair()
        val w = (soKey.public as ECPublicKey).w
        val keys = mapOf(
            "P-384" to ecKeyPair("secp384r1").public.encoded,
            "RSA" to rsa.public.encoded,
            "point off the curve" to p256Spki(w.affineX, w.affineY.xor(BigInteger.ONE)),
            "no bytes" to ByteArray(0),
            "garbage" to ByteArray(91) { 0x30 },
            "cut" to soKey.public.encoded.copyOf(40),
        )
        for ((name, key) in keys) {
            assertFalse(name, PolicySignature.verify(signingInput, signature, key))
        }
    }

    @Test
    fun `a P-256 key signs classical and any other key has no class`() {
        assertEquals(PolicySignatureClass.CLASSICAL, PolicySignature.classOfKey(soKey.public.encoded))

        val w = (soKey.public as ECPublicKey).w
        val others = mapOf(
            "P-384" to ecKeyPair("secp384r1").public.encoded,
            "point off the curve" to p256Spki(w.affineX, w.affineY.xor(BigInteger.ONE)),
            "no bytes" to ByteArray(0),
            "garbage" to ByteArray(91) { 0x30 },
        )
        for ((name, key) in others) {
            assertNull(name, PolicySignature.classOfKey(key))
        }
    }

    @Test
    fun `only ES256 names a class`() {
        assertEquals(PolicySignatureClass.CLASSICAL, PolicySignature.classOfAlg("ES256"))
        for (alg in listOf(null, "", "es256", "ES384", "ML-DSA-65-ES384", "none")) {
            assertNull("alg $alg", PolicySignature.classOfAlg(alg))
        }
    }

    @Test
    fun keyIdIsSha256OfSpki() {
        val spki = soKey.public.encoded
        val expected = MessageDigest.getInstance("SHA-256").digest(spki)
            .joinToString("") { "%02x".format(it.toInt() and 0xff) }
        assertEquals(expected, PolicySignature.keyId(spki))
        assertEquals(64, PolicySignature.keyId(spki).length)
        assertEquals(PolicySignature.keyId(spki), PolicySignature.keyId(spki).lowercase())
        assertEquals("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            PolicySignature.keyId(ByteArray(0)))
    }
}
