// SPDX-License-Identifier: AGPL-3.0-only
package com.automatethethings.xkey.policy

import java.math.BigInteger
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.util.Base64
import org.bouncycastle.asn1.ASN1Integer
import org.bouncycastle.asn1.ASN1Sequence
import org.bouncycastle.util.BigIntegers
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class PolicySignatureTest {

    private val p256Order =
        BigInteger("FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551", 16)

    private val payloadText = """{"policy_serial":42,"org_id":"example.org","policy":{"require_pin":true}}"""

    private val soKey = ecKeyPair("secp256r1")
    private val otherKey = ecKeyPair("secp256r1")

    private fun ecKeyPair(curve: String): KeyPair =
        KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec(curve)) }.generateKeyPair()

    private fun canonical(payload: String): ByteArray =
        CanonicalJson.encode(CanonicalJson.parse(payload.toByteArray(Charsets.UTF_8)))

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

    private fun envelope(payload: String, kid: String, sig: ByteArray): PolicyEnvelope {
        val sigText = Base64.getUrlEncoder().withoutPadding().encodeToString(sig)
        val text = """{"payload":$payload,"alg":"ES256","kid":"$kid","sig":"$sigText"}"""
        return PolicyEnvelope.parse(text.toByteArray(Charsets.UTF_8))
    }

    private fun signedEnvelope(
        signer: KeyPair = soKey,
        kid: String = PolicySignature.keyId(signer.public.encoded),
    ): PolicyEnvelope = envelope(payloadText, kid, signRaw(signer, canonical(payloadText)))

    @Test
    fun goodSignatureVerifies() {
        assertTrue(PolicySignature.verify(signedEnvelope(), soKey.public.encoded))
    }

    @Test
    fun wrongKeyFails() {
        // The kid names the verifying key, so only the signature itself fails.
        val env = signedEnvelope(signer = soKey, kid = PolicySignature.keyId(otherKey.public.encoded))
        assertFalse(PolicySignature.verify(env, otherKey.public.encoded))
    }

    @Test
    fun kidMismatchFails() {
        val soKid = PolicySignature.keyId(soKey.public.encoded)
        assertFalse(PolicySignature.verify(signedEnvelope(kid = PolicySignature.keyId(otherKey.public.encoded)),
            soKey.public.encoded))
        assertFalse(PolicySignature.verify(signedEnvelope(kid = soKid.uppercase()), soKey.public.encoded))
        assertFalse(PolicySignature.verify(signedEnvelope(kid = soKid.dropLast(1)), soKey.public.encoded))
        assertFalse(PolicySignature.verify(signedEnvelope(kid = "so-key-1"), soKey.public.encoded))
    }

    @Test
    fun tamperedPayloadFails() {
        val good = signedEnvelope()
        val tampered = envelope(payloadText.replace("42", "43"), good.kid, good.sig)
        assertFalse(PolicySignature.verify(tampered, soKey.public.encoded))
        val added = envelope(payloadText.replace("}}", "},\"x\":1}"), good.kid, good.sig)
        assertFalse(PolicySignature.verify(added, soKey.public.encoded))
        val flipped = good.sig.copyOf().also { it[10] = (it[10].toInt() xor 1).toByte() }
        assertFalse(PolicySignature.verify(envelope(payloadText, good.kid, flipped), soKey.public.encoded))
    }

    @Test
    fun reorderedPayloadStillVerifies() {
        val good = signedEnvelope()
        val reordered = """
            {
              "policy": { "require_pin": true },
              "org_id": "example.org",
              "policy_serial": 42
            }
        """
        assertTrue(PolicySignature.verify(envelope(reordered, good.kid, good.sig), soKey.public.encoded))
    }

    @Test
    fun derSignatureRefused() {
        val der = Signature.getInstance("SHA256withECDSA").run {
            initSign(soKey.private)
            update(canonical(payloadText))
            sign()
        }
        val env = envelope(payloadText, PolicySignature.keyId(soKey.public.encoded), der)
        assertFalse(PolicySignature.verify(env, soKey.public.encoded))
        val short = signedEnvelope().sig.copyOf(63)
        assertFalse(PolicySignature.verify(envelope(payloadText, env.kid, short), soKey.public.encoded))
        val long = signedEnvelope().sig + byteArrayOf(0)
        assertFalse(PolicySignature.verify(envelope(payloadText, env.kid, long), soKey.public.encoded))
    }

    @Test
    fun zeroOrOverOrderScalarRefused() {
        val good = signedEnvelope()
        val r = BigInteger(1, good.sig.copyOfRange(0, 32))
        val s = BigInteger(1, good.sig.copyOfRange(32, 64))
        val max = BigInteger.ONE.shiftLeft(256).subtract(BigInteger.ONE)
        for ((badR, badS) in listOf(
            BigInteger.ZERO to s, r to BigInteger.ZERO, BigInteger.ZERO to BigInteger.ZERO,
            p256Order to s, r to p256Order, r.add(p256Order).takeIf { it <= max } to s,
            max to s, r to max,
        )) {
            if (badR == null) continue
            assertFalse("r=$badR s=$badS",
                PolicySignature.verify(envelope(payloadText, good.kid, rawOf(badR, badS)), soKey.public.encoded))
        }
        // Low-S is not required: n - s is the same signature and still verifies.
        val highS = rawOf(r, p256Order.subtract(s))
        assertTrue(PolicySignature.verify(envelope(payloadText, good.kid, highS), soKey.public.encoded))
    }

    @Test
    fun p384KeyRefused() {
        val p384 = ecKeyPair("secp384r1")
        val p384Kid = PolicySignature.keyId(p384.public.encoded)
        // A 64-byte r||s over the payload with the P-384 key's kid: refused for the curve.
        val der = Signature.getInstance("SHA256withECDSA").run {
            initSign(p384.private)
            update(canonical(payloadText))
            sign()
        }
        val seq = ASN1Sequence.getInstance(der)
        val r = ASN1Integer.getInstance(seq.getObjectAt(0)).positiveValue
        val s = ASN1Integer.getInstance(seq.getObjectAt(1)).positiveValue
        if (r.bitLength() <= 256 && s.bitLength() <= 256) {
            assertFalse(PolicySignature.verify(envelope(payloadText, p384Kid, rawOf(r, s)), p384.public.encoded))
        }
        assertFalse(PolicySignature.verify(signedEnvelope(kid = p384Kid), p384.public.encoded))

        val rsa = KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.generateKeyPair()
        val rsaKid = PolicySignature.keyId(rsa.public.encoded)
        assertFalse(PolicySignature.verify(signedEnvelope(kid = rsaKid), rsa.public.encoded))
        // Bytes that are no key at all are refused without an exception.
        for (garbage in listOf(ByteArray(0), ByteArray(91) { 0x30 }, soKey.public.encoded.copyOf(40))) {
            assertFalse(PolicySignature.verify(signedEnvelope(kid = PolicySignature.keyId(garbage)), garbage))
        }
    }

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
        assertFalse(PolicySignature.verify(signedEnvelope(kid = PolicySignature.keyId(spki)), spki))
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
            "cut" to soKey.public.encoded.copyOf(40),
        )
        for ((name, key) in keys) {
            assertFalse(name, PolicySignature.verify(signingInput, signature, key))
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
