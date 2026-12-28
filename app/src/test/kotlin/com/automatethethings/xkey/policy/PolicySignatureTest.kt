package com.automatethethings.xkey.policy

import com.automatethethings.xkey.enterprise.PolicyTestSigner
import java.math.BigInteger
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.util.Base64
import org.bouncycastle.asn1.ASN1Integer
import org.bouncycastle.asn1.ASN1ObjectIdentifier
import org.bouncycastle.asn1.ASN1Sequence
import org.bouncycastle.asn1.DERNull
import org.bouncycastle.asn1.x509.AlgorithmIdentifier
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo
import org.bouncycastle.util.BigIntegers
import org.junit.Assert.assertArrayEquals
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
    fun `only the two accepted algorithms name a class`() {
        assertEquals(PolicySignatureClass.CLASSICAL, PolicySignature.classOfAlg("ES256"))
        assertEquals(PolicySignatureClass.HYBRID, PolicySignature.classOfAlg("ML-DSA-65-ES384"))
        for (alg in listOf(null, "", "es256", "ES384", "ml-dsa-65-es384", "ML-DSA-65", "ML-DSA-87-ES384", "none")) {
            assertNull("alg $alg", PolicySignature.classOfAlg(alg))
        }
    }

    private val compositeKey by lazy { PolicyTestSigner.composite() }
    private val compositeSpki by lazy { PolicyTestSigner.spki(compositeKey) }
    private val compositeSignature by lazy { PolicyTestSigner.signComposite(compositeKey, signingInput) }

    /** The raw composite key: what the SPKI's bit string holds. */
    private val rawCompositeKey by lazy { SubjectPublicKeyInfo.getInstance(compositeSpki).publicKeyData.octets }

    private fun verifiesComposite(signature: ByteArray, spki: ByteArray = compositeSpki): Boolean =
        PolicySignature.verify(signingInput, signature, spki)

    private fun mlDsaPart(signature: ByteArray): ByteArray = signature.copyOf(PolicyTestSigner.ML_DSA_SIGNATURE_BYTES)

    private fun ecdsaPart(signature: ByteArray): ByteArray =
        signature.copyOfRange(PolicyTestSigner.ML_DSA_SIGNATURE_BYTES, signature.size)

    /** The example the JOSE draft prints for ML-DSA-65-ES384, its public members only. */
    private val example by lazy {
        val json = javaClass.classLoader!!.getResourceAsStream("enterprise-policy/ml-dsa-65-es384-example.json")!!
            .use { StrictJson.parse(it.readBytes()) as JsonObject }
        json.members.mapValues { (it.value as JsonString).value }
    }

    @Test
    fun `the example of the JOSE draft verifies`() {
        val (header, payload, signature) = example.getValue("jws").split('.')
        val signed = "$header.$payload".toByteArray(Charsets.US_ASCII)
        val raw = Base64.getUrlDecoder().decode(example.getValue("pub"))
        val signatureBytes = Base64.getUrlDecoder().decode(signature)
        val spki = PolicyTestSigner.compositeSpki(raw)

        // The draft prints each value a second time in hex, with the bytes in between.
        assertArrayEquals(hexBytes(example.getValue("raw_composite_public_key")), raw)
        assertArrayEquals(hexBytes(example.getValue("raw_to_be_signed")), signed)
        assertArrayEquals(hexBytes(example.getValue("raw_composite_signature")), signatureBytes)
        assertArrayEquals(
            hexBytes(example.getValue("raw_message_representative")),
            CompositeMlDsa65P384.messageRepresentative(signed),
        )

        assertEquals("ML-DSA-65-ES384", PolicySignature.algOfKey(spki))
        assertTrue(PolicySignature.verify(signed, signatureBytes, spki))
        assertFalse(PolicySignature.verify(signed + 0, signatureBytes, spki))
        assertFalse(PolicySignature.verify(signed, PolicyTestSigner.alterMlDsaPart(signatureBytes), spki))
        assertFalse(PolicySignature.verify(signed, PolicyTestSigner.alterEcdsaPart(signatureBytes), spki))
    }

    @Test
    fun `the key alone gives the algorithm and the class`() {
        assertEquals("ES256", PolicySignature.algOfKey(soKey.public.encoded))
        assertEquals("ML-DSA-65-ES384", PolicySignature.algOfKey(compositeSpki))
        assertEquals(PolicySignatureClass.HYBRID, PolicySignature.classOfKey(compositeSpki))
        assertNull(PolicySignature.algOfKey(ecKeyPair("secp384r1").public.encoded))
        assertNull(PolicySignature.algOfKey(ByteArray(0)))

        assertFalse(PolicySignature.verify(signingInput, signRaw(soKey, signingInput), compositeSpki))
        assertFalse(PolicySignature.verify(signingInput, compositeSignature, soKey.public.encoded))
    }

    @Test
    fun `a composite signature verifies only when both parts do`() {
        val other = PolicyTestSigner.composite()
        val otherSignature = PolicyTestSigner.signComposite(other, signingInput)
        val mlDsa = mlDsaPart(compositeSignature)
        val ecdsa = ecdsaPart(compositeSignature)

        assertTrue(verifiesComposite(compositeSignature))
        assertTrue(verifiesComposite(otherSignature, PolicyTestSigner.spki(other)))
        assertFalse(PolicySignature.verify(signingInput + 0, compositeSignature, compositeSpki))
        val bad = mapOf(
            "another key" to otherSignature,
            "the ECDSA part of another key" to mlDsa + ecdsaPart(otherSignature),
            "the ML-DSA part of another key" to mlDsaPart(otherSignature) + ecdsa,
            "the ML-DSA part altered" to PolicyTestSigner.alterMlDsaPart(compositeSignature),
            "the ECDSA part altered" to PolicyTestSigner.alterEcdsaPart(compositeSignature),
            "the parts swapped" to ecdsa + mlDsa,
            "an ML-DSA part made with an empty context" to
                PolicyTestSigner.signComposite(compositeKey, signingInput, mlDsaContext = ByteArray(0)),
            "an ML-DSA part of ones only" to ByteArray(mlDsa.size) { -1 } + ecdsa,
            "an ML-DSA part of zeros only" to ByteArray(mlDsa.size) + ecdsa,
        )
        for ((name, signature) in bad) {
            assertFalse(name, verifiesComposite(signature))
        }
    }

    @Test
    fun `a composite signature of another length does not verify`() {
        val good = compositeSignature
        val mlDsa = mlDsaPart(good)
        val lengths = listOf(0, 1, 64, mlDsa.size - 1, mlDsa.size, mlDsa.size + 1, mlDsa.size + 8, good.size - 1)
        for (length in lengths) {
            assertFalse("$length bytes", verifiesComposite(good.copyOf(length)))
        }
        for (extra in listOf(1, 8, 104, 5000)) {
            assertFalse("$extra bytes more", verifiesComposite(good + ByteArray(extra)))
        }
        assertFalse(verifiesComposite(good.copyOfRange(1, good.size)))
    }

    @Test
    fun `the ECDSA part is the one DER encoding of r and s in range`() {
        val mlDsa = mlDsaPart(compositeSignature)
        val ecdsa = ecdsaPart(compositeSignature)
        val (r, s) = ASN1Sequence.getInstance(ecdsa).map { ASN1Integer.getInstance(it).positiveValue }
        val rBytes = r.toByteArray()
        val sBytes = s.toByteArray()
        val order = (ecKeyPair("secp384r1").public as ECPublicKey).params.order

        fun tlv(tag: Int, value: ByteArray): ByteArray = byteArrayOf(tag.toByte(), value.size.toByte()) + value
        fun sequence(vararg members: ByteArray): ByteArray = tlv(0x30, members.reduce { all, next -> all + next })
        fun integers(first: ByteArray, second: ByteArray): ByteArray = sequence(tlv(2, first), tlv(2, second))

        // The helpers give the signature itself, so only the change is refused below.
        assertArrayEquals(ecdsa, integers(rBytes, sBytes))
        // Low-S is not required: n - s is the same signature and verifies too.
        assertTrue(verifiesComposite(mlDsa + integers(rBytes, order.subtract(s).toByteArray())))
        val bad = mapOf(
            "raw r and s" to BigIntegers.asUnsignedByteArray(48, r) + BigIntegers.asUnsignedByteArray(48, s),
            "a byte after the sequence" to ecdsa + 0,
            "a byte inside the sequence" to sequence(tlv(2, rBytes), tlv(2, sBytes), byteArrayOf(0)),
            "a third integer" to sequence(tlv(2, rBytes), tlv(2, sBytes), tlv(2, byteArrayOf(1))),
            "one integer" to sequence(tlv(2, rBytes)),
            "a non-minimal r" to integers(byteArrayOf(0) + rBytes, sBytes),
            "a non-minimal s" to integers(rBytes, byteArrayOf(0) + sBytes),
            "a long form of the length" to
                byteArrayOf(0x30, 0x81.toByte(), (ecdsa.size - 2).toByte()) + ecdsa.copyOfRange(2, ecdsa.size),
            "an indefinite length" to
                byteArrayOf(0x30, 0x80.toByte()) + ecdsa.copyOfRange(2, ecdsa.size) + byteArrayOf(0, 0),
            "a set" to tlv(0x31, ecdsa.copyOfRange(2, ecdsa.size)),
            "two octet strings" to sequence(tlv(4, rBytes), tlv(4, sBytes)),
            "a cut integer" to ecdsa.copyOf(ecdsa.size - 1),
            "garbage" to ByteArray(ecdsa.size) { 0x30 },
            "zeros" to ByteArray(ecdsa.size),
            "an empty integer" to integers(ByteArray(0), sBytes),
            "r = 0" to integers(byteArrayOf(0), sBytes),
            "s = 0" to integers(rBytes, byteArrayOf(0)),
            "r = n" to integers(order.toByteArray(), sBytes),
            "s = n" to integers(rBytes, order.toByteArray()),
            "a negative r" to integers(r.negate().toByteArray(), sBytes),
            "a negative s" to integers(rBytes, s.negate().toByteArray()),
        )
        for ((name, part) in bad) {
            assertFalse(name, verifiesComposite(mlDsa + part))
        }
    }

    @Test
    fun `a composite key is read only from its one encoding`() {
        val raw = rawCompositeKey
        val point = raw.copyOfRange(raw.size - 97, raw.size)
        val mlDsaKey = raw.copyOf(raw.size - 97)
        val oid = ASN1ObjectIdentifier("1.3.6.1.5.5.7.6.46")
        val compressed = byteArrayOf((2 + (point[96].toInt() and 1)).toByte()) + point.copyOfRange(1, 49)

        fun spki(key: ByteArray, algorithm: AlgorithmIdentifier = AlgorithmIdentifier(oid)): ByteArray =
            SubjectPublicKeyInfo(algorithm, key).getEncoded("DER")

        assertEquals(2049, raw.size)
        assertArrayEquals(compositeSpki, spki(raw))
        val unusedBits = compositeSpki.copyOf().also { it[it.size - raw.size - 1] = 1 }
        val bad = mapOf(
            "NULL parameters" to spki(raw, AlgorithmIdentifier(oid, DERNull.INSTANCE)),
            "another composite algorithm" to
                spki(raw, AlgorithmIdentifier(ASN1ObjectIdentifier("1.3.6.1.5.5.7.6.45"))),
            "a byte short" to spki(raw.copyOf(raw.size - 1)),
            "a byte long" to spki(raw + 0),
            "the ML-DSA key alone" to spki(mlDsaKey),
            "the parts swapped" to spki(point + mlDsaKey),
            "a compressed point" to spki(mlDsaKey + compressed),
            "a compressed point, filled up" to spki(mlDsaKey + compressed + ByteArray(48)),
            "the hybrid form of the point" to
                spki(mlDsaKey + (6 + (point[96].toInt() and 1)).toByte() + point.copyOfRange(1, 97)),
            "a point off the curve" to
                spki(raw.copyOf().also { it[it.size - 1] = (it[it.size - 1].toInt() xor 1).toByte() }),
            "a zero point" to spki(mlDsaKey + byteArrayOf(4) + ByteArray(96)),
            "a coordinate over the prime" to spki(mlDsaKey + byteArrayOf(4) + ByteArray(96) { -1 }),
            "the point at infinity" to spki(mlDsaKey + ByteArray(97)),
            "unused bits" to unusedBits,
            "a byte after it" to compositeSpki + 0,
            "cut" to compositeSpki.copyOf(compositeSpki.size - 1),
            "the raw key" to raw,
            "zeros" to ByteArray(compositeSpki.size),
        )
        for ((name, key) in bad) {
            assertNull(name, PolicySignature.algOfKey(key))
            assertNull(name, PolicySignature.classOfKey(key))
            assertFalse(name, verifiesComposite(compositeSignature, key))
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
