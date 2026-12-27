package com.automatethethings.xkey.policy

import java.io.IOException
import java.math.BigInteger
import java.security.GeneralSecurityException
import java.security.KeyFactory
import java.security.MessageDigest
import java.security.PublicKey
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECFieldFp
import java.security.spec.ECParameterSpec
import java.security.spec.ECPoint
import java.security.spec.EllipticCurve
import java.security.spec.X509EncodedKeySpec
import org.bouncycastle.asn1.ASN1Encoding
import org.bouncycastle.asn1.ASN1Integer
import org.bouncycastle.asn1.ASN1ObjectIdentifier
import org.bouncycastle.asn1.ASN1Primitive
import org.bouncycastle.asn1.ASN1Sequence
import org.bouncycastle.asn1.DERSequence
import org.bouncycastle.asn1.sec.SECObjectIdentifiers
import org.bouncycastle.asn1.x509.AlgorithmIdentifier
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo
import org.bouncycastle.asn1.x9.X9ObjectIdentifiers
import org.bouncycastle.crypto.params.MLDSAParameters
import org.bouncycastle.crypto.params.MLDSAPublicKeyParameters
import org.bouncycastle.crypto.params.ParametersWithContext
import org.bouncycastle.crypto.signers.MLDSASigner

/**
 * The signature check of a signed policy over the signed bytes, for a
 * [PolicyFile] its [PolicyFile.signedBytes]. The key alone decides the
 * algorithm, see [algOfKey]:
 *
 * - a P-256 key: ES256 (ECDSA on P-256 with SHA-256), with the signature
 *   written as the 64-byte r||s of JOSE;
 * - a composite key of ML-DSA-65 and P-384: ML-DSA-65-ES384, see
 *   [CompositeMlDsa65P384].
 */
object PolicySignature {
    private const val SCALAR_BYTES = 32
    private const val RAW_SIGNATURE_BYTES = 2 * SCALAR_BYTES
    private val HEX = "0123456789abcdef".toCharArray()

    /** The P-256 (secp256r1) domain parameters of SEC 2, independent of any security provider. */
    private val p256: ECParameterSpec = primeCurve(
        p = "FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF",
        a = "FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFC",
        b = "5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B",
        gx = "6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296",
        gy = "4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5",
        n = "FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551",
    )

    /**
     * The key id of a signing key: the lowercase hex SHA-256 of its
     * SubjectPublicKeyInfo DER, the same value as a pinned key digest.
     */
    fun keyId(spkiDer: ByteArray): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(spkiDer)
        val out = CharArray(digest.size * 2)
        digest.forEachIndexed { i, b ->
            out[2 * i] = HEX[(b.toInt() shr 4) and 0xF]
            out[2 * i + 1] = HEX[b.toInt() and 0xF]
        }
        return String(out)
    }

    /**
     * The one algorithm the key [spkiDer], a SubjectPublicKeyInfo DER, signs
     * with, as the header value of a [PolicyFile]: [PolicyFile.ALG_ES256] for a
     * P-256 key, [PolicyFile.ALG_ML_DSA_65_ES384] for a composite key, null for
     * any other key or bytes, which sign no accepted policy.
     */
    fun algOfKey(spkiDer: ByteArray): String? = when {
        isP256Spki(spkiDer) -> PolicyFile.ALG_ES256
        CompositeMlDsa65P384.isSpki(spkiDer) -> PolicyFile.ALG_ML_DSA_65_ES384
        else -> null
    }

    /**
     * True only if [signature] is a valid signature by the key [soSpkiDer]
     * over [signingInput], the bytes as they are, in the one algorithm that
     * [algOfKey] gives for that key. Any other key, signature or input gives
     * false; this never throws.
     */
    fun verify(signingInput: ByteArray, signature: ByteArray, soSpkiDer: ByteArray): Boolean =
        when (algOfKey(soSpkiDer)) {
            PolicyFile.ALG_ES256 -> verifyEs256(signingInput, signature, soSpkiDer)
            PolicyFile.ALG_ML_DSA_65_ES384 -> CompositeMlDsa65P384.verify(signingInput, signature, soSpkiDer)
            else -> false
        }

    private fun verifyEs256(signingInput: ByteArray, signature: ByteArray, soSpkiDer: ByteArray): Boolean {
        val key = ecPublicKey(soSpkiDer, p256) ?: return false
        val der = rawToDer(signature, p256.order) ?: return false
        return verifyEcdsa("SHA256withECDSA", key, signingInput, der)
    }

    /** True when [spkiDer] is a SubjectPublicKeyInfo DER of an EC public key on P-256. */
    internal fun isP256Spki(spkiDer: ByteArray): Boolean = ecPublicKey(spkiDer, p256) != null

    /**
     * The class of the signatures the key [spkiDer], a SubjectPublicKeyInfo
     * DER, makes: classical for a P-256 key, hybrid for a composite key, null
     * for any other key or bytes, which sign no accepted policy.
     */
    fun classOfKey(spkiDer: ByteArray): PolicySignatureClass? = classOfAlg(algOfKey(spkiDer))

    /**
     * The class [alg], the header value of a [PolicyFile], stands for, or null
     * when it names no accepted algorithm. It describes a file whose signature
     * was checked before; it never decides how a signature is checked.
     */
    fun classOfAlg(alg: String?): PolicySignatureClass? = when (alg) {
        PolicyFile.ALG_ES256 -> PolicySignatureClass.CLASSICAL
        PolicyFile.ALG_ML_DSA_65_ES384 -> PolicySignatureClass.HYBRID
        else -> null
    }

    /**
     * Converts a 64-byte r||s signature to the DER SEQUENCE the JDK verifier
     * takes, or null unless it is exactly 64 bytes with r and s in [1, n-1].
     */
    private fun rawToDer(raw: ByteArray, order: BigInteger): ByteArray? {
        if (raw.size != RAW_SIGNATURE_BYTES) return null
        val r = BigInteger(1, raw.copyOfRange(0, SCALAR_BYTES))
        val s = BigInteger(1, raw.copyOfRange(SCALAR_BYTES, RAW_SIGNATURE_BYTES))
        return ecdsaDer(r, s, order)
    }
}

/**
 * The composite signature of ML-DSA-65 and ECDSA on P-384 with SHA-384 of RFC
 * 10073 (`id-MLDSA65-ECDSA-P384-SHA512`), which JOSE names `ML-DSA-65-ES384`
 * (draft-ietf-jose-pq-composite-sigs, revision 06), with an empty application
 * context. It knows nothing of the policy format.
 *
 * - The key: the ML-DSA-65 public key, then the P-384 point uncompressed, with
 *   no ASN.1 between them, as the bit string of a SubjectPublicKeyInfo whose
 *   algorithm has no parameters.
 * - The signature: the ML-DSA-65 signature, then the ECDSA signature as DER.
 *
 * Both parts sign [messageRepresentative], and the signature is valid only
 * when both verify.
 */
internal object CompositeMlDsa65P384 {
    private val OID = ASN1ObjectIdentifier("1.3.6.1.5.5.7.6.46")
    private val PREFIX = "CompositeAlgorithmSignatures2025".toByteArray(Charsets.US_ASCII)
    private val LABEL = "COMPSIG-MLDSA65-ECDSA-P384-SHA512".toByteArray(Charsets.US_ASCII)

    private const val ML_DSA_KEY_BYTES = 1952
    private const val ML_DSA_SIGNATURE_BYTES = 3309
    private const val POINT_BYTES = 97
    private const val UNCOMPRESSED: Byte = 4

    /** The longest `Ecdsa-Sig-Value` on P-384: two integers of 49 bytes, each with its header, in a sequence. */
    private const val MAX_ECDSA_SIGNATURE_BYTES = 104

    /** The size of every composite SubjectPublicKeyInfo: all its parts have a fixed length. */
    private val SPKI_BYTES = encodeSpki(ByteArray(ML_DSA_KEY_BYTES + POINT_BYTES)).size

    /** The P-384 (secp384r1) domain parameters of SEC 2, independent of any security provider. */
    private val p384: ECParameterSpec = primeCurve(
        p = "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFF0000000000000000FFFFFFFF",
        a = "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFF0000000000000000FFFFFFFC",
        b = "B3312FA7E23EE7E4988E056BE3F82D19181D9C6EFE8141120314088F5013875AC656398D8A2ED19D2A85C8EDD3EC2AEF",
        gx = "AA87CA22BE8B05378EB1C71EF320AD746E1D3B628BA79B9859F741E082542A385502F25DBF55296C3A545E3872760AB7",
        gy = "3617DE4A96262C6F5D9E98BF9292DC29F8F41DBD289A147CE9DA3113B5F0B8C00A60B1CE1D7E819D7A431D7C90EA0E5F",
        n = "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973",
    )

    private class Key(val mlDsa: MLDSAPublicKeyParameters, val ec: ECPublicKey)

    /** True when [spkiDer] is the SubjectPublicKeyInfo DER of a composite key whose point is on P-384. */
    fun isSpki(spkiDer: ByteArray): Boolean = publicKey(spkiDer) != null

    /**
     * True only if [spkiDer] is a composite key and both parts of [signature]
     * verify under it over [message]. Any other key, signature or message
     * gives false; this never throws.
     */
    fun verify(message: ByteArray, signature: ByteArray, spkiDer: ByteArray): Boolean {
        val key = publicKey(spkiDer) ?: return false
        if (signature.size !in ML_DSA_SIGNATURE_BYTES + 1..ML_DSA_SIGNATURE_BYTES + MAX_ECDSA_SIGNATURE_BYTES) {
            return false
        }
        val mlDsaSignature = signature.copyOfRange(0, ML_DSA_SIGNATURE_BYTES)
        val ecdsaSignature = signature.copyOfRange(ML_DSA_SIGNATURE_BYTES, signature.size)
        if (!isStrictEcdsaDer(ecdsaSignature)) return false
        val representative = messageRepresentative(message)
        return verifyEcdsa("SHA384withECDSA", key.ec, representative, ecdsaSignature) &&
            verifyMlDsa(key.mlDsa, representative, mlDsaSignature)
    }

    /** The bytes that both parts sign for [message]. The one zero byte is the length of the empty context. */
    fun messageRepresentative(message: ByteArray): ByteArray =
        PREFIX + LABEL + 0 + MessageDigest.getInstance("SHA-512").digest(message)

    /** The composite key in [spkiDer], or null for anything but the one DER encoding of one. */
    private fun publicKey(spkiDer: ByteArray): Key? {
        if (spkiDer.size != SPKI_BYTES) return null
        val raw = spkiDer.copyOfRange(SPKI_BYTES - ML_DSA_KEY_BYTES - POINT_BYTES, SPKI_BYTES)
        // Every length is fixed, so the bytes before the key are too.
        if (!encodeSpki(raw).contentEquals(spkiDer)) return null
        val point = raw.copyOfRange(ML_DSA_KEY_BYTES, raw.size)
        if (point[0] != UNCOMPRESSED) return null
        val p384Algorithm = AlgorithmIdentifier(X9ObjectIdentifiers.id_ecPublicKey, SECObjectIdentifiers.secp384r1)
        val ec = ecPublicKey(SubjectPublicKeyInfo(p384Algorithm, point).getEncoded(ASN1Encoding.DER), p384)
            ?: return null
        val mlDsa = MLDSAPublicKeyParameters(MLDSAParameters.ml_dsa_65, raw.copyOfRange(0, ML_DSA_KEY_BYTES))
        return Key(mlDsa, ec)
    }

    private fun encodeSpki(rawKey: ByteArray): ByteArray =
        SubjectPublicKeyInfo(AlgorithmIdentifier(OID), rawKey).getEncoded(ASN1Encoding.DER)

    private fun verifyMlDsa(key: MLDSAPublicKeyParameters, message: ByteArray, signature: ByteArray): Boolean =
        MLDSASigner().run {
            init(false, ParametersWithContext(key, LABEL))
            update(message, 0, message.size)
            verifySignature(signature)
        }

    /** True when [der] is the one DER encoding of a sequence of r and s, both in [1, n-1]. */
    private fun isStrictEcdsaDer(der: ByteArray): Boolean {
        val scalars = try {
            ASN1Sequence.getInstance(ASN1Primitive.fromByteArray(der)).map { ASN1Integer.getInstance(it).value }
        } catch (e: IOException) {
            return false
        } catch (e: RuntimeException) {
            // The ASN.1 reader reports some malformed values with unchecked exceptions.
            return false
        }
        if (scalars.size != 2) return false
        return ecdsaDer(scalars[0], scalars[1], p384.order).contentEquals(der)
    }
}

/** The domain parameters of a curve over a prime field with cofactor 1, every value in hex. */
private fun primeCurve(p: String, a: String, b: String, gx: String, gy: String, n: String): ECParameterSpec {
    fun hex(digits: String) = BigInteger(digits, 16)
    return ECParameterSpec(
        EllipticCurve(ECFieldFp(hex(p)), hex(a), hex(b)),
        ECPoint(hex(gx), hex(gy)),
        hex(n),
        1,
    )
}

/**
 * Decodes [spkiDer] as an EC public key on [curve], or null for anything
 * else: other curve parameters, or a point that is not on the curve.
 */
private fun ecPublicKey(spkiDer: ByteArray, curve: ECParameterSpec): ECPublicKey? {
    val key = try {
        KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(spkiDer)) as? ECPublicKey
    } catch (e: GeneralSecurityException) {
        null
    } catch (e: IllegalArgumentException) {
        null
    } ?: return null
    val params = key.params
    val isSameCurve = params.curve == curve.curve &&
        params.generator == curve.generator &&
        params.order == curve.order &&
        params.cofactor == curve.cofactor
    return if (isSameCurve && isOnCurve(key.w, curve.curve)) key else null
}

/**
 * True when [w] is an affine point with both coordinates in [0, p-1]
 * satisfying y^2 = x^3 + ax + b (mod p) on [curve]. Some providers decode
 * an SPKI without checking its point, so an off-curve point is refused
 * here, the one place every EC key is decoded.
 */
private fun isOnCurve(w: ECPoint, curve: EllipticCurve): Boolean {
    if (w == ECPoint.POINT_INFINITY) return false
    val p = (curve.field as? ECFieldFp)?.p ?: return false
    val x = w.affineX ?: return false
    val y = w.affineY ?: return false
    if (x.signum() < 0 || x >= p || y.signum() < 0 || y >= p) return false
    val left = y.multiply(y).mod(p)
    val right = x.multiply(x).multiply(x).add(curve.a.multiply(x)).add(curve.b).mod(p)
    return left == right
}

/** The DER SEQUENCE of [r] and [s], or null unless both are in [1, n-1] for the [order] n. */
private fun ecdsaDer(r: BigInteger, s: BigInteger, order: BigInteger): ByteArray? {
    if (r.signum() <= 0 || r >= order || s.signum() <= 0 || s >= order) return null
    return try {
        DERSequence(arrayOf(ASN1Integer(r), ASN1Integer(s))).getEncoded(ASN1Encoding.DER)
    } catch (e: IOException) {
        null
    }
}

/** Checks the DER signature [der] over [message] with the platform; a failure to check is false. */
private fun verifyEcdsa(algorithm: String, key: PublicKey, message: ByteArray, der: ByteArray): Boolean = try {
    Signature.getInstance(algorithm).run {
        initVerify(key)
        update(message)
        verify(der)
    }
} catch (e: GeneralSecurityException) {
    false
}
