// SPDX-License-Identifier: AGPL-3.0-only
package com.automatethethings.xkey.policy

import java.io.IOException
import java.math.BigInteger
import java.security.GeneralSecurityException
import java.security.KeyFactory
import java.security.MessageDigest
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECFieldFp
import java.security.spec.ECParameterSpec
import java.security.spec.ECPoint
import java.security.spec.EllipticCurve
import java.security.spec.X509EncodedKeySpec
import org.bouncycastle.asn1.ASN1Encoding
import org.bouncycastle.asn1.ASN1Integer
import org.bouncycastle.asn1.DERSequence

/**
 * The signature check of a signed policy: ES256 (ECDSA on P-256 with SHA-256)
 * over the signed bytes, for a [PolicyEnvelope] its
 * [PolicyEnvelope.signedBytes], with the signature written as the 64-byte
 * r||s of JOSE.
 */
object PolicySignature {
    private const val SCALAR_BYTES = 32
    private const val RAW_SIGNATURE_BYTES = 2 * SCALAR_BYTES
    private val HEX = "0123456789abcdef".toCharArray()

    /** The P-256 (secp256r1) domain parameters of SEC 2, independent of any security provider. */
    private val p256: ECParameterSpec = ECParameterSpec(
        EllipticCurve(
            ECFieldFp(hex("FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF")),
            hex("FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFC"),
            hex("5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B"),
        ),
        ECPoint(
            hex("6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296"),
            hex("4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5"),
        ),
        hex("FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551"),
        1,
    )

    private fun hex(digits: String): BigInteger = BigInteger(digits, 16)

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
     * True only if [soSpkiDer] is a P-256 public key, the envelope's kid is
     * its [keyId], and the envelope's sig is a valid 64-byte r||s ES256
     * signature by that key over the canonical payload. Any other key,
     * signature or input gives false; this never throws.
     */
    fun verify(envelope: PolicyEnvelope, soSpkiDer: ByteArray): Boolean {
        if (envelope.alg != PolicyEnvelope.ALG_ES256) return false
        if (envelope.kid != keyId(soSpkiDer)) return false
        val signedBytes = try {
            envelope.signedBytes()
        } catch (e: PolicyFormatException) {
            return false
        }
        return verify(signedBytes, envelope.sig, soSpkiDer)
    }

    /**
     * True only if [soSpkiDer] is a P-256 public key and [signature] is a
     * valid 64-byte r||s ES256 signature by that key over [signingInput], the
     * bytes as they are. Any other key, signature or input gives false; this
     * never throws.
     */
    fun verify(signingInput: ByteArray, signature: ByteArray, soSpkiDer: ByteArray): Boolean {
        val key = p256PublicKey(soSpkiDer) ?: return false
        val der = rawToDer(signature, p256.order) ?: return false
        return try {
            Signature.getInstance("SHA256withECDSA").run {
                initVerify(key)
                update(signingInput)
                verify(der)
            }
        } catch (e: GeneralSecurityException) {
            false
        }
    }

    /** True when [spkiDer] is a SubjectPublicKeyInfo DER of an EC public key on P-256. */
    internal fun isP256Spki(spkiDer: ByteArray): Boolean = p256PublicKey(spkiDer) != null

    /**
     * Decodes [spkiDer] as an EC public key on P-256, or null for anything
     * else: other curve parameters, or a point that is not on the curve.
     */
    private fun p256PublicKey(spkiDer: ByteArray): ECPublicKey? {
        val key = try {
            KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(spkiDer)) as? ECPublicKey
        } catch (e: GeneralSecurityException) {
            null
        } catch (e: IllegalArgumentException) {
            null
        } ?: return null
        val params = key.params
        val isP256 = params.curve == p256.curve &&
            params.generator == p256.generator &&
            params.order == p256.order &&
            params.cofactor == p256.cofactor
        return if (isP256 && isOnCurve(key.w, p256.curve)) key else null
    }

    /**
     * True when [w] is an affine point with both coordinates in [0, p-1]
     * satisfying y^2 = x^3 + ax + b (mod p) on [curve]. Some providers decode
     * an SPKI without checking its point, so an off-curve point is refused
     * here, the one place every P-256 key is decoded.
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

    /**
     * Converts a 64-byte r||s signature to the DER SEQUENCE the JDK verifier
     * takes, or null unless it is exactly 64 bytes with r and s in [1, n-1].
     */
    private fun rawToDer(raw: ByteArray, order: BigInteger): ByteArray? {
        if (raw.size != RAW_SIGNATURE_BYTES) return null
        val r = BigInteger(1, raw.copyOfRange(0, SCALAR_BYTES))
        val s = BigInteger(1, raw.copyOfRange(SCALAR_BYTES, RAW_SIGNATURE_BYTES))
        if (r.signum() == 0 || r >= order || s.signum() == 0 || s >= order) return null
        return try {
            DERSequence(arrayOf(ASN1Integer(r), ASN1Integer(s))).getEncoded(ASN1Encoding.DER)
        } catch (e: IOException) {
            null
        }
    }
}
