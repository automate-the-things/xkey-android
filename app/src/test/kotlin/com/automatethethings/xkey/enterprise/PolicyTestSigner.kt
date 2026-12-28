package com.automatethethings.xkey.enterprise

import com.automatethethings.xkey.policy.PolicySignature
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.PublicKey
import java.security.SecureRandom
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.util.Base64
import org.bouncycastle.asn1.ASN1Integer
import org.bouncycastle.asn1.ASN1ObjectIdentifier
import org.bouncycastle.asn1.ASN1Sequence
import org.bouncycastle.asn1.x509.AlgorithmIdentifier
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo
import org.bouncycastle.crypto.generators.MLDSAKeyPairGenerator
import org.bouncycastle.crypto.params.MLDSAKeyGenerationParameters
import org.bouncycastle.crypto.params.MLDSAParameters
import org.bouncycastle.crypto.params.MLDSAPrivateKeyParameters
import org.bouncycastle.crypto.params.MLDSAPublicKeyParameters
import org.bouncycastle.crypto.params.ParametersWithContext
import org.bouncycastle.crypto.signers.MLDSASigner
import org.bouncycastle.util.BigIntegers

/**
 * Builds signed policy files for the tests, the way the policy signer does: a
 * compact JWS with `kid` the hex SHA-256 of the signer's SPKI. A P-256 key
 * signs ES256, written as the 64-byte r||s, and a composite key signs
 * ML-DSA-65-ES384. Every key is a throwaway.
 *
 * The composite construction is written out here a second time, so that no test
 * file depends on the check it is made for.
 */
object PolicyTestSigner {
    const val NOT_BEFORE = "2026-01-01T00:00:00Z"
    const val EXPIRES = "2027-01-01T00:00:00Z"

    /** The size of the ML-DSA part, the first one, of a composite signature. */
    const val ML_DSA_SIGNATURE_BYTES = 3309

    private const val COMPOSITE_OID = "1.3.6.1.5.5.7.6.46"
    private val COMPOSITE_LABEL = "COMPSIG-MLDSA65-ECDSA-P384-SHA512".toByteArray(Charsets.US_ASCII)

    private class CompositePublicKey(private val spki: ByteArray) : PublicKey {
        override fun getAlgorithm(): String = COMPOSITE_OID
        override fun getFormat(): String = "X.509"
        override fun getEncoded(): ByteArray = spki.copyOf()
    }

    private class CompositePrivateKey(val mlDsa: MLDSAPrivateKeyParameters, val ec: PrivateKey) : PrivateKey {
        override fun getAlgorithm(): String = COMPOSITE_OID
        override fun getFormat(): String? = null
        override fun getEncoded(): ByteArray? = null
    }

    fun p256(): KeyPair = keyPair("secp256r1")

    /** A composite key of ML-DSA-65 and P-384; [sign] signs both parts with it. */
    fun composite(): KeyPair {
        val mlDsa = MLDSAKeyPairGenerator()
            .apply { init(MLDSAKeyGenerationParameters(SecureRandom(), MLDSAParameters.ml_dsa_65)) }
            .generateKeyPair()
        val ec = keyPair("secp384r1")
        val point = SubjectPublicKeyInfo.getInstance(ec.public.encoded).publicKeyData.octets
        val raw = (mlDsa.public as MLDSAPublicKeyParameters).encoded + point
        return KeyPair(
            CompositePublicKey(compositeSpki(raw)),
            CompositePrivateKey(mlDsa.private as MLDSAPrivateKeyParameters, ec.private),
        )
    }

    /** The SPKI of the raw composite key [raw]: the ML-DSA-65 key, then the P-384 point. */
    fun compositeSpki(raw: ByteArray): ByteArray =
        SubjectPublicKeyInfo(AlgorithmIdentifier(ASN1ObjectIdentifier(COMPOSITE_OID)), raw).getEncoded("DER")

    fun keyPair(curve: String): KeyPair =
        KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec(curve)) }.generateKeyPair()

    fun spki(key: KeyPair): ByteArray = key.public.encoded

    /** The managed-configuration pin of [key]: the raw 32-byte SHA-256 of its SPKI. */
    fun pinOf(key: KeyPair): ByteArray = MessageDigest.getInstance("SHA-256").digest(spki(key))

    fun b64(bytes: ByteArray): String = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)

    /** A payload with the required fields; [extra] is spliced in as further members. */
    fun payload(
        serial: Long,
        notBefore: String = NOT_BEFORE,
        expires: String = EXPIRES,
        next: ByteArray? = null,
        extra: String = "",
        orgId: String = "example.org",
    ): String {
        val members = mutableListOf(
            "\"policy_version\":1",
            "\"policy_serial\":$serial",
            "\"org_id\":\"$orgId\"",
            "\"not_before\":\"$notBefore\"",
            "\"expires\":\"$expires\"",
        )
        next?.let { members += "\"next_so_key_spki\":\"${b64(it)}\"" }
        if (extra.isNotEmpty()) members += extra
        return members.joinToString(",", "{", "}")
    }

    /**
     * A policy file holding [payload], signed by [signer], with `kid` naming
     * [kidKey]. The header's other values can be set as well: [kid] and [typ]
     * as strings, [algJson] as the JSON value of `alg`, so that it can be a
     * number, and [extraHeader] is spliced in as further members.
     * [changeSignature] gives the signature that the file holds instead of the
     * one [signer] made.
     */
    fun sign(
        payload: String,
        signer: KeyPair,
        kidKey: KeyPair = signer,
        alg: String = if (signer.private is CompositePrivateKey) "ML-DSA-65-ES384" else "ES256",
        typ: String = "xkey-policy+jws",
        extraHeader: String = "",
        kid: String = PolicySignature.keyId(spki(kidKey)),
        algJson: String = "\"$alg\"",
        changeSignature: (ByteArray) -> ByteArray = { it },
    ): ByteArray {
        val more = if (extraHeader.isEmpty()) "" else ",$extraHeader"
        val signingInput = b64("""{"alg":$algJson,"kid":"$kid","typ":"$typ"$more}""") + "." + b64(payload)
        val signature = signRaw(signer, signingInput.toByteArray(Charsets.US_ASCII))
        return withSignature(signingInput, changeSignature(signature))
    }

    /** [signature] with one bit of its ML-DSA part changed. */
    fun alterMlDsaPart(signature: ByteArray): ByteArray = flip(signature, 0)

    /** [signature] with one bit of the ECDSA part's s changed; the part stays well-formed DER. */
    fun alterEcdsaPart(signature: ByteArray): ByteArray = flip(signature, signature.size - 1)

    private fun flip(bytes: ByteArray, index: Int): ByteArray =
        bytes.copyOf().also { it[index] = (it[index].toInt() xor 1).toByte() }

    /** A policy file holding [payload] with the signature of [signedPayload]: a tampered file. */
    fun tampered(payload: String, signedPayload: String, signer: KeyPair): ByteArray {
        val (header, _, signature) = String(sign(signedPayload, signer), Charsets.US_ASCII).split('.')
        return "$header.${b64(payload)}.$signature".toByteArray(Charsets.US_ASCII)
    }

    /**
     * [payload] in the four-member JSON envelope, a form the app does not
     * read: for the tests that show it is refused.
     */
    fun envelope(payload: String, signer: KeyPair): ByteArray {
        val kid = PolicySignature.keyId(spki(signer))
        val signature = b64(signRaw(signer, payload.toByteArray(Charsets.UTF_8)))
        return """{"payload":$payload,"alg":"ES256","kid":"$kid","sig":"$signature"}""".toByteArray(Charsets.UTF_8)
    }

    private fun b64(text: String): String = b64(text.toByteArray(Charsets.UTF_8))

    private fun withSignature(signingInput: String, signature: ByteArray): ByteArray =
        "$signingInput.${b64(signature)}".toByteArray(Charsets.US_ASCII)

    /**
     * The composite signature by the composite key [key] over [message].
     * [mlDsaContext] is the context of the ML-DSA part; only the default gives
     * a valid signature.
     */
    fun signComposite(key: KeyPair, message: ByteArray, mlDsaContext: ByteArray = COMPOSITE_LABEL): ByteArray {
        val private = key.private as CompositePrivateKey
        val hash = MessageDigest.getInstance("SHA-512").digest(message)
        val representative =
            "CompositeAlgorithmSignatures2025".toByteArray(Charsets.US_ASCII) + COMPOSITE_LABEL + byteArrayOf(0) + hash
        val mlDsaPart = MLDSASigner().run {
            init(true, ParametersWithContext(private.mlDsa, mlDsaContext))
            update(representative, 0, representative.size)
            generateSignature()
        }
        return mlDsaPart + ecdsa("SHA384withECDSA", private.ec, representative)
    }

    private fun ecdsa(algorithm: String, key: PrivateKey, message: ByteArray): ByteArray =
        Signature.getInstance(algorithm).run {
            initSign(key)
            update(message)
            sign()
        }

    private fun signRaw(key: KeyPair, message: ByteArray): ByteArray {
        if (key.private is CompositePrivateKey) return signComposite(key, message)
        val der = ecdsa("SHA256withECDSA", key.private, message)
        val seq = ASN1Sequence.getInstance(der)
        val r = ASN1Integer.getInstance(seq.getObjectAt(0)).positiveValue
        val s = ASN1Integer.getInstance(seq.getObjectAt(1)).positiveValue
        return BigIntegers.asUnsignedByteArray(32, r) + BigIntegers.asUnsignedByteArray(32, s)
    }
}
