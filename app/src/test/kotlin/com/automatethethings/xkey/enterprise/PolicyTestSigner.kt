package com.automatethethings.xkey.enterprise

import com.automatethethings.xkey.policy.PolicySignature
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.util.Base64
import org.bouncycastle.asn1.ASN1Integer
import org.bouncycastle.asn1.ASN1Sequence
import org.bouncycastle.util.BigIntegers

/**
 * Builds signed policy files for the tests, the way the policy signer does: a
 * compact JWS with an ES256 signature, written as the 64-byte r||s, and `kid`
 * the hex SHA-256 of the signer's SPKI. Every key is a throwaway.
 */
object PolicyTestSigner {
    const val NOT_BEFORE = "2026-01-01T00:00:00Z"
    const val EXPIRES = "2027-01-01T00:00:00Z"

    fun p256(): KeyPair = keyPair("secp256r1")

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
     */
    fun sign(
        payload: String,
        signer: KeyPair,
        kidKey: KeyPair = signer,
        alg: String = "ES256",
        typ: String = "xkey-policy+jws",
        extraHeader: String = "",
        kid: String = PolicySignature.keyId(spki(kidKey)),
        algJson: String = "\"$alg\"",
    ): ByteArray {
        val more = if (extraHeader.isEmpty()) "" else ",$extraHeader"
        val signingInput = b64("""{"alg":$algJson,"kid":"$kid","typ":"$typ"$more}""") + "." + b64(payload)
        return withSignature(signingInput, signRaw(signer, signingInput.toByteArray(Charsets.US_ASCII)))
    }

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

    private fun signRaw(key: KeyPair, message: ByteArray): ByteArray {
        val der = Signature.getInstance("SHA256withECDSA").run {
            initSign(key.private)
            update(message)
            sign()
        }
        val seq = ASN1Sequence.getInstance(der)
        val r = ASN1Integer.getInstance(seq.getObjectAt(0)).positiveValue
        val s = ASN1Integer.getInstance(seq.getObjectAt(1)).positiveValue
        return BigIntegers.asUnsignedByteArray(32, r) + BigIntegers.asUnsignedByteArray(32, s)
    }
}
