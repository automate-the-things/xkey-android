// SPDX-License-Identifier: AGPL-3.0-only
package com.automatethethings.xkey.enterprise

import com.automatethethings.xkey.policy.CanonicalJson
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
 * Builds signed policy files for the tests, the way the policy signer does:
 * ES256 over the canonical payload, written as the 64-byte r||s, with `kid`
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
    ): String {
        val members = mutableListOf(
            "\"policy_version\":1",
            "\"policy_serial\":$serial",
            "\"org_id\":\"example.org\"",
            "\"not_before\":\"$notBefore\"",
            "\"expires\":\"$expires\"",
        )
        next?.let { members += "\"next_so_key_spki\":\"${b64(it)}\"" }
        if (extra.isNotEmpty()) members += extra
        return members.joinToString(",", "{", "}")
    }

    /** A policy file holding [payload], signed by [signer], with `kid` naming [kidKey]. */
    fun sign(payload: String, signer: KeyPair, kidKey: KeyPair = signer, alg: String = "ES256"): ByteArray {
        val canonical = CanonicalJson.encode(CanonicalJson.parse(payload.toByteArray(Charsets.UTF_8)))
        val kid = PolicySignature.keyId(spki(kidKey))
        val text = """{"payload":$payload,"alg":"$alg","kid":"$kid","sig":"${b64(signRaw(signer, canonical))}"}"""
        return text.toByteArray(Charsets.UTF_8)
    }

    /** A policy file holding [payload] with the signature of [signedPayload]: a tampered file. */
    fun tampered(payload: String, signedPayload: String, signer: KeyPair): ByteArray {
        val canonical = CanonicalJson.encode(CanonicalJson.parse(signedPayload.toByteArray(Charsets.UTF_8)))
        val kid = PolicySignature.keyId(spki(signer))
        val text = """{"payload":$payload,"alg":"ES256","kid":"$kid","sig":"${b64(signRaw(signer, canonical))}"}"""
        return text.toByteArray(Charsets.UTF_8)
    }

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
