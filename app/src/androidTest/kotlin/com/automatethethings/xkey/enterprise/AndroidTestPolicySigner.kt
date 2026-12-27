package com.automatethethings.xkey.enterprise

import com.automatethethings.xkey.policy.PolicyFile
import com.automatethethings.xkey.policy.PolicySignature
import java.math.BigInteger
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.time.Instant
import java.time.temporal.ChronoUnit
import java.util.Base64

/**
 * Builds signed policy files on the device, the way the policy signer does:
 * a compact JWS with an ES256 signature, written as the 64-byte r||s, and
 * `kid` the hex SHA-256 of the signer's SPKI. Every key is a throwaway made
 * for the test run.
 */
object AndroidTestPolicySigner {

    fun p256(): KeyPair =
        KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()

    fun spki(key: KeyPair): ByteArray = key.public.encoded

    private fun b64url(bytes: ByteArray): String = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)

    /**
     * A payload with the required fields, valid from a day before now until
     * thirty days after, so it is in force whenever the test runs.
     */
    fun payload(serial: Long, orgId: String = "example.org"): String {
        val now = Instant.now().truncatedTo(ChronoUnit.SECONDS)
        return listOf(
            "\"policy_version\":1",
            "\"policy_serial\":$serial",
            "\"org_id\":\"$orgId\"",
            "\"not_before\":\"${now.minus(1, ChronoUnit.DAYS)}\"",
            "\"expires\":\"${now.plus(30, ChronoUnit.DAYS)}\"",
        ).joinToString(",", "{", "}")
    }

    /** A policy file holding [payload], signed by [signer]. */
    fun sign(payload: String, signer: KeyPair): ByteArray {
        val header = """{"alg":"ES256","kid":"${PolicySignature.keyId(spki(signer))}","typ":"${PolicyFile.TYP}"}"""
        val signingInput = "${b64url(header.toByteArray(Charsets.UTF_8))}.${b64url(payload.toByteArray(Charsets.UTF_8))}"
        val signature = b64url(signRaw(signer, signingInput.toByteArray(Charsets.US_ASCII)))
        return "$signingInput.$signature".toByteArray(Charsets.US_ASCII)
    }

    /** Signs [message] with ES256 and rewrites the DER signature as r||s. */
    private fun signRaw(key: KeyPair, message: ByteArray): ByteArray {
        val der = Signature.getInstance("SHA256withECDSA").run {
            initSign(key.private)
            update(message)
            sign()
        }
        // SEQUENCE { INTEGER r, INTEGER s }; a P-256 signature is short enough
        // that every length fits in one byte.
        require(der[0] == 0x30.toByte()) { "not a DER sequence" }
        var at = if (der[1].toInt() and 0x80 != 0) 2 + (der[1].toInt() and 0x7f) else 2
        val parts = (0 until 2).map {
            require(der[at] == 0x02.toByte()) { "not a DER integer" }
            val length = der[at + 1].toInt() and 0xff
            val value = BigInteger(1, der.copyOfRange(at + 2, at + 2 + length))
            at += 2 + length
            value
        }
        return parts.fold(ByteArray(0)) { acc, part -> acc + fixed32(part) }
    }

    private fun fixed32(value: BigInteger): ByteArray {
        val bytes = value.toByteArray().dropWhile { it == 0.toByte() }.toByteArray()
        require(bytes.size <= 32) { "integer wider than 32 bytes" }
        return ByteArray(32 - bytes.size) + bytes
    }
}
