package com.automatethethings.xkey.policy

import java.util.Base64

/**
 * A signed policy file:
 *
 * ```
 * { "payload": { ... }, "alg": "ES256", "kid": "<hex SHA-256 of the signer's SPKI>",
 *   "sig": "<base64url, no padding, of the 64-byte r||s>" }
 * ```
 *
 * The signature covers [signedBytes], the RFC 8785 form of [payload], so
 * member order and whitespace in the file do not change what is signed.
 * [parse] checks the form only; [PolicySignature.verify] checks the signature.
 */
class PolicyEnvelope(val payload: JsonObject, val alg: String, val kid: String, val sig: ByteArray) {

    /** The bytes the signature covers: the canonical JSON of [payload]. */
    fun signedBytes(): ByteArray = CanonicalJson.encode(payload)

    override fun equals(other: Any?): Boolean =
        other is PolicyEnvelope &&
            payload == other.payload &&
            alg == other.alg &&
            kid == other.kid &&
            sig.contentEquals(other.sig)

    override fun hashCode(): Int {
        var result = payload.hashCode()
        result = 31 * result + alg.hashCode()
        result = 31 * result + kid.hashCode()
        result = 31 * result + sig.contentHashCode()
        return result
    }

    override fun toString(): String = "PolicyEnvelope(alg=$alg, kid=$kid, sig=${sig.size} bytes)"

    companion object {
        /** The only accepted signature algorithm: ECDSA on P-256 with SHA-256. */
        const val ALG_ES256 = "ES256"

        private val MEMBERS = setOf("payload", "alg", "kid", "sig")

        /**
         * Reads a policy file. Throws [PolicyFormatException] unless the file
         * is strict JSON (see [CanonicalJson.parse]) holding an object with
         * exactly the members `payload` (an object), `alg` (`ES256`), `kid`
         * (a non-empty string) and `sig` (unpadded base64url).
         */
        fun parse(bytes: ByteArray): PolicyEnvelope {
            val top = CanonicalJson.parse(bytes) as? JsonObject
                ?: throw PolicyFormatException("policy file is not a JSON object")
            val names = top.members.keys
            if (names != MEMBERS) {
                val missing = MEMBERS - names
                val extra = names - MEMBERS
                throw PolicyFormatException("policy file members: missing $missing, not allowed $extra")
            }
            val payload = top.members["payload"] as? JsonObject
                ?: throw PolicyFormatException("policy payload is not a JSON object")
            val alg = (top.members["alg"] as? JsonString)?.value
            if (alg != ALG_ES256) throw PolicyFormatException("policy alg is not $ALG_ES256")
            val kid = (top.members["kid"] as? JsonString)?.value
            if (kid.isNullOrEmpty()) throw PolicyFormatException("policy kid is not a non-empty string")
            val sigText = (top.members["sig"] as? JsonString)?.value
                ?: throw PolicyFormatException("policy sig is not a string")
            return PolicyEnvelope(payload, alg, kid, decodeBase64Url(sigText))
        }

        /**
         * Decodes unpadded base64url and refuses any other spelling of the
         * same bytes: padding, the standard alphabet, whitespace or non-zero
         * spare bits in the last character.
         */
        private fun decodeBase64Url(text: String): ByteArray {
            val decoded = try {
                Base64.getUrlDecoder().decode(text)
            } catch (e: IllegalArgumentException) {
                throw PolicyFormatException("policy sig is not base64url", e)
            }
            if (decoded.isEmpty() || Base64.getUrlEncoder().withoutPadding().encodeToString(decoded) != text) {
                throw PolicyFormatException("policy sig is not unpadded base64url")
            }
            return decoded
        }
    }
}
