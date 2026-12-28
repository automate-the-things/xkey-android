package com.automatethethings.xkey.policy

import java.util.Base64

/**
 * A signed policy file in the form of a compact JWS (RFC 7515):
 *
 * ```
 * BASE64URL(header) "." BASE64URL(payload) "." BASE64URL(signature)
 * header = { "alg": "ES256", "kid": "<hex SHA-256 of the signer's SPKI>", "typ": "xkey-policy+jws" }
 * ```
 *
 * `alg` is [ALG_ES256] or [ALG_ML_DSA_65_ES384], whichever the signer's key makes.
 *
 * The signature covers [signedBytes], the characters as they were delivered.
 * [read] checks the outer form only: that [alg] is accepted, that [kid] names
 * the signer, the length of [signature], the signature itself and what
 * [payload] holds are all unchecked here.
 *
 * @property text the characters of the file, without the line break at its end.
 * @property alg the header's `alg` as read, or null when it is not a string.
 *   That is no error of form: whoever checks the signature refuses it as an
 *   algorithm that is not accepted, like any other wrong value.
 * @property kid the header's `kid`, never empty.
 */
class PolicyFile private constructor(
    val text: String,
    val alg: String?,
    val kid: String,
    private val decodedSignature: ByteArray,
    private val decodedPayload: ByteArray,
) {

    /** The decoded third segment. Each read returns a copy, so no caller can change this file. */
    val signature: ByteArray get() = decodedSignature.copyOf()

    /**
     * The decoded second segment, not read as JSON: it means nothing before
     * the signature is checked. Each read returns a copy, so the bytes stay
     * the ones [signedBytes] covers.
     */
    val payload: ByteArray get() = decodedPayload.copyOf()

    /** The bytes the signature covers: the first segment, the dot and the second, exactly as delivered. */
    fun signedBytes(): ByteArray = text.substring(0, text.lastIndexOf('.')).toByteArray(Charsets.US_ASCII)

    companion object {
        /** The one `typ` of a policy file, compared as exact characters. */
        const val TYP = "xkey-policy+jws"

        /** The signature algorithm of a P-256 key: ECDSA on P-256 with SHA-256. */
        const val ALG_ES256 = "ES256"

        /** The signature algorithm of a composite key: ML-DSA-65 and ECDSA on P-384 with SHA-384, both. */
        const val ALG_ML_DSA_65_ES384 = "ML-DSA-65-ES384"

        /** The largest accepted file in bytes, a line break at its end included. */
        const val MAX_BYTES = 65536

        private const val SEGMENTS = 3
        private const val LF = '\n'.code.toByte()
        private const val CR = '\r'.code.toByte()
        private val HEADER_MEMBERS = setOf("alg", "kid", "typ")

        /**
         * Reads the outer form of a policy file. Throws
         * [PolicyFormatException] unless [bytes] are at most [MAX_BYTES] and,
         * after one optional LF or CR LF at the very end, are three segments
         * of unpadded base64url (see [decodeBase64Url]) whose first is strict
         * JSON (see [StrictJson.parse]) holding an object with exactly the
         * members `alg`, `kid` (a non-empty string) and `typ` ([TYP]).
         */
        fun read(bytes: ByteArray): PolicyFile {
            if (bytes.size > MAX_BYTES) {
                throw PolicyFormatException("policy file is ${bytes.size} bytes, over the limit of $MAX_BYTES")
            }
            // Latin-1 gives each byte a character of its own, so a byte
            // outside ASCII stays outside the base64url alphabet.
            val text = String(bytes, 0, lengthWithoutLineBreak(bytes), Charsets.ISO_8859_1)
            val segments = text.split('.', limit = SEGMENTS + 1)
            if (segments.size != SEGMENTS) throw PolicyFormatException("policy file is not three segments")
            val (header, payload, signature) = segments.map(::decodeBase64Url)

            val members = (StrictJson.parse(header) as? JsonObject)?.members
                ?: throw PolicyFormatException("policy file header is not a JSON object")
            if (members.keys != HEADER_MEMBERS) {
                val missing = HEADER_MEMBERS - members.keys
                val extra = members.keys - HEADER_MEMBERS
                throw PolicyFormatException("policy file header members: missing $missing, not allowed $extra")
            }
            val kid = (members["kid"] as? JsonString)?.value
            if (kid.isNullOrEmpty()) throw PolicyFormatException("policy file kid is not a non-empty string")
            if ((members["typ"] as? JsonString)?.value != TYP) throw PolicyFormatException("policy file typ is not $TYP")
            return PolicyFile(text, (members["alg"] as? JsonString)?.value, kid, signature, payload)
        }

        /** True exactly when [read] accepts [bytes]. */
        fun isPolicyFile(bytes: ByteArray): Boolean = try {
            read(bytes)
            true
        } catch (e: PolicyFormatException) {
            false
        }

        /** The size of [bytes] without one LF or CR LF at the very end; a CR alone is no line break. */
        private fun lengthWithoutLineBreak(bytes: ByteArray): Int {
            val size = bytes.size
            return when {
                size < 1 || bytes[size - 1] != LF -> size
                size > 1 && bytes[size - 2] == CR -> size - 2
                else -> size - 1
            }
        }

        /**
         * Decodes unpadded base64url that is not empty and refuses any other
         * spelling of the same bytes: padding, the standard alphabet,
         * whitespace or non-zero spare bits in the last character.
         */
        internal fun decodeBase64Url(text: String): ByteArray {
            val decoded = try {
                Base64.getUrlDecoder().decode(text)
            } catch (e: IllegalArgumentException) {
                throw PolicyFormatException("value is not base64url", e)
            }
            if (decoded.isEmpty() || Base64.getUrlEncoder().withoutPadding().encodeToString(decoded) != text) {
                throw PolicyFormatException("value is not unpadded base64url")
            }
            return decoded
        }
    }
}
