// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Copyright (c) 2026 Jeremy Hahn
 * Copyright (c) 2026 Automate The Things, LLC
 *
 * This file is part of xKey.
 *
 * xKey is dual-licensed:
 *
 * 1. GNU Affero General Public License, version 3 only (AGPL-3.0-only)
 *    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
 *
 * 2. Commercial License
 *    Contact licensing@automatethethings.com for commercial licensing options.
 */
package com.automatethethings.xkey.protocol

import org.json.JSONException
import org.json.JSONObject
import org.json.JSONTokener
import java.math.BigInteger
import java.net.URI
import java.net.URISyntaxException
import java.nio.ByteBuffer
import java.nio.charset.CharacterCodingException
import java.nio.charset.CodingErrorAction
import java.security.GeneralSecurityException
import java.security.KeyFactory
import java.security.interfaces.ECPublicKey
import java.security.spec.ECFieldFp
import java.security.spec.X509EncodedKeySpec
import java.util.Base64

/**
 * The signing input of an RFC 9449 DPoP proof, `base64url(header) "." base64url(payload)`,
 * checked before a DPoP key signs it.
 *
 * A DPoP key signs only a proof for itself: the header is `typ` `dpop+jwt`, `alg` `ES256`
 * and the key's public P-256 `jwk`, and the payload holds only the RFC 9449 claims, so a
 * proof cannot carry a refresh credential or any other material. A refusal names the check
 * that failed and never echoes the header or payload.
 */
data class DpopProofInput(
    val htm: String,
    val htu: String,
    val iat: Long,
    val jwkX: ByteArray,
    val jwkY: ByteArray,
) {

    /** True only when [publicKeyDer] (X.509 SubjectPublicKeyInfo) is the P-256 point of the proof's `jwk`. */
    fun matchesPublicKey(publicKeyDer: ByteArray): Boolean {
        val key = try {
            KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(publicKeyDer)) as? ECPublicKey
        } catch (e: GeneralSecurityException) {
            null
        } catch (e: IllegalArgumentException) {
            null
        } ?: return false
        val field = key.params.curve.field as? ECFieldFp ?: return false
        if (field.p != P256_P || key.params.order != P256_N) return false
        return key.w.affineX == BigInteger(1, jwkX) && key.w.affineY == BigInteger(1, jwkY)
    }

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is DpopProofInput) return false
        return htm == other.htm &&
            htu == other.htu &&
            iat == other.iat &&
            jwkX.contentEquals(other.jwkX) &&
            jwkY.contentEquals(other.jwkY)
    }

    override fun hashCode(): Int {
        var result = htm.hashCode()
        result = 31 * result + htu.hashCode()
        result = 31 * result + iat.hashCode()
        result = 31 * result + jwkX.contentHashCode()
        result = 31 * result + jwkY.contentHashCode()
        return result
    }

    companion object {
        /** The largest signing input accepted, in bytes. */
        const val MAX_SIGNING_INPUT_BYTES = 4096

        /** How far `iat` may be from the phone's clock, in seconds, either way. */
        const val IAT_WINDOW_SECONDS = 300L

        private const val TYP = "dpop+jwt"
        private const val ALG = "ES256"
        private const val COORDINATE_BYTES = 32

        private val HEADER_MEMBERS = setOf("typ", "alg", "jwk")
        private val JWK_MEMBERS = setOf("kty", "crv", "x", "y")
        private val CLAIMS = setOf("jti", "htm", "htu", "iat", "nonce", "ath")
        private val METHOD = Regex("[A-Z]{1,16}")

        private val P256_P =
            BigInteger("ffffffff00000001000000000000000000000000ffffffffffffffffffffffff", 16)
        private val P256_N =
            BigInteger("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551", 16)

        /**
         * Parses and checks [signingInput] as a DPoP proof's signing input, with `iat`
         * within [IAT_WINDOW_SECONDS] of [nowSeconds].
         *
         * @throws ProtocolException with [ErrorCodes.INVALID_PARAMS] on any failed check.
         */
        fun parse(signingInput: ByteArray, nowSeconds: Long): DpopProofInput {
            if (signingInput.size > MAX_SIGNING_INPUT_BYTES) {
                refuse("signing input is over $MAX_SIGNING_INPUT_BYTES bytes")
            }
            if (!signingInput.all { isBase64UrlOrDot(it) }) {
                refuse("signing input holds a character outside base64url and the dot")
            }
            val text = String(signingInput, Charsets.US_ASCII)
            val dot = text.indexOf('.')
            if (dot <= 0 || dot == text.length - 1 || text.indexOf('.', dot + 1) >= 0) {
                refuse("signing input is not one base64url header, a dot and one base64url payload")
            }
            val header = jsonObject(text.substring(0, dot), "header")
            val payload = jsonObject(text.substring(dot + 1), "payload")

            val (x, y) = checkHeader(header)
            return checkPayload(payload, nowSeconds, x, y)
        }

        private fun checkHeader(header: JSONObject): Pair<ByteArray, ByteArray> {
            if (header.keys().asSequence().any { it !in HEADER_MEMBERS }) {
                refuse("header has a member outside typ, alg and jwk")
            }
            if (header.opt("typ") != TYP) refuse("header typ is not $TYP")
            if (header.opt("alg") != ALG) refuse("header alg is not $ALG")
            val jwk = header.opt("jwk") as? JSONObject ?: refuse("header has no jwk object")
            if (jwk.has("d")) refuse("header jwk holds a private key")
            if (jwk.keys().asSequence().any { it !in JWK_MEMBERS }) {
                refuse("header jwk has a member outside kty, crv, x and y")
            }
            if (jwk.opt("kty") != "EC") refuse("header jwk kty is not EC")
            if (jwk.opt("crv") != "P-256") refuse("header jwk crv is not P-256")
            return coordinate(jwk, "x") to coordinate(jwk, "y")
        }

        private fun coordinate(jwk: JSONObject, name: String): ByteArray {
            val encoded = jwk.opt(name) as? String ?: refuse("header jwk has no $name")
            val bytes = decodeBase64Url(encoded, "header jwk $name")
            if (bytes.size != COORDINATE_BYTES) refuse("header jwk $name is not $COORDINATE_BYTES bytes")
            return bytes
        }

        private fun checkPayload(payload: JSONObject, nowSeconds: Long, x: ByteArray, y: ByteArray): DpopProofInput {
            if (payload.keys().asSequence().any { it !in CLAIMS }) {
                refuse("payload has a claim outside jti, htm, htu, iat, nonce and ath")
            }
            requiredString(payload, "jti")
            val htm = requiredString(payload, "htm")
            if (!METHOD.matches(htm)) refuse("payload htm is not an HTTP method")
            val htu = requiredString(payload, "htu")
            checkHtu(htu)
            val iat = when (val value = payload.opt("iat")) {
                null -> refuse("payload has no iat")
                is Int -> value.toLong()
                is Long -> value
                else -> refuse("payload iat is not an integer")
            }
            if (iat < nowSeconds - IAT_WINDOW_SECONDS || iat > nowSeconds + IAT_WINDOW_SECONDS) {
                refuse("payload iat is more than $IAT_WINDOW_SECONDS s from the phone's clock")
            }
            for (optional in listOf("nonce", "ath")) {
                if (payload.has(optional)) requiredString(payload, optional)
            }
            return DpopProofInput(htm = htm, htu = htu, iat = iat, jwkX = x, jwkY = y)
        }

        private fun checkHtu(htu: String) {
            val uri = try {
                URI(htu)
            } catch (e: URISyntaxException) {
                refuse("payload htu is not a URL")
            }
            if (uri.scheme != "https") refuse("payload htu is not https")
            if (uri.rawUserInfo != null) refuse("payload htu has user info")
            if (uri.host.isNullOrEmpty()) refuse("payload htu has no host")
            if (uri.rawQuery != null) refuse("payload htu has a query")
            if (uri.rawFragment != null) refuse("payload htu has a fragment")
        }

        private fun requiredString(payload: JSONObject, claim: String): String {
            if (!payload.has(claim)) refuse("payload has no $claim")
            val value = payload.opt(claim) as? String ?: refuse("payload $claim is not a string")
            if (value.isEmpty()) refuse("payload $claim is empty")
            return value
        }

        private fun jsonObject(part: String, name: String): JSONObject {
            val bytes = decodeBase64Url(part, name)
            val json = try {
                Charsets.UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(bytes))
                    .toString()
            } catch (e: CharacterCodingException) {
                refuse("$name is not UTF-8")
            }
            // Strict JSON with one value per key first: Android's org.json reads lenient
            // forms and keeps the last of a repeated key, so a check here could see a
            // different value from the verifier of the signed proof.
            when (StrictJsonScan.scan(json)) {
                StrictJsonScan.Result.OK -> Unit
                StrictJsonScan.Result.MALFORMED -> refuse("$name is not JSON")
                StrictJsonScan.Result.REPEATED_KEY -> refuse("$name has a repeated JSON key")
            }
            // No cause is kept: a JSON parser's message can quote the input.
            try {
                val tokener = JSONTokener(json)
                val value = tokener.nextValue() as? JSONObject ?: refuse("$name is not a JSON object")
                if (tokener.nextClean() != 0.toChar()) refuse("$name has content after its JSON object")
                return value
            } catch (e: JSONException) {
                refuse("$name is not JSON")
            }
        }

        /** Strict base64url: no padding, and only the canonical encoding of its bytes. */
        private fun decodeBase64Url(encoded: String, name: String): ByteArray {
            if (encoded.isEmpty() || !encoded.all { it.code < 0x80 && isBase64UrlOrDot(it.code.toByte()) && it != '.' }) {
                refuse("$name is not base64url")
            }
            val bytes = try {
                Base64.getUrlDecoder().decode(encoded)
            } catch (e: IllegalArgumentException) {
                refuse("$name is not base64url")
            }
            if (Base64.getUrlEncoder().withoutPadding().encodeToString(bytes) != encoded) {
                refuse("$name is not canonical base64url")
            }
            return bytes
        }

        private fun isBase64UrlOrDot(b: Byte): Boolean {
            val c = b.toInt().toChar()
            return c in 'A'..'Z' || c in 'a'..'z' || c in '0'..'9' || c == '-' || c == '_' || c == '.'
        }

        private fun refuse(check: String): Nothing =
            throw ProtocolException("DPoP proof: $check", errorCode = ErrorCodes.INVALID_PARAMS)
    }
}

/**
 * Walks a JSON text by RFC 8259's grammar alone (no comments, unquoted names, single
 * quotes or other lenient forms) and finds any member name repeated within one object,
 * comparing names after their escapes are decoded.
 */
internal class StrictJsonScan private constructor(private val text: String) {

    enum class Result { OK, MALFORMED, REPEATED_KEY }

    private class Stop(val result: Result) : RuntimeException(null, null, false, false)

    private var pos = 0

    private fun run(): Result = try {
        value(0)
        skipWhitespace()
        if (pos == text.length) Result.OK else Result.MALFORMED
    } catch (stop: Stop) {
        stop.result
    }

    private fun value(depth: Int) {
        if (depth > MAX_DEPTH) malformed()
        skipWhitespace()
        when (peek()) {
            '{' -> obj(depth)
            '[' -> array(depth)
            '"' -> string()
            't' -> literal("true")
            'f' -> literal("false")
            'n' -> literal("null")
            else -> number()
        }
    }

    private fun obj(depth: Int) {
        pos++
        val names = HashSet<String>()
        skipWhitespace()
        if (peek() == '}') {
            pos++
            return
        }
        while (true) {
            skipWhitespace()
            if (peek() != '"') malformed()
            if (!names.add(string())) throw Stop(Result.REPEATED_KEY)
            skipWhitespace()
            if (next() != ':') malformed()
            value(depth + 1)
            skipWhitespace()
            when (next()) {
                ',' -> continue
                '}' -> return
                else -> malformed()
            }
        }
    }

    private fun array(depth: Int) {
        pos++
        skipWhitespace()
        if (peek() == ']') {
            pos++
            return
        }
        while (true) {
            value(depth + 1)
            skipWhitespace()
            when (next()) {
                ',' -> continue
                ']' -> return
                else -> malformed()
            }
        }
    }

    /** Reads a string at [pos] (on its opening quote) and returns it decoded. */
    private fun string(): String {
        pos++
        val out = StringBuilder()
        while (true) {
            val c = next()
            when {
                c == '"' -> return out.toString()
                c == '\\' -> out.append(escape())
                c < ' ' -> malformed()
                else -> out.append(c)
            }
        }
    }

    private fun escape(): Char = when (next()) {
        '"' -> '"'
        '\\' -> '\\'
        '/' -> '/'
        'b' -> '\b'
        'f' -> '\u000c'
        'n' -> '\n'
        'r' -> '\r'
        't' -> '\t'
        'u' -> {
            if (pos + HEX_DIGITS > text.length) malformed()
            val hex = text.substring(pos, pos + HEX_DIGITS)
            if (!hex.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }) malformed()
            pos += HEX_DIGITS
            hex.toInt(HEX_RADIX).toChar()
        }
        else -> malformed()
    }

    private fun literal(word: String) {
        if (!text.startsWith(word, pos)) malformed()
        pos += word.length
    }

    private fun number() {
        if (peek() == '-') pos++
        when {
            peek() == '0' -> pos++
            peek() in '1'..'9' -> digits()
            else -> malformed()
        }
        if (peek() == '.') {
            pos++
            if (peek() !in '0'..'9') malformed()
            digits()
        }
        if (peek() == 'e' || peek() == 'E') {
            pos++
            if (peek() == '+' || peek() == '-') pos++
            if (peek() !in '0'..'9') malformed()
            digits()
        }
    }

    private fun digits() {
        while (peek() in '0'..'9') pos++
    }

    private fun skipWhitespace() {
        while (peek() == ' ' || peek() == '\t' || peek() == '\n' || peek() == '\r') pos++
    }

    /** The character at [pos], or NUL at the end (NUL is never valid outside a string). */
    private fun peek(): Char = if (pos < text.length) text[pos] else END

    private fun next(): Char {
        if (pos >= text.length) malformed()
        return text[pos++]
    }

    private fun malformed(): Nothing = throw Stop(Result.MALFORMED)

    companion object {
        private const val MAX_DEPTH = 32
        private const val HEX_DIGITS = 4
        private const val HEX_RADIX = 16
        private const val END = '\u0000'

        fun scan(text: String): Result = StrictJsonScan(text).run()
    }
}
