// SPDX-License-Identifier: AGPL-3.0-only
package com.automatethethings.xkey.policy

import java.nio.ByteBuffer
import java.nio.charset.CharacterCodingException
import java.nio.charset.CodingErrorAction
import java.nio.charset.StandardCharsets
import java.util.Collections

/** A parsed JSON value. Policy JSON has no floating-point numbers: every number is a [JsonInteger]. */
sealed interface JsonValue

/** A JSON object. Members keep their input order; equality ignores the order. */
data class JsonObject(val members: Map<String, JsonValue>) : JsonValue

data class JsonArray(val elements: List<JsonValue>) : JsonValue

data class JsonString(val value: String) : JsonValue

data class JsonInteger(val value: Long) : JsonValue

data class JsonBool(val value: Boolean) : JsonValue

data object JsonNull : JsonValue

/**
 * The JSON form of a signed policy.
 *
 * [parse] is a strict reader: it accepts only well-formed UTF-8 JSON whose
 * numbers are integers in the signed 64-bit range, and refuses `-0`,
 * duplicate member names, lone surrogates, trailing data, nesting deeper than
 * [MAX_DEPTH] and input over [MAX_INPUT_BYTES].
 *
 * [encode] writes the canonical form of RFC 8785 (JSON Canonicalization
 * Scheme): object members sorted by the UTF-16 code units of their names, no
 * whitespace, integers in plain decimal and strings with the minimal escapes.
 * The signature of a policy covers these bytes.
 */
object CanonicalJson {
    /** The largest accepted input, in bytes. */
    const val MAX_INPUT_BYTES = 65536

    /** The deepest accepted nesting of arrays and objects; the outermost one is depth 1. */
    const val MAX_DEPTH = 32

    private val HEX = "0123456789abcdef".toCharArray()

    /** Reads [bytes] as one JSON value, or throws [PolicyFormatException]. */
    fun parse(bytes: ByteArray): JsonValue = read(bytes, negativeZeroIsZero = false)

    /**
     * Reads [bytes] as [parse] does, except that `-0` is 0. It is only for the
     * policy store's own sealed record: the app has accepted policies with
     * `-0` and stored their bytes as they came, and such a record must stay
     * readable. It is no way in for a delivered file, which [parse] reads.
     */
    internal fun parseStoredRecord(bytes: ByteArray): JsonValue = read(bytes, negativeZeroIsZero = true)

    private fun read(bytes: ByteArray, negativeZeroIsZero: Boolean): JsonValue {
        if (bytes.size > MAX_INPUT_BYTES) {
            throw PolicyFormatException("JSON input is ${bytes.size} bytes, over the limit of $MAX_INPUT_BYTES")
        }
        return Reader(decodeUtf8(bytes), negativeZeroIsZero).readDocument()
    }

    /**
     * Writes [value] in RFC 8785 form as UTF-8. Throws [PolicyFormatException]
     * for a string holding a lone surrogate, which has no UTF-8 form, or for
     * nesting deeper than [MAX_DEPTH], which [parse] would refuse.
     */
    fun encode(value: JsonValue): ByteArray {
        val out = StringBuilder()
        write(value, out, 0)
        return out.toString().toByteArray(StandardCharsets.UTF_8)
    }

    private fun decodeUtf8(bytes: ByteArray): String {
        // The JDK decoder refuses overlong forms, encoded surrogates, code
        // points above U+10FFFF and truncated sequences when set to REPORT.
        val decoder = StandardCharsets.UTF_8.newDecoder()
            .onMalformedInput(CodingErrorAction.REPORT)
            .onUnmappableCharacter(CodingErrorAction.REPORT)
        return try {
            decoder.decode(ByteBuffer.wrap(bytes)).toString()
        } catch (e: CharacterCodingException) {
            throw PolicyFormatException("JSON input is not valid UTF-8", e)
        }
    }

    private fun write(value: JsonValue, out: StringBuilder, depth: Int) {
        when (value) {
            is JsonObject -> {
                checkDepth(depth + 1)
                out.append('{')
                // String.compareTo orders by UTF-16 code units, as RFC 8785 requires.
                value.members.keys.sorted().forEachIndexed { index, key ->
                    if (index > 0) out.append(',')
                    writeString(key, out)
                    out.append(':')
                    write(value.members.getValue(key), out, depth + 1)
                }
                out.append('}')
            }
            is JsonArray -> {
                checkDepth(depth + 1)
                out.append('[')
                value.elements.forEachIndexed { index, element ->
                    if (index > 0) out.append(',')
                    write(element, out, depth + 1)
                }
                out.append(']')
            }
            is JsonString -> writeString(value.value, out)
            is JsonInteger -> out.append(value.value)
            is JsonBool -> out.append(if (value.value) "true" else "false")
            JsonNull -> out.append("null")
        }
    }

    private fun checkDepth(depth: Int) {
        if (depth > MAX_DEPTH) throw PolicyFormatException("JSON nesting is deeper than $MAX_DEPTH")
    }

    private fun writeString(s: String, out: StringBuilder) {
        out.append('"')
        var i = 0
        while (i < s.length) {
            when (val c = s[i]) {
                '"' -> out.append("\\\"")
                '\\' -> out.append("\\\\")
                '\b' -> out.append("\\b")
                '\u000C' -> out.append("\\f")
                '\n' -> out.append("\\n")
                '\r' -> out.append("\\r")
                '\t' -> out.append("\\t")
                in '\u0000'..'\u001F' -> out.append("\\u00").append(HEX[c.code shr 4]).append(HEX[c.code and 0xF])
                in '\uD800'..'\uDBFF' -> {
                    if (i + 1 >= s.length || !s[i + 1].isLowSurrogate()) {
                        throw PolicyFormatException("JSON string holds a lone surrogate at index $i")
                    }
                    out.append(c).append(s[i + 1])
                    i++
                }
                in '\uDC00'..'\uDFFF' -> throw PolicyFormatException("JSON string holds a lone surrogate at index $i")
                else -> out.append(c)
            }
            i++
        }
        out.append('"')
    }

    /** A recursive-descent reader over decoded text. Recursion is bounded by [MAX_DEPTH]. */
    private class Reader(private val text: String, private val negativeZeroIsZero: Boolean) {
        private var pos = 0

        fun readDocument(): JsonValue {
            skipWhitespace()
            val value = readValue(0)
            skipWhitespace()
            if (pos != text.length) fail("trailing data after the JSON value")
            return value
        }

        private fun readValue(depth: Int): JsonValue {
            if (pos >= text.length) fail("unexpected end of input")
            val c = text[pos]
            return when {
                c == '{' -> readObject(depth + 1)
                c == '[' -> readArray(depth + 1)
                c == '"' -> JsonString(readString())
                c == 't' -> readLiteral("true", JsonBool(true))
                c == 'f' -> readLiteral("false", JsonBool(false))
                c == 'n' -> readLiteral("null", JsonNull)
                c == '-' || c in '0'..'9' -> readInteger()
                else -> fail("unexpected character")
            }
        }

        private fun readObject(depth: Int): JsonObject {
            if (depth > MAX_DEPTH) fail("JSON nesting is deeper than $MAX_DEPTH")
            pos++
            val members = LinkedHashMap<String, JsonValue>()
            skipWhitespace()
            if (peekIs('}')) {
                pos++
                return JsonObject(Collections.unmodifiableMap(members))
            }
            while (true) {
                skipWhitespace()
                if (!peekIs('"')) fail("expected a member name")
                val nameAt = pos
                val name = readString()
                if (members.containsKey(name)) fail("duplicate member name", nameAt)
                skipWhitespace()
                if (!peekIs(':')) fail("expected ':'")
                pos++
                skipWhitespace()
                members[name] = readValue(depth)
                skipWhitespace()
                when {
                    peekIs(',') -> pos++
                    peekIs('}') -> {
                        pos++
                        return JsonObject(Collections.unmodifiableMap(members))
                    }
                    else -> fail("expected ',' or '}'")
                }
            }
        }

        private fun readArray(depth: Int): JsonArray {
            if (depth > MAX_DEPTH) fail("JSON nesting is deeper than $MAX_DEPTH")
            pos++
            val elements = ArrayList<JsonValue>()
            skipWhitespace()
            if (peekIs(']')) {
                pos++
                return JsonArray(Collections.unmodifiableList(elements))
            }
            while (true) {
                skipWhitespace()
                elements.add(readValue(depth))
                skipWhitespace()
                when {
                    peekIs(',') -> pos++
                    peekIs(']') -> {
                        pos++
                        return JsonArray(Collections.unmodifiableList(elements))
                    }
                    else -> fail("expected ',' or ']'")
                }
            }
        }

        private fun readString(): String {
            pos++
            val sb = StringBuilder()
            while (true) {
                if (pos >= text.length) fail("unterminated string")
                val c = text[pos]
                when {
                    c == '"' -> {
                        pos++
                        return sb.toString()
                    }
                    c == '\\' -> {
                        pos++
                        readEscape(sb)
                    }
                    c < ' ' -> fail("unescaped control character in a string")
                    else -> {
                        // Raw surrogates are always paired here: the strict
                        // UTF-8 decoder refused any encoded lone surrogate.
                        sb.append(c)
                        pos++
                    }
                }
            }
        }

        private fun readEscape(sb: StringBuilder) {
            if (pos >= text.length) fail("unterminated escape")
            val escapeAt = pos - 1
            when (text[pos++]) {
                '"' -> sb.append('"')
                '\\' -> sb.append('\\')
                '/' -> sb.append('/')
                'b' -> sb.append('\b')
                'f' -> sb.append('\u000C')
                'n' -> sb.append('\n')
                'r' -> sb.append('\r')
                't' -> sb.append('\t')
                'u' -> {
                    val unit = readHex4()
                    when {
                        unit.isHighSurrogate() -> {
                            if (!text.startsWith("\\u", pos)) fail("lone surrogate escape", escapeAt)
                            pos += 2
                            val low = readHex4()
                            if (!low.isLowSurrogate()) fail("lone surrogate escape", escapeAt)
                            sb.append(unit).append(low)
                        }
                        unit.isLowSurrogate() -> fail("lone surrogate escape", escapeAt)
                        else -> sb.append(unit)
                    }
                }
                else -> fail("invalid escape", escapeAt)
            }
        }

        private fun readHex4(): Char {
            if (pos + 4 > text.length) fail("truncated \\u escape")
            var unit = 0
            repeat(4) {
                val digit = when (val c = text[pos]) {
                    in '0'..'9' -> c - '0'
                    in 'a'..'f' -> c - 'a' + 10
                    in 'A'..'F' -> c - 'A' + 10
                    else -> fail("invalid hex digit in a \\u escape")
                }
                unit = (unit shl 4) or digit
                pos++
            }
            return unit.toChar()
        }

        private fun readInteger(): JsonInteger {
            val start = pos
            if (text[pos] == '-') pos++
            if (pos >= text.length || text[pos] !in '0'..'9') fail("invalid number", start)
            if (text[pos] == '0') {
                pos++
                if (pos < text.length && text[pos] in '0'..'9') fail("number with a leading zero", start)
            } else {
                while (pos < text.length && text[pos] in '0'..'9') pos++
            }
            if (pos < text.length && (text[pos] == '.' || text[pos] == 'e' || text[pos] == 'E')) {
                fail("number with a fraction or exponent; only integers are accepted", start)
            }
            val value = text.substring(start, pos).toLongOrNull()
                ?: fail("integer outside the signed 64-bit range", start)
            // RFC 8785 erratum 7920: "-0" is an error, not another spelling of 0.
            if (value == 0L && text[start] == '-' && !negativeZeroIsZero) fail("negative zero", start)
            return JsonInteger(value)
        }

        private fun <T : JsonValue> readLiteral(word: String, value: T): T {
            if (!text.startsWith(word, pos)) fail("invalid literal")
            pos += word.length
            return value
        }

        private fun peekIs(c: Char): Boolean = pos < text.length && text[pos] == c

        private fun skipWhitespace() {
            while (pos < text.length) {
                when (text[pos]) {
                    ' ', '\t', '\n', '\r' -> pos++
                    else -> return
                }
            }
        }

        private fun fail(reason: String, at: Int = pos): Nothing =
            throw PolicyFormatException("$reason at character $at")
    }
}
