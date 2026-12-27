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
 * The JSON of a signed policy file: its header and its payload.
 *
 * [parse] is a strict reader: it accepts only well-formed UTF-8 JSON whose
 * numbers are integers in the signed 64-bit range, and refuses `-0`,
 * duplicate member names, lone surrogates, trailing data, nesting deeper than
 * [MAX_DEPTH] and input over [MAX_INPUT_BYTES].
 */
object CanonicalJson {
    /** The largest accepted input, in bytes. */
    const val MAX_INPUT_BYTES = 65536

    /** The deepest accepted nesting of arrays and objects; the outermost one is depth 1. */
    const val MAX_DEPTH = 32

    /** Reads [bytes] as one JSON value, or throws [PolicyFormatException]. */
    fun parse(bytes: ByteArray): JsonValue {
        if (bytes.size > MAX_INPUT_BYTES) {
            throw PolicyFormatException("JSON input is ${bytes.size} bytes, over the limit of $MAX_INPUT_BYTES")
        }
        return Reader(decodeUtf8(bytes)).readDocument()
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

    /** A recursive-descent reader over decoded text. Recursion is bounded by [MAX_DEPTH]. */
    private class Reader(private val text: String) {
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
            if (value == 0L && text[start] == '-') fail("negative zero", start)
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
