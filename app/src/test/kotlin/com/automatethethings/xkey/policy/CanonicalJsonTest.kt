package com.automatethethings.xkey.policy

import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

class CanonicalJsonTest {

    private fun parse(text: String): JsonValue = CanonicalJson.parse(text.toByteArray(Charsets.UTF_8))

    private fun bytesOf(vararg values: Int): ByteArray = ByteArray(values.size) { values[it].toByte() }

    private fun assertRejected(bytes: ByteArray) {
        assertThrows(PolicyFormatException::class.java) { CanonicalJson.parse(bytes) }
    }

    private fun assertRejected(text: String) = assertRejected(text.toByteArray(Charsets.UTF_8))

    @Test
    fun readsMemberNamesInTheirInputOrder() {
        // The key set of RFC 8785 section 3.2.3, as escapes and as raw characters.
        val members = linkedMapOf<String, JsonValue>(
            "\u20ac" to JsonString("Euro Sign"),
            "\r" to JsonString("Carriage Return"),
            "\ufb33" to JsonString("Hebrew Letter Dalet With Dagesh"),
            "1" to JsonString("One"),
            "\ud83d\ude00" to JsonString("Emoji: Grinning Face"),
            "\u0080" to JsonString("Control"),
            "\u00f6" to JsonString("Latin Small Letter O With Diaeresis"),
        )
        val escaped = "{\"\\u20ac\":\"Euro Sign\",\"\\r\":\"Carriage Return\"," +
            "\"\\ufb33\":\"Hebrew Letter Dalet With Dagesh\",\"1\":\"One\"," +
            "\"\\ud83d\\ude00\":\"Emoji: Grinning Face\",\"\\u0080\":\"Control\"," +
            "\"\\u00f6\":\"Latin Small Letter O With Diaeresis\"}"
        val raw = "{\"\u20ac\":\"Euro Sign\",\"\\r\":\"Carriage Return\"," +
            "\"\ufb33\":\"Hebrew Letter Dalet With Dagesh\",\"1\":\"One\"," +
            "\"\ud83d\ude00\":\"Emoji: Grinning Face\",\"\u0080\":\"Control\"," +
            "\"\u00f6\":\"Latin Small Letter O With Diaeresis\"}"

        for (text in listOf(escaped, raw)) {
            val read = parse(text) as JsonObject
            assertEquals(JsonObject(members), read)
            assertEquals(members.keys.toList(), read.members.keys.toList())
        }
    }

    @Test
    fun readsEveryEscapeAndRawCharacters() {
        val value = "\u0000\u0001\b\t\n\u000b\u000c\r\u001a\u001f \"\\/\u007f\u00e9\u20ac\ud83d\ude00"
        val short = "\"\\u0000\\u0001\\b\\t\\n\\u000b\\f\\r\\u001a\\u001f \\\"\\\\/\u007f\u00e9\u20ac\ud83d\ude00\""
        val long = "\"" + value.map { "\\u%04X".format(it.code) }.joinToString("") + "\""

        assertEquals(JsonString(value), parse(short))
        assertEquals(JsonString(value), parse(long))
        assertEquals(JsonString("\u00e9/A\n"), parse("\"\\u00E9\\/\\u0041\\u000A\""))
    }

    @Test
    fun readsIntegersLiteralsAndEmptyValues() {
        assertEquals(
            JsonArray(listOf(0L, -1L, 1234567890L, Long.MAX_VALUE, Long.MIN_VALUE).map { JsonInteger(it) }),
            parse("[0, -1, 1234567890, 9223372036854775807, -9223372036854775808]"),
        )
        assertEquals(
            JsonArray(listOf(JsonBool(true), JsonBool(false), JsonNull, JsonArray(emptyList()), JsonObject(emptyMap()))),
            parse(" [ true , false , null , [ ] , { } ] "),
        )
    }

    /** RFC 8785 erratum 7920: `-0` is an error, not another spelling of `0`. */
    @Test
    fun rejectsNegativeZero() {
        assertRejected("-0")
        assertRejected(" -0 ")
        assertRejected("[1,-0]")
        assertRejected("[-0,1]")
        assertRejected("""{"a":-0}""")
        assertRejected("""{"a":{"b":[-0]}}""")
        for (text in listOf("-00", "-01", "-0.0", "-0e1", "[-0,]", "-0 1", """{"a":-0,"a":0}""")) assertRejected(text)
        val error = assertThrows(PolicyFormatException::class.java) { parse("[1,-0]") }
        assertEquals("negative zero at character 3", error.message)

        assertEquals(JsonInteger(0), parse("0"))
        assertEquals(JsonInteger(-1), parse("-1"))
        assertEquals(JsonInteger(-10), parse("-10"))
    }

    @Test
    fun readsNestedValuesInAnyLayout() {
        val pretty = """
            {
              "policy_serial": 42,
              "org_id": "example.org",
              "not_before": 1767225600,
              "expires": 1798761600,
              "policy": {
              	"require_pin": true,
              	"allowed_transports": [ "usb", "nfc", "ble" ],
              	"min_pin_length": 8,
              	"note": "caf\u00e9 \/ \"quoted\"",
              	"unset": null,
              	"allow_backup": false,
              	"offset": -9223372036854775808,
              	"limit": 9223372036854775807
              },
              "phone_require_strongbox": true
            }
        """.replace("\n", "\r\n")
        val compact = """{"expires":1798761600,"not_before":1767225600,"org_id":"example.org",""" +
            """"phone_require_strongbox":true,"policy":{"allow_backup":false,""" +
            """"allowed_transports":["usb","nfc","ble"],"limit":9223372036854775807,""" +
            """"min_pin_length":8,"note":"café / \"quoted\"","offset":-9223372036854775808,""" +
            """"require_pin":true,"unset":null},"policy_serial":42}"""
        val expected = JsonObject(
            mapOf(
                "policy_serial" to JsonInteger(42),
                "org_id" to JsonString("example.org"),
                "not_before" to JsonInteger(1767225600),
                "expires" to JsonInteger(1798761600),
                "policy" to JsonObject(
                    mapOf(
                        "require_pin" to JsonBool(true),
                        "allowed_transports" to JsonArray(listOf("usb", "nfc", "ble").map { JsonString(it) }),
                        "min_pin_length" to JsonInteger(8),
                        "note" to JsonString("caf\u00e9 / \"quoted\""),
                        "unset" to JsonNull,
                        "allow_backup" to JsonBool(false),
                        "offset" to JsonInteger(Long.MIN_VALUE),
                        "limit" to JsonInteger(Long.MAX_VALUE),
                    ),
                ),
                "phone_require_strongbox" to JsonBool(true),
            ),
        )

        assertEquals(expected, parse(pretty))
        assertEquals(expected, parse(compact))
    }

    @Test
    fun rejectsDuplicateKeys() {
        assertRejected("""{"a":1,"a":2}""")
        assertRejected("""{"a":1,"a":1}""")
        assertRejected("""{"a":1,"\u0061":2}""")
        assertRejected("""{"x":{"b":true,"b":false}}""")
        assertRejected("""[{"k":null,"k":null}]""")
        // The same key at different levels is not a duplicate.
        assertEquals(
            JsonObject(mapOf("a" to JsonObject(mapOf("a" to JsonInteger(1))))),
            parse("""{"a":{"a":1}}"""),
        )
    }

    @Test
    fun rejectsFractionAndExponent() {
        assertRejected("1.0")
        assertRejected("0.5")
        assertRejected("1e3")
        assertRejected("1E3")
        assertRejected("1e+3")
        assertRejected("-1.5e-3")
        assertRejected("""{"a":1.0}""")
        assertRejected("[1e0]")
        assertRejected("1.")
    }

    @Test
    fun rejectsIntegerOutsideLong() {
        assertRejected("9223372036854775808")
        assertRejected("-9223372036854775809")
        assertRejected("99999999999999999999999")
        assertRejected("""{"policy_serial":18446744073709551616}""")
        assertEquals(JsonInteger(Long.MAX_VALUE), parse("9223372036854775807"))
        assertEquals(JsonInteger(Long.MIN_VALUE), parse("-9223372036854775808"))
    }

    @Test
    fun rejectsTrailingData() {
        assertRejected("{} {}")
        assertRejected("{}x")
        assertRejected("1 2")
        assertRejected("[1]]")
        assertRejected("\"a\"\"b\"")
        assertRejected("{}\u0000")
        assertRejected("true,")
        assertEquals(JsonObject(emptyMap()), parse(" {} \r\n\t"))
    }

    @Test
    fun rejectsMalformedJson() {
        assertRejected("")
        assertRejected("   ")
        assertRejected("01")
        assertRejected("-")
        assertRejected("-a")
        assertRejected("+1")
        assertRejected("[1,]")
        assertRejected("""{"a":1,}""")
        assertRejected("{a:1}")
        assertRejected("""{"a" 1}""")
        assertRejected("""{"a":}""")
        assertRejected("[1 2]")
        assertRejected("\"unterminated")
        assertRejected("\"tab\tinside\"")
        assertRejected("\"\\x\"")
        assertRejected("\"\\u12\"")
        assertRejected("\"\\u12G4\"")
        assertRejected("tru")
        assertRejected("True")
        assertRejected("nul")
        assertRejected("\ufeff{}")
        assertRejected("[1\u00a0]")
    }

    @Test
    fun rejectsInvalidUtf8AndLoneSurrogate() {
        val quote = 0x22
        assertRejected(bytesOf(quote, 0xC3, 0x28, quote)) // bad continuation byte
        assertRejected(bytesOf(quote, 0xC0, 0xAF, quote)) // overlong "/"
        assertRejected(bytesOf(quote, 0xE0, 0x80, 0xAF, quote)) // overlong, three bytes
        assertRejected(bytesOf(quote, 0xED, 0xA0, 0x80, quote)) // encoded surrogate U+D800
        assertRejected(bytesOf(quote, 0xED, 0xA0, 0xBD, 0xED, 0xB8, 0x80, quote)) // encoded pair
        assertRejected(bytesOf(quote, 0xE2, 0x82, quote)) // truncated sequence
        assertRejected(bytesOf(quote, 0xF4, 0x90, 0x80, 0x80, quote)) // above U+10FFFF
        assertRejected(bytesOf(quote, 0xFF, quote))
        assertRejected(bytesOf(quote, 0x80, quote)) // stray continuation byte
        assertRejected(bytesOf(quote, 0xE2, 0x82)) // truncated at end of input

        assertRejected("\"\\uD800\"")
        assertRejected("\"\\uDC00\"")
        assertRejected("\"\\ud800\\u0041\"")
        assertRejected("\"\\uD800x\"")
        assertRejected("\"\\uDE00\\uD83D\"")
        assertRejected("\"\\uD83D\\uD83D\"")
        assertRejected("""{"\uD800":1}""")

        val grinning = JsonString("\ud83d\ude00")
        assertEquals(grinning, parse("\"\\uD83D\\uDE00\""))
        assertEquals(grinning, CanonicalJson.parse(bytesOf(quote, 0xF0, 0x9F, 0x98, 0x80, quote)))
    }

    @Test
    fun rejectsDepthOver32() {
        assertRejected("[".repeat(33) + "]".repeat(33))
        assertRejected("{\"a\":".repeat(33) + "1" + "}".repeat(33))
        assertRejected("[{\"a\":".repeat(16) + "[]" + "}]".repeat(16))
        // Far past the limit must fail on depth, not overflow the stack.
        assertRejected("[".repeat(60000))
    }

    @Test
    fun rejectsInputOver64KiB() {
        assertRejected("\"" + "a".repeat(65535) + "\"")
        assertRejected("1" + " ".repeat(65536))
        // The size is checked before decoding: invalid UTF-8 past the limit
        // is still reported as oversized input.
        val oversized = ByteArray(65537) { 0xFF.toByte() }
        val error = assertThrows(PolicyFormatException::class.java) { CanonicalJson.parse(oversized) }
        assertEquals(true, error.message!!.contains("65536"))
    }

    @Test
    fun acceptsDepth32AndExactly64KiB() {
        var nested: JsonValue = JsonInteger(1)
        repeat(32) { nested = JsonArray(listOf(nested)) }
        assertEquals(nested, parse("[".repeat(32) + "1" + "]".repeat(32)))
        assertEquals(31, parse("[{\"a\":".repeat(15) + "[]" + "}]".repeat(15)).let { depthOf(it) } - 1 + 1)
        parse("{\"a\":".repeat(32) + "{}".substring(0, 0) + "1" + "}".repeat(32))

        val atLimit = "\"" + "a".repeat(65534) + "\""
        assertEquals(65536, atLimit.toByteArray(Charsets.UTF_8).size)
        assertEquals(JsonString("a".repeat(65534)), parse(atLimit))
        val paddedAtLimit = "[]" + " ".repeat(65534)
        assertEquals(JsonArray(emptyList()), parse(paddedAtLimit))
    }

    private fun depthOf(value: JsonValue): Int = when (value) {
        is JsonArray -> 1 + (value.elements.maxOfOrNull { depthOf(it) } ?: 0)
        is JsonObject -> 1 + (value.members.values.maxOfOrNull { depthOf(it) } ?: 0)
        else -> 0
    }
}
