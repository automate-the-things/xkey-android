package com.automatethethings.xkey.policy

import java.util.Base64
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class PolicyFileTest {

    private val kid = "0123456789abcdef".repeat(4)
    private val header = """{"alg":"ES256","kid":"$kid","typ":"xkey-policy+jws"}"""

    // The payload is not read as JSON here, so any bytes do.
    private val payload = "not JSON".toByteArray(Charsets.US_ASCII)
    private val signature = ByteArray(64) { (it + 1).toByte() }

    private fun b64(bytes: ByteArray): String = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)

    private fun b64(text: String): String = b64(text.toByteArray(Charsets.UTF_8))

    private fun fileText(header: String = this.header): String = "${b64(header)}.${b64(payload)}.${b64(signature)}"

    private fun read(text: String): PolicyFile {
        val bytes = text.toByteArray(Charsets.UTF_8)
        assertTrue(PolicyFile.isPolicyFile(bytes))
        return PolicyFile.read(bytes)
    }

    private fun assertRefused(what: String, bytes: ByteArray) {
        assertThrows(what, PolicyFormatException::class.java) { PolicyFile.read(bytes) }
        assertFalse(what, PolicyFile.isPolicyFile(bytes))
    }

    private fun assertRefused(text: String) = assertRefused(text.take(300), text.toByteArray(Charsets.UTF_8))

    private fun assertHeaderRefused(header: String) =
        assertRefused(header, fileText(header).toByteArray(Charsets.UTF_8))

    @Test
    fun `a file of three segments with the three header members is read`() {
        val headers = listOf(
            header,
            """{"typ":"xkey-policy+jws","kid":"$kid","alg":"ES256"}""",
            " {\n\t\"kid\" : \"$kid\",\r\n \"typ\": \"xkey-policy+jws\", \"alg\" :\"ES256\" } \n",
        )
        for (h in headers) {
            val file = read(fileText(h))

            assertEquals(fileText(h), file.text)
            assertEquals("ES256", file.alg)
            assertEquals(kid, file.kid)
            assertArrayEquals(payload, file.payload)
            assertArrayEquals(signature, file.signature)
        }

        // The alg is held as read: refusing one is the part of the verifier.
        assertEquals("none", read(fileText(header.replace("ES256", "none"))).alg)
        assertEquals("", read(fileText(header.replace("ES256", ""))).alg)
        for (alg in listOf("256", "null", "true", "[\"ES256\"]", "{}")) {
            assertNull(alg, read(fileText(header.replace("\"ES256\"", alg))).alg)
        }
    }

    @Test
    fun `writing into a returned payload does not change the file`() {
        val file = read(fileText())

        file.payload.fill(0)

        assertArrayEquals(payload, file.payload)
        assertArrayEquals(PolicyFile.decodeBase64Url(file.text.split('.')[1]), file.payload)
    }

    @Test
    fun `writing into a returned signature does not change the file`() {
        val file = read(fileText())

        file.signature.fill(0)

        assertArrayEquals(signature, file.signature)
        assertArrayEquals(PolicyFile.decodeBase64Url(file.text.split('.')[2]), file.signature)
    }

    @Test
    fun `the signed bytes are the delivered characters up to the second dot`() {
        // White space in the header would be lost if it were written again.
        val spaced = header.replace(",", " , ")
        for (end in listOf("", "\n", "\r\n")) {
            val signed = read(fileText(spaced) + end).signedBytes()

            assertArrayEquals("${b64(spaced)}.${b64(payload)}".toByteArray(Charsets.US_ASCII), signed)
        }
    }

    @Test
    fun `one line break at the end is dropped and any other white space is refused`() {
        val text = fileText()
        for (end in listOf("\n", "\r\n")) {
            assertEquals(text, read(text + end).text)
        }

        for (end in listOf("\r", "\n\n", "\r\n\r\n", "\r\n\n", "\n\r\n", "\n\r", "\r\r\n", " ", "\t", " \n", "\n ")) {
            assertRefused(text + end)
        }
        for (start in listOf(" ", "\t", "\n", "\r\n", "﻿")) {
            assertRefused(start + text)
        }
        val firstDot = text.indexOf('.')
        val secondDot = text.lastIndexOf('.')
        for (space in listOf(" ", "\t", "\n", "\r\n")) {
            for (at in listOf(4, firstDot, firstDot + 1, firstDot + 4, secondDot, secondDot + 1, text.length - 4)) {
                assertRefused(text.substring(0, at) + space + text.substring(at))
            }
        }
        assertRefused("no bytes", ByteArray(0))
        assertRefused("\n")
        assertRefused("\r\n")
    }

    @Test
    fun `a segment with padding, the standard alphabet, spare bits or no characters is refused`() {
        // Each segment holds a '_' and ends in a group with spare bits, so
        // each has the other spellings of the same bytes.
        var odd = """{"alg":"ES256","kid":"??????","typ":"xkey-policy+jws"}"""
        while (odd.length % 3 != 1) odd += " "
        val segments = listOf(b64(odd), b64(ByteArray(7) { -1 }), b64(ByteArray(64) { -1 }))
        read(segments.joinToString("."))

        val alphabet = ('A'..'Z') + ('a'..'z') + ('0'..'9') + '-' + '_'
        for ((i, good) in segments.withIndex()) {
            fun assertSegmentRefused(segment: String) =
                assertRefused(segments.toMutableList().also { it[i] = segment }.joinToString("."))

            val spareBits = good.dropLast(1) + alphabet[alphabet.indexOf(good.last()) + 1]
            assertArrayEquals("the same bytes", Base64.getUrlDecoder().decode(good), Base64.getUrlDecoder().decode(spareBits))
            assertTrue("segment $i", '_' in good)

            assertSegmentRefused("$good==")
            assertSegmentRefused("$good=")
            assertSegmentRefused(good.replace('_', '/'))
            assertSegmentRefused(good.replaceFirst('_', '+'))
            assertSegmentRefused(spareBits)
            assertSegmentRefused(good + "A".repeat(3)) // one character past a full group
            assertSegmentRefused("")
        }

        // A byte outside ASCII is refused and never read as another character.
        val text = segments.joinToString(".")
        for (at in listOf(2, text.indexOf('.') + 2, text.lastIndexOf('.') + 2)) {
            for (byte in 0x80..0xFF) {
                val bytes = text.toByteArray(Charsets.US_ASCII).also { it[at] = byte.toByte() }
                assertRefused("byte $byte at $at", bytes)
            }
        }
    }

    @Test
    fun `two segments and four segments are refused`() {
        val text = fileText()
        assertRefused(b64(header))
        assertRefused(text.substringBeforeLast('.'))
        assertRefused(text.substringAfter('.'))
        assertRefused("$text.${b64(signature)}")
        assertRefused("$text.")
        assertRefused(".$text")
        assertRefused("..")
    }

    @Test
    fun `a header that is not strict JSON, repeats a name or is not an object is refused`() {
        assertHeaderRefused("alg")
        assertHeaderRefused(header.dropLast(1))
        assertHeaderRefused(header.dropLast(1) + ",}")
        assertHeaderRefused("$header x")
        assertHeaderRefused(header + header)
        assertHeaderRefused(header.replace('"', '\''))
        assertHeaderRefused("﻿$header")

        assertHeaderRefused(header.replaceFirst("{", """{"alg":"ES256","""))
        assertHeaderRefused(header.replaceFirst("{", """{"kid":"$kid","""))
        assertHeaderRefused(header.replaceFirst("{", """{"typ":"xkey-policy+jws","""))
        assertHeaderRefused(header.replaceFirst("{", """{"alg":"ES256","""))

        assertHeaderRefused("[$header]")
        assertHeaderRefused("[]")
        assertHeaderRefused("\"" + header.replace("\"", "\\\"") + "\"")
        assertHeaderRefused("null")
        assertHeaderRefused("1")

        val notUtf8 = header.toByteArray(Charsets.US_ASCII).also { it[header.indexOf(kid)] = 0xFF.toByte() }
        assertRefused("a header that is not UTF-8",
            "${b64(notUtf8)}.${b64(payload)}.${b64(signature)}".toByteArray(Charsets.US_ASCII))
    }

    @Test
    fun `a header with a missing member or any other parameter is refused`() {
        val members = mapOf("alg" to "ES256", "kid" to kid, "typ" to "xkey-policy+jws")
        fun headerOf(members: Map<String, String>) =
            members.entries.joinToString(",", "{", "}") { (name, value) -> "\"$name\":\"$value\"" }
        read(fileText(headerOf(members)))

        assertHeaderRefused("{}")
        for (name in members.keys) {
            assertHeaderRefused(headerOf(members - name))
            // Another letter case is another name.
            assertHeaderRefused(headerOf(members - name + (name.uppercase() to members.getValue(name))))
        }
        for (name in listOf("crit", "jwk", "jku", "x5c", "x5u", "b64", "cty", "example", "ALG", "")) {
            for (value in listOf("\"x\"", "null", "true", "[]", "{}")) {
                assertHeaderRefused(header.dropLast(1) + ",\"$name\":$value}")
            }
        }
    }

    @Test
    fun `a kid or typ that is not a string is refused`() {
        for (value in listOf("1", "null", "true", "[]", "{}")) {
            assertHeaderRefused(header.replace("\"$kid\"", value))
            assertHeaderRefused(header.replace("\"xkey-policy+jws\"", value))
        }
        assertHeaderRefused(header.replace("\"$kid\"", "[\"$kid\"]"))
        assertHeaderRefused(header.replace("\"xkey-policy+jws\"", "[\"xkey-policy+jws\"]"))
        assertHeaderRefused(header.replace(kid, ""))
    }

    @Test
    fun `another typ, the long form and another letter case are refused`() {
        assertEquals("xkey-policy+jws", PolicyFile.TYP)
        for (typ in listOf(
            "", "JWT", "JOSE", "jws", "xkey-policy", "xkey-policy+jwt", "xkey-policy+jws2",
            "application/xkey-policy+jws", "XKEY-POLICY+JWS", "Xkey-Policy+jws", "xkey-policy+JWS",
            " xkey-policy+jws", "xkey-policy+jws ", "xkey-policy+jws; v=1",
        )) {
            assertHeaderRefused(header.replace("xkey-policy+jws", typ))
        }
    }

    @Test
    fun `a file over 65536 bytes is refused`() {
        assertEquals(65536, PolicyFile.MAX_BYTES)
        // A segment of 'A' only is base64url in the one spelling unless its
        // length is one past a full group, so the size alone decides below.
        fun sized(size: Int, end: String = ""): String {
            val head = b64(header) + "."
            val chars = size - head.length - 1 - end.length
            val signatureChars = if ((chars - 86) % 4 == 1) 87 else 86
            val text = head + "A".repeat(chars - signatureChars) + "." + "A".repeat(signatureChars) + end
            assertEquals(size, text.length)
            assertTrue("payload segment", (chars - signatureChars) % 4 != 1)
            return text
        }

        for (end in listOf("", "\n", "\r\n")) {
            read(sized(65536, end))
            assertRefused(sized(65537, end))
        }
        // Too large by its line break alone.
        assertRefused(sized(65536) + "\n")
        assertRefused(sized(1 shl 20))
    }

    @Test
    fun `the four-member envelope is refused`() {
        val envelope = """{"payload":{"policy_serial":1},"alg":"ES256","kid":"$kid","sig":"${b64(signature)}"}"""
        PolicyEnvelope.parse(envelope.toByteArray(Charsets.UTF_8))

        assertRefused(envelope)
        assertRefused(envelope + "\n")
        assertRefused("{\"payload\":\"${b64(payload)}\",\"protected\":\"${b64(header)}\",\"signature\":\"${b64(signature)}\"}")
    }
}
