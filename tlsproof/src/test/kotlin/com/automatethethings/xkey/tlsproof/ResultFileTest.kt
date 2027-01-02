// SPDX-License-Identifier: AGPL-3.0-only
package com.automatethethings.xkey.tlsproof

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

class ResultFileTest {

    @get:Rule
    val folder = TemporaryFolder()

    @Test
    fun `a run has every field the plan lists`() {
        val planned = listOf(
            "transport", "role", "peer", "protocol", "cipher_suite", "group_server_hello", "group_peer",
            "key_curve", "key_digests", "key_location", "certificate_form", "certificate_bytes",
            "connect_to_finished_ms", "bytes_out", "bytes_in", "messages_out", "messages_in", "mtu",
            "resumed", "exporters", "error",
        )
        assertTrue(ResultFile.RUN_FIELDS.containsAll(planned))
        val line = ResultFile.run(emptyMap())
        for (field in ResultFile.RUN_FIELDS) assertTrue(field, line.contains("\"$field\":"))
    }

    @Test
    fun `what was not read says so and is never false or empty`() {
        val line = ResultFile.run(mapOf("resumed" to null, "messages_in" to 0, "peer" to "engine"))
        assertTrue(line.contains("\"resumed\":\"not read\""))
        assertTrue(line.contains("\"group_server_hello\":\"not read\""))
        assertTrue(line.contains("\"messages_in\":0"))
        assertTrue(line.contains("\"peer\":\"engine\""))
        assertFalse(line.contains("null"))
    }

    @Test
    fun `an unknown field is refused, not dropped`() {
        assertThrows(IllegalArgumentException::class.java) { ResultFile.run(mapOf("gruop" to "x25519")) }
    }

    @Test
    fun `one line of JSON per object, escaped`() {
        val text = "a \"b\" \\ c\nd\r\te\u0001\u2028é"
        val line = ResultFile.json(mapOf("k\"" to text, "list" to listOf(1, true, "x"), "sub" to mapOf("n" to 1.5)))
        assertEquals(
            "{\"k\\\"\":\"a \\\"b\\\" \\\\ c\\nd\\r\\te\\u0001\\u2028é\",\"list\":[1,true,\"x\"],\"sub\":{\"n\":1.5}}",
            line
        )
        assertThrows(IllegalArgumentException::class.java) { ResultFile.json(mapOf("k" to Double.NaN)) }
        assertThrows(IllegalArgumentException::class.java) { ResultFile.json(mapOf("k" to Any())) }
    }

    @Test
    fun `a failed run keeps its error text with the causes`() {
        val error = IllegalStateException("handshake", RuntimeException("Keystore: incompatible digest (-12)"))
        val line = ResultFile.run(mapOf("result" to "failed", "error" to ResultFile.errorText(error)))
        assertTrue(line.contains("IllegalStateException: handshake"))
        assertTrue(line.contains("RuntimeException: Keystore: incompatible digest (-12)"))
    }

    @Test
    fun `an error whose cause is itself ends`() {
        val first = RuntimeException("one")
        first.initCause(RuntimeException("two", first))
        assertTrue(ResultFile.errorText(first).length < 200)
    }

    @Test
    fun `no address, account or serial number is written, also not in an error text`() {
        val secrets = listOf("00:11:22:AA:bb:CC", "00-11-22-AA-BB-CC", "XX:XX:XX:XX:12:34", "some.one@example.com")
        for (secret in secrets) {
            val error = ResultFile.errorText(RuntimeException("device $secret is gone"))
            val line = ResultFile.run(mapOf("error" to error, "exporters" to listOf(mapOf("label" to secret))))
            assertFalse(line, line.contains(secret))
            assertTrue(line, line.contains("device [removed] is gone"))
        }
        for (text in listOf("serial number: R58M123ABC", "Serial=R58M123ABC", "serialno R58M123ABC")) {
            assertFalse(ResultFile.json(mapOf("error" to text)).contains("R58M123ABC"))
        }
        // Times, groups and class names are not addresses.
        val plain = "at 12:34:56 javax.net.ssl.SSLException: ssl=0xb4000071: Failure"
        assertEquals("{\"e\":\"$plain\"}", ResultFile.json(mapOf("e" to plain)))
    }

    @Test
    fun `the file name holds model and API level only`() {
        assertEquals("tlsproof-Pixel_8_Pro-api35.jsonl", ResultFile.name("Pixel 8 Pro", 35))
        assertEquals("tlsproof-a_.._b-api31.jsonl", ResultFile.name("a/../b", 31))
        assertEquals("tlsproof-unknown-api31.jsonl", ResultFile.name("", 31))
    }

    @Test
    fun `lines are appended`() {
        val file = folder.root.resolve("r.jsonl")
        ResultFile(file).use { it.append(ResultFile.json(mapOf("a" to 1))) }
        ResultFile(file).use { it.append(ResultFile.json(mapOf("b" to 2))) }
        assertEquals("{\"a\":1}\n{\"b\":2}\n", file.readText())
        ResultFile(file).use { out ->
            assertThrows(IllegalArgumentException::class.java) { out.append("{\n}") }
        }
    }
}
