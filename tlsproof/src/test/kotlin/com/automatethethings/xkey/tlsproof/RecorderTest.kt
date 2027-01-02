// SPDX-License-Identifier: AGPL-3.0-only
package com.automatethethings.xkey.tlsproof

import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

class RecorderTest {
    @get:Rule val folder = TemporaryFolder()

    private fun value(byte: Int) = listOf(Exported("a", false, 1, byteArrayOf(byte.toByte()), null))

    private fun lines(limitMillis: Long = 20_000, use: (Recorder) -> Unit): List<String> {
        val file: File = folder.newFile()
        ResultFile(file).use { use(Recorder(it, "s", "a", limitMillis)) }
        return file.readLines()
    }

    @Test
    fun `a failed run is a line with its error and its values, and the next one runs`() {
        val lines = lines { out ->
            out.repeats(mapOf("role" to "TLS server"), 4, {}) { _, repeat, found ->
                found["protocol"] = "TLSv1.3"
                if (repeat == 1) error("broken")
                if (repeat == 3) throw NoSuchMethodError("missing")
                value(repeat)
            }
            assertEquals(2, out.passed)
            assertEquals(2, out.failed)
        }
        assertEquals(4, lines.size)
        assertTrue(lines.all { "\"protocol\":\"TLSv1.3\"" in it && "\"role\":\"TLS server\"" in it })
        assertTrue("\"result\":\"ok\",\"error\":\"none\"" in lines[0])
        assertTrue("\"cold\":true" in lines[0] && "\"cold\":false" in lines[2])
        assertTrue("\"exporter_differs_from_first\":\"not applicable\"" in lines[0])
        assertTrue("\"result\":\"failed\",\"error\":\"IllegalStateException: broken\"" in lines[1])
        assertTrue("\"exporter_differs_from_first\":\"not read\"" in lines[1])
        assertTrue("\"exporter_differs_from_first\":true" in lines[2])
        assertTrue("NoSuchMethodError: missing" in lines[3])
    }

    @Test
    fun `equal values of two connections are recorded as not different`() {
        val lines = lines { out -> out.repeats(emptyMap(), 2, {}) { _, _, _ -> value(1) } }
        assertTrue("\"exporter_differs_from_first\":false" in lines[1])
    }

    @Test
    fun `two hung runs in a row stop a setting and the rest is counted`() {
        val lines = lines(limitMillis = 50) { out ->
            out.repeats(mapOf("role" to "TLS client"), 5, {}) { _, _, _ -> Thread.sleep(60_000); value(1) }
        }
        assertEquals(3, lines.size)
        assertTrue("TimeoutException" in lines[1])
        assertTrue("\"record\":\"stopped\"" in lines[2] && "\"runs_left_out\":3" in lines[2])
        assertTrue("\"role\":\"TLS client\"" in lines[2])
    }

    @Test
    fun `without a peer the part ends`() {
        lines { out ->
            assertThrows(IllegalStateException::class.java) {
                out.repeats(emptyMap(), 2, { error("no peer") }) { _: Unit, _, _ -> value(1) }
            }
        }
    }

    @Test
    fun `a line that is no run names a value that was not read`() {
        val line = lines { it.other("start", mapOf("x" to null)) }.single()
        assertEquals("{\"record\":\"start\",\"session\":\"s\",\"part\":\"a\",\"x\":\"not read\"}", line)
    }
}
