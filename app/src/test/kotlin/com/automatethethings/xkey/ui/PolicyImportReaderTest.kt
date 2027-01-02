// SPDX-License-Identifier: AGPL-3.0-only
package com.automatethethings.xkey.ui

import android.app.Application
import android.net.Uri
import androidx.test.core.app.ApplicationProvider
import com.automatethethings.xkey.enterprise.PolicyIntake
import java.io.ByteArrayInputStream
import java.io.IOException
import java.io.InputStream
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36], application = Application::class)
class PolicyImportReaderTest {

    private val limit = PolicyIntake.MAX_ENVELOPE_BYTES

    /** An endless stream that counts the bytes it hands out. */
    private class CountingStream : InputStream() {
        var served = 0L
        var closed = false

        override fun read(): Int {
            served++
            return 'a'.code
        }

        override fun read(b: ByteArray, off: Int, len: Int): Int {
            b.fill('a'.code.toByte(), off, off + len)
            served += len
            return len
        }

        override fun close() {
            closed = true
        }
    }

    @Test
    fun `a stream over the limit is too large after reading at most one byte past it`() {
        val stream = CountingStream()
        assertEquals(PolicyImportReader.ReadResult.TooLarge, PolicyImportReader.readFrom({ stream }, limit))
        assertTrue("served ${stream.served}", stream.served <= limit + 1L)
        assertTrue(stream.closed)
    }

    @Test
    fun `a stream of exactly the limit is read whole`() {
        val bytes = ByteArray(limit) { 'b'.code.toByte() }
        val read = PolicyImportReader.readFrom({ ByteArrayInputStream(bytes) }, limit)
        assertArrayEquals(bytes, (read as PolicyImportReader.ReadResult.Bytes).bytes)
    }

    @Test
    fun `a missing stream or a failed read is unreadable`() {
        assertEquals(PolicyImportReader.ReadResult.Unreadable, PolicyImportReader.readFrom({ null }, limit))
        assertEquals(PolicyImportReader.ReadResult.Unreadable, PolicyImportReader.readFrom({ throw IOException("gone") }, limit))
        assertEquals(PolicyImportReader.ReadResult.Unreadable, PolicyImportReader.readFrom({ throw SecurityException("denied") }, limit))
    }

    @Test
    fun `shared text is read as UTF-8 within the limit`() {
        val read = PolicyImportReader.fromText("{\"payload\":\"é\"}", limit)
        assertArrayEquals("{\"payload\":\"é\"}".toByteArray(Charsets.UTF_8), (read as PolicyImportReader.ReadResult.Bytes).bytes)
        assertEquals(PolicyImportReader.ReadResult.TooLarge, PolicyImportReader.fromText("x".repeat(limit + 1), limit))
    }

    @Test
    fun `a content uri is read through the resolver`() {
        val context = ApplicationProvider.getApplicationContext<Application>()
        val uri = Uri.parse("content://org.example.files/policy.json")
        shadowOf(context.contentResolver).registerInputStream(uri, ByteArrayInputStream("{}".toByteArray()))
        val read = PolicyImportReader.read(context.contentResolver, uri, limit)
        assertArrayEquals("{}".toByteArray(), (read as PolicyImportReader.ReadResult.Bytes).bytes)
    }
}
