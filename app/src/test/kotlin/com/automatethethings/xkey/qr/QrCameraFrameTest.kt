/*
 * Copyright (c) 2025 Jeremy Hahn
 * Copyright (c) 2025 Automate The Things, LLC
 *
 * This file is part of xKey.
 *
 * xKey is dual-licensed:
 *
 * 1. GNU Affero General Public License v3.0 (AGPL-3.0)
 *    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
 *
 * 2. Commercial License
 *    Contact licensing@automatethethings.com for commercial licensing options.
 */
package com.automatethethings.xkey.qr

import androidx.camera.core.ImageProxy
import com.automatethethings.xkey.testing.ReleaseMocks
import com.google.zxing.qrcode.encoder.StructuredAppendWriter
import io.mockk.every
import io.mockk.mockk
import io.mockk.verify
import java.nio.ByteBuffer
import java.util.concurrent.Executor
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test

/** A camera frame calls back once, on the given executor only, and is closed once. */
class QrCameraFrameTest {
    @get:Rule
    val releaseMocks = ReleaseMocks()

    /** Stands in for the main thread: what is posted runs when the test runs it. */
    private class QueueExecutor : Executor {
        val queue = ArrayDeque<Runnable>()

        override fun execute(command: Runnable) {
            queue += command
        }

        fun runAll() {
            while (queue.isNotEmpty()) queue.removeFirst().run()
        }
    }

    private val mainThread = QueueExecutor()
    private val delivered = mutableListOf<String>()

    /** The Y plane of [frame], its last row without the padding, as cameras deliver it. */
    private fun proxyOf(frame: DrawnQrFrame): ImageProxy {
        val padding = DrawnQrFrame.ROW_STRIDE - DrawnQrFrame.WIDTH
        val plane = mockk<ImageProxy.PlaneProxy>()
        every { plane.rowStride } returns DrawnQrFrame.ROW_STRIDE
        every { plane.buffer } returns ByteBuffer.wrap(frame.luma, 0, frame.luma.size - padding)
        return proxyWith { arrayOf(plane) }
    }

    private fun proxyWith(planes: () -> Array<ImageProxy.PlaneProxy>): ImageProxy {
        val proxy = mockk<ImageProxy>()
        every { proxy.width } returns DrawnQrFrame.WIDTH
        every { proxy.height } returns DrawnQrFrame.HEIGHT
        every { proxy.planes } answers { planes() }
        every { proxy.close() } returns Unit
        return proxy
    }

    private fun decode(proxy: ImageProxy) = QrCameraFrame(proxy, mainThread).decode(
        onBarcodes = { delivered += "codes $it" },
        onFailure = { delivered += "failure" }
    )

    private fun assertDelivers(expected: String, proxy: ImageProxy) {
        decode(proxy)

        verify(exactly = 1) { proxy.close() }
        assertTrue("nothing arrives before the executor runs", delivered.isEmpty())

        mainThread.runAll()

        assertEquals(listOf(expected), delivered)
        verify(exactly = 1) { proxy.close() }
    }

    @Test
    fun `a found code is delivered on the executor and the frame closed`() {
        val text = "https://example.com/camera"

        assertDelivers("codes ${listOf(DecodedQrCode(text))}", proxyOf(DrawnQrFrame.of(DrawnQrFrame.modulesOf(text))))
    }

    @Test
    fun `a code of a set is delivered with its position count and parity`() {
        val places = listOf(
            DecodedQrCode.PlaceInSet(position = 0, count = 2, parity = 0),
            DecodedQrCode.PlaceInSet(position = 2, count = 5, parity = 0x5A),
            DecodedQrCode.PlaceInSet(position = 15, count = 16, parity = 0xFF)
        )
        places.forEach { place ->
            val modules = StructuredAppendWriter.modulesOf("a part", place.position, place.count, place.parity)

            assertDelivers("codes ${listOf(DecodedQrCode("a part", place))}", proxyOf(DrawnQrFrame.of(modules)))
            delivered.clear()
        }
    }

    @Test
    fun `no code delivers an empty list on the executor and the frame is closed`() {
        assertDelivers("codes []", proxyOf(DrawnQrFrame.empty()))
    }

    @Test
    fun `an error is delivered as a failure on the executor and the frame closed`() {
        assertDelivers("failure", proxyWith { throw IllegalStateException("closed image") })
    }

    @Test
    fun `a frame that is not decoded is closed and delivers nothing`() {
        val proxy = proxyOf(DrawnQrFrame.empty())

        QrCameraFrame(proxy, mainThread).close()

        verify(exactly = 1) { proxy.close() }
        assertTrue(mainThread.queue.isEmpty())
    }
}
