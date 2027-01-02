// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Copyright (c) 2025 Jeremy Hahn
 * Copyright (c) 2025 Automate The Things, LLC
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
package com.automatethethings.xkey.qr

import com.google.zxing.ResultMetadataType
import com.google.zxing.WriterException
import com.google.zxing.qrcode.encoder.StructuredAppendWriter
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Test

/** The decoder reads drawn camera frames: 1280x720, with rows longer than the width. */
class QrFrameDecoderTest {

    private fun decode(frame: DrawnQrFrame) = QrFrameDecoder.decode(
        frame.luma,
        DrawnQrFrame.ROW_STRIDE,
        DrawnQrFrame.WIDTH,
        DrawnQrFrame.HEIGHT
    )

    @Test
    fun `reads a plain code`() {
        val text = "otpauth://totp/Example:user@example.com?secret=JBSWY3DPEHPK3PXP"

        val result = decode(DrawnQrFrame.of(DrawnQrFrame.modulesOf(text)))

        assertEquals(text, result?.text)
    }

    @Test
    fun `reads the longest text the app can write`() {
        // Version 40 at level L holds 2953 bytes; the note that the text is UTF-8 takes
        // the place of one.
        assertReadsAtMost(2952) { "aZ9/+=-_"[it % 8] }
    }

    @Test
    fun `reads the longest number the app can write`() {
        assertReadsAtMost(7089) { '0' + it * 7 % 10 }
    }

    private fun assertReadsAtMost(longest: Int, char: (Int) -> Char) {
        val text = String(CharArray(longest, char))
        assertThrows(WriterException::class.java) { DrawnQrFrame.modulesOf(text + char(longest)) }
        val modules = DrawnQrFrame.modulesOf(text)
        assertEquals("the size of version 40", 177, modules.width)

        assertEquals(text, decode(DrawnQrFrame.of(modules, scale = 3))?.text)
    }

    @Test
    fun `reads a code turned by 90 degrees`() {
        val text = "https://example.com/turned"
        val modules = DrawnQrFrame.modulesOf(text)
        val turned = DrawnQrFrame.draw(modules.width, scale = 5) { x, y ->
            modules[y, modules.width - 1 - x].toInt() == 1
        }

        assertEquals(text, decode(turned)?.text)
    }

    @Test
    fun `reads a light code on a dark ground`() {
        val text = "https://example.com/inverted"
        val frame = DrawnQrFrame.of(DrawnQrFrame.modulesOf(text), scale = 5, lightOnDark = true)

        assertEquals(text, decode(frame)?.text)
    }

    @Test
    fun `reads characters outside ASCII`() {
        val text = "Zoë Müller, 東京, ключ, 🔑"

        assertEquals(text, decode(DrawnQrFrame.of(DrawnQrFrame.modulesOf(text)))?.text)
    }

    @Test
    fun `reads each code of a set with its position count and parity`() {
        val texts = listOf("first part, ", "p".repeat(900), "third part, ", "and the last")
        val parity = texts.joinToString("").fold(0) { sum, char -> sum xor char.code }

        texts.forEachIndexed { position, text ->
            val modules = StructuredAppendWriter.modulesOf(text, position, texts.size, parity)

            val result = decode(DrawnQrFrame.of(modules))

            assertEquals(text, result?.text)
            val metadata = result!!.resultMetadata
            val sequence = metadata[ResultMetadataType.STRUCTURED_APPEND_SEQUENCE] as Int
            assertEquals("position", position, sequence shr 4)
            assertEquals("count", texts.size, (sequence and 0xF) + 1)
            assertEquals("parity", parity, metadata[ResultMetadataType.STRUCTURED_APPEND_PARITY])
        }
    }

    @Test
    fun `a frame without a code gives null`() {
        assertNull(decode(DrawnQrFrame.empty()))
    }

    @Test
    fun `a frame with a damaged code gives null`() {
        val modules = DrawnQrFrame.modulesOf("https://example.com/damaged".repeat(4))
        val middle = modules.width / 3..modules.width * 2 / 3
        fun frame(damaged: Boolean) = DrawnQrFrame.draw(modules.width, scale = 5) { x, y ->
            (modules[x, y].toInt() == 1) != (damaged && x in middle && y in middle)
        }

        assertEquals("https://example.com/damaged".repeat(4), decode(frame(damaged = false))?.text)
        assertNull(decode(frame(damaged = true)))
    }
}
