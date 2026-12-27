/*
 * Copyright (c) 2026 Jeremy Hahn
 * Copyright (c) 2026 Automate The Things, LLC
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

import android.graphics.BitmapFactory
import android.graphics.Color
import com.google.zxing.qrcode.encoder.StructuredAppendWriter
import java.io.ByteArrayOutputStream
import java.io.File
import java.nio.ByteBuffer
import java.util.zip.CRC32
import java.util.zip.Deflater
import java.util.zip.DeflaterOutputStream

/**
 * Writes the images of the structured-append set that carries the composite-signed file of
 * the policy vector, and reads them back as camera frames.
 *
 * The set has [COUNT] codes. The file has 6484 characters, so each code holds 1621 and is of
 * version 29 (133 modules a side) at level L. Three codes would need version 34, two do not
 * fit; with four, a module gets 5 pixels when a code fills the short side of a camera frame.
 */
object PolicyQrSetImageWriter {
    const val COUNT = 4

    /** The light border the standard asks for, in modules. */
    private const val QUIET_ZONE = 4

    /** The pixels a module gets in a frame, as from a code that fills most of its height. */
    private const val FRAME_SCALE = 5

    /** The image of the code at [position] (from 0) in [dir]; the names count from 1. */
    fun image(dir: File, position: Int) = File(dir, "${position + 1}-of-$COUNT.png")

    /** Writes the set for [policyFile] into [dir], which exists. One pixel is one module. */
    fun write(policyFile: ByteArray, dir: File) {
        val text = String(policyFile, Charsets.US_ASCII)
        val parity = policyFile.fold(0) { sum, byte -> sum xor byte.toInt() }
        text.chunked((text.length + COUNT - 1) / COUNT).forEachIndexed { position, part ->
            val modules = StructuredAppendWriter.modulesOf(part, position, COUNT, parity)
            val size = modules.width + 2 * QUIET_ZONE
            val png = png(size) { x, y ->
                val column = x - QUIET_ZONE
                val row = y - QUIET_ZONE
                column in 0 until modules.width && row in 0 until modules.height && modules[column, row].toInt() == 1
            }
            image(dir, position).writeBytes(png)
        }
    }

    /**
     * A square PNG of one bit a pixel, about 3 KB for a code. The bitmap encoder of the unit
     * tests stores three bytes a pixel without compression, 20 times as much.
     */
    private fun png(size: Int, dark: (x: Int, y: Int) -> Boolean): ByteArray {
        val rowBytes = (size + 7) / 8
        val rows = ByteArray(size * (rowBytes + 1)) // Each row starts with its filter type, 0.
        for (y in 0 until size) {
            for (x in 0 until size) {
                if (dark(x, y)) continue
                val index = y * (rowBytes + 1) + 1 + x / 8
                rows[index] = (rows[index].toInt() or (0x80 shr x % 8)).toByte()
            }
        }
        val pixels = ByteArrayOutputStream()
        DeflaterOutputStream(pixels, Deflater(Deflater.BEST_COMPRESSION)).use { it.write(rows) }
        // Width, height, bit depth 1, greyscale, then the only compression, filter and no interlace.
        val header = ByteBuffer.allocate(13).putInt(size).putInt(size).put(byteArrayOf(1, 0, 0, 0, 0)).array()
        val signature = byteArrayOf(0x89.toByte(), 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A)
        return signature + chunk("IHDR", header) + chunk("IDAT", pixels.toByteArray()) + chunk("IEND", ByteArray(0))
    }

    private fun chunk(type: String, data: ByteArray): ByteArray {
        val body = type.toByteArray(Charsets.US_ASCII) + data
        val sum = CRC32().apply { update(body) }.value.toInt()
        return ByteBuffer.allocate(body.size + 8).putInt(data.size).put(body).putInt(sum).array()
    }

    /** What the scanner reads from a camera frame that shows [image]. */
    fun read(image: File): DecodedQrCode {
        val bitmap = checkNotNull(BitmapFactory.decodeFile(image.path)) { "no image: $image" }
        val frame = DrawnQrFrame.draw(bitmap.width, FRAME_SCALE) { x, y -> bitmap.getPixel(x, y) == Color.BLACK }
        val result = QrFrameDecoder.decode(
            frame.luma, DrawnQrFrame.ROW_STRIDE, DrawnQrFrame.WIDTH, DrawnQrFrame.HEIGHT
        )
        return DecodedQrCode.of(checkNotNull(result) { "no code in $image" })
    }
}
