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

import com.google.zxing.BinaryBitmap
import com.google.zxing.DecodeHintType
import com.google.zxing.LuminanceSource
import com.google.zxing.PlanarYUVLuminanceSource
import com.google.zxing.ReaderException
import com.google.zxing.Result
import com.google.zxing.common.HybridBinarizer
import com.google.zxing.qrcode.QRCodeReader

/**
 * Finds the QR code in the brightness (Y) plane of a camera frame. A code is found at
 * any rotation, so the rotation of the frame is not needed. The result carries the
 * position, the count and the parity of a code that is one of a structured-append set.
 */
object QrFrameDecoder {

    // No CHARACTER_SET: it would override the guess for codes that other apps write.
    private val hints = mapOf(DecodeHintType.TRY_HARDER to true)

    /**
     * Returns the code in the frame, or null when it has none that can be read. Each row
     * of [luma] is [rowStride] bytes long, of which the first [width] are the image: the
     * camera may pad its rows.
     */
    fun decode(luma: ByteArray, rowStride: Int, width: Int, height: Int): Result? {
        val source = PlanarYUVLuminanceSource(luma, rowStride, height, 0, 0, width, height, false)
        // The second try reads a light code on a dark ground.
        return read(source) ?: read(source.invert())
    }

    private fun read(source: LuminanceSource): Result? =
        try {
            QRCodeReader().decode(BinaryBitmap(HybridBinarizer(source)), hints)
        } catch (_: ReaderException) {
            null
        }
}
