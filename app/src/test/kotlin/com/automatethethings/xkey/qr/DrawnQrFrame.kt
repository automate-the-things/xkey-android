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

import com.google.zxing.EncodeHintType
import com.google.zxing.qrcode.decoder.ErrorCorrectionLevel
import com.google.zxing.qrcode.encoder.ByteMatrix
import com.google.zxing.qrcode.encoder.Encoder

/**
 * The brightness plane of a camera frame with one QR code drawn in its middle. The rows
 * are longer than the image is wide, and the bytes past the image are stripes, so a
 * reader that takes the row length for the width does not find the code.
 */
class DrawnQrFrame private constructor(val luma: ByteArray) {

    companion object {
        const val WIDTH = 1280
        const val HEIGHT = 720
        const val ROW_STRIDE = 1344

        private const val DARK: Byte = 16
        private const val LIGHT: Byte = 235.toByte()

        /** The modules of [text], written with the settings of the app's own codes. */
        fun modulesOf(text: String): ByteMatrix =
            Encoder.encode(
                text,
                ErrorCorrectionLevel.L,
                mapOf(EncodeHintType.CHARACTER_SET to "UTF-8")
            ).matrix

        fun empty(): DrawnQrFrame = draw(size = 0, scale = 1) { _, _ -> false }

        fun of(modules: ByteMatrix, scale: Int = 3, lightOnDark: Boolean = false): DrawnQrFrame =
            draw(modules.width, scale, lightOnDark) { x, y -> modules[x, y].toInt() == 1 }

        /** Draws [size] by [size] modules, [scale] pixels each; [dark] says which are set. */
        fun draw(
            size: Int,
            scale: Int = 3,
            lightOnDark: Boolean = false,
            dark: (x: Int, y: Int) -> Boolean
        ): DrawnQrFrame {
            val left = (WIDTH - size * scale) / 2
            val top = (HEIGHT - size * scale) / 2
            val luma = ByteArray(ROW_STRIDE * HEIGHT) { i ->
                val column = i % ROW_STRIDE
                val x = Math.floorDiv(column - left, scale)
                val y = Math.floorDiv(i / ROW_STRIDE - top, scale)
                when {
                    column >= WIDTH -> if (column / 2 % 2 == 0) DARK else LIGHT
                    x in 0 until size && y in 0 until size && dark(x, y) != lightOnDark -> DARK
                    x in 0 until size && y in 0 until size -> LIGHT
                    else -> if (lightOnDark) DARK else LIGHT
                }
            }
            return DrawnQrFrame(luma)
        }
    }
}
