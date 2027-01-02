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
package com.google.zxing.qrcode.encoder

import com.google.zxing.common.BitArray
import com.google.zxing.qrcode.decoder.ErrorCorrectionLevel
import com.google.zxing.qrcode.decoder.Mode
import com.google.zxing.qrcode.decoder.Version

/**
 * Writes one code of a structured-append set, for tests. ZXing reads such codes but has
 * no setting to write them, so this puts the header of the set before the data and leaves
 * the rest to ZXing. It is in ZXing's package because those functions are package-private.
 */
object StructuredAppendWriter {

    private val level = ErrorCorrectionLevel.L

    /** The code at [position] (from 0) of a set of [count], with the ASCII text [text]. */
    fun modulesOf(text: String, position: Int, count: Int, parity: Int): ByteMatrix {
        require(count in 2..16 && position in 0 until count && parity in 0..0xFF)
        require(text.all { it.code < 0x80 })

        val (version, bits) = (1..40).asSequence()
            .map { Version.getVersionForNumber(it) }
            .map { it to bitsFor(it, text, position, count, parity) }
            .first { (version, bits) -> Encoder.willFit(bits.size, version, level) }

        val blocks = version.getECBlocksForLevel(level)
        val dataBytes = version.totalCodewords - blocks.totalECCodewords
        Encoder.terminateBits(dataBytes, bits)
        val codewords = Encoder.interleaveWithECBytes(
            bits,
            version.totalCodewords,
            dataBytes,
            blocks.numBlocks
        )
        return ByteMatrix(version.dimensionForVersion, version.dimensionForVersion).also {
            MatrixUtil.buildMatrix(codewords, level, version, 0, it)
        }
    }

    private fun bitsFor(
        version: Version,
        text: String,
        position: Int,
        count: Int,
        parity: Int
    ) = BitArray().apply {
        appendBits(Mode.STRUCTURED_APPEND.bits, 4)
        appendBits(position, 4)
        appendBits(count - 1, 4)
        appendBits(parity, 8)
        Encoder.appendModeInfo(Mode.BYTE, this)
        appendBits(text.length, Mode.BYTE.getCharacterCountBits(version))
        Encoder.append8BitBytes(text, this, Charsets.US_ASCII)
    }
}
