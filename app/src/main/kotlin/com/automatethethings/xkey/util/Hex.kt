// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Copyright (c) 2026 Jeremy Hahn
 * Copyright (c) 2026 Automate The Things, LLC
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
package com.automatethethings.xkey.util

private const val LOWER_DIGITS = "0123456789abcdef"
private const val UPPER_DIGITS = "0123456789ABCDEF"

/** These bytes as lower-case hex, two digits for each byte, the same on every phone language. */
fun ByteArray.toLowerHex(): String = toHex(LOWER_DIGITS, "")

/** These bytes as upper-case hex, two digits for each byte, with [separator] between the bytes. */
fun ByteArray.toUpperHex(separator: String = ""): String = toHex(UPPER_DIGITS, separator)

private fun ByteArray.toHex(digits: String, separator: String): String {
    val text = StringBuilder(size * (2 + separator.length))
    forEachIndexed { index, byte ->
        if (index > 0) text.append(separator)
        val value = byte.toInt() and 0xFF
        text.append(digits[value shr 4]).append(digits[value and 0x0F])
    }
    return text.toString()
}
