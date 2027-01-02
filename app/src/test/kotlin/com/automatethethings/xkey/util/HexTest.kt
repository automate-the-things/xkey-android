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

import org.junit.Assert.assertEquals
import org.junit.Test
import java.util.Locale

class HexTest {

    /** A zero byte, one below 0x10, 0x7f, and bytes above it. */
    private val bytes = byteArrayOf(0x00, 0x0a, 0x10, 0x7f, 0x80.toByte(), 0xab.toByte(), 0xff.toByte())

    @Test
    fun `an empty array is an empty text`() {
        assertEquals("", ByteArray(0).toLowerHex())
        assertEquals("", ByteArray(0).toUpperHex())
        assertEquals("", ByteArray(0).toUpperHex(":"))
    }

    @Test
    fun `lower case writes two digits for each byte`() {
        assertEquals("000a107f80abff", bytes.toLowerHex())
    }

    @Test
    fun `upper case writes two digits for each byte`() {
        assertEquals("000A107F80ABFF", bytes.toUpperHex())
    }

    @Test
    fun `a separator stands only between bytes`() {
        assertEquals("00:0A:10:7F:80:AB:FF", bytes.toUpperHex(":"))
        assertEquals("0A", byteArrayOf(0x0a).toUpperHex(":"))
    }

    @Test
    fun `every byte value reads back as itself`() {
        val all = ByteArray(256) { it.toByte() }
        assertEquals((0..255).toList(), all.toLowerHex().chunked(2).map { it.toInt(16) })
        assertEquals((0..255).toList(), all.toUpperHex(" ").split(" ").map { it.toInt(16) })
        assertEquals(all.toLowerHex().uppercase(Locale.ROOT), all.toUpperHex())
    }

    @Test
    fun `the language of the phone does not change the digits`() {
        val before = Locale.getDefault()
        try {
            Locale.setDefault(Locale.forLanguageTag("ar-EG-u-nu-arab"))
            assertEquals("000a107f80abff", bytes.toLowerHex())
            assertEquals("00:0A:10:7F:80:AB:FF", bytes.toUpperHex(":"))
        } finally {
            Locale.setDefault(before)
        }
    }
}
