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

class Sha256Test {

    @Test
    fun `an empty array has the published digest`() {
        assertEquals(
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            sha256(ByteArray(0)).toLowerHex()
        )
    }

    @Test
    fun `abc has the published digest`() {
        assertEquals(
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            sha256("abc".toByteArray(Charsets.US_ASCII)).toLowerHex()
        )
    }

    @Test
    fun `bytes below 0x10 and above 0x7f are hashed as they are`() {
        assertEquals(
            "ffe35b4fa5c7b0f56cd1655225abb697077c5a2da853f2664bcb566c14be0fe8",
            sha256(byteArrayOf(0x00, 0x0a, 0x80.toByte(), 0xff.toByte())).toLowerHex()
        )
    }
}
