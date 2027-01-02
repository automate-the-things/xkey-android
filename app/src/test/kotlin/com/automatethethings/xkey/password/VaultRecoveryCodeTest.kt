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
package com.automatethethings.xkey.password

import java.security.SecureRandom
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/** Unit tests for [VaultRecoveryCode]: its size, alphabet, grouping and normal form. */
class VaultRecoveryCodeTest {

    /** Hands out [bytes] and keeps the array it filled. */
    private class FixedRandom(private val bytes: ByteArray) : SecureRandom() {
        var filled: ByteArray? = null

        override fun nextBytes(out: ByteArray) {
            assertEquals(bytes.size, out.size)
            bytes.copyInto(out)
            filled = out
        }
    }

    private fun normalized(code: String) = String(VaultRecoveryCode.normalize(code.toCharArray()), Charsets.UTF_8)

    @Test
    fun `a code is 160 random bits in eight groups of four`() {
        val code = String(VaultRecoveryCode.generate())

        assertTrue("[A-Z2-7]{4}(-[A-Z2-7]{4}){7}".toRegex().matches(code))
        assertEquals(160, VaultRecoveryCode.CODE_BYTES * 8)
        assertEquals(160, code.count { it != '-' } * 5)
        assertNotEquals(code, String(VaultRecoveryCode.generate()))
    }

    @Test
    fun `the code is the unpadded base32 of the random bytes, which are zeroed`() {
        // RFC 4648 section 10: "fooba" is MZXW6YTB.
        val random = FixedRandom("foobafoobafoobafooba".toByteArray(Charsets.US_ASCII))

        assertEquals("MZXW-6YTB-MZXW-6YTB-MZXW-6YTB-MZXW-6YTB", String(VaultRecoveryCode.generate(random)))
        assertArrayEquals(ByteArray(VaultRecoveryCode.CODE_BYTES), random.filled)
    }

    @Test
    fun `every bit of the random bytes reaches the code`() {
        assertEquals(
            "AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AAAB",
            String(VaultRecoveryCode.generate(FixedRandom(ByteArray(20).also { it[19] = 1 })))
        )
        assertEquals(
            "QAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA",
            String(VaultRecoveryCode.generate(FixedRandom(ByteArray(20).also { it[0] = 0x80.toByte() })))
        )
        assertEquals(
            "7777-7777-7777-7777-7777-7777-7777-7777",
            String(VaultRecoveryCode.generate(FixedRandom(ByteArray(20) { -1 })))
        )
    }

    @Test
    fun `normalize ignores case, spaces and dashes`() {
        val secret = "MZXW6YTBMZXW6YTBMZXW6YTBMZXW6YTB"

        assertEquals(secret, normalized("MZXW-6YTB-MZXW-6YTB-MZXW-6YTB-MZXW-6YTB"))
        assertEquals(secret, normalized("mzxw-6ytb-mzxw-6ytb-mzxw-6ytb-mzxw-6ytb"))
        assertEquals(secret, normalized(" mzxw 6YTB--mzxw6ytb MZXW-6ytb - mzxw6ytb "))
        assertEquals(secret, normalized(secret))
        assertEquals("", normalized(" - "))
    }

    @Test
    fun `normalize ignores nothing else`() {
        assertEquals("MZXW\t6YTB\n", normalized("mzxw\t6ytb\n"))
        assertEquals("MZXW_6YTB=", normalized("mzxw_6ytb="))
        assertEquals("01–é".uppercase(), normalized("01–é"))
    }

    @Test
    fun `only 32 digits of the base32 alphabet are well formed`() {
        fun wellFormed(secret: String) = VaultRecoveryCode.isWellFormed(secret.toByteArray())

        assertEquals(32, VaultRecoveryCode.CODE_DIGITS)
        assertTrue(VaultRecoveryCode.isWellFormed(VaultRecoveryCode.normalize(VaultRecoveryCode.generate())))
        assertTrue(wellFormed("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"))
        val digits = "A".repeat(31)
        for (bad in listOf("", digits, digits + "AA")) assertFalse(bad, wellFormed(bad))
        // The neighbours of both ranges, lower case, and bytes outside ASCII.
        for (c in "1890@[az=-") assertFalse("$c", wellFormed(digits + c))
        assertFalse(wellFormed("A".repeat(30) + "é"))
    }

    @Test
    fun `normalize leaves the typed code to its caller`() {
        val typed = "mzxw-6ytb".toCharArray()

        VaultRecoveryCode.normalize(typed)

        assertEquals("mzxw-6ytb", String(typed))
    }
}
