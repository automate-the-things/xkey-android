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

import com.automatethethings.xkey.remote.RemoteOathClient
import java.nio.CharBuffer
import java.security.SecureRandom

/**
 * A desktop vault's recovery code, as go-xkms makes and reads it: 20 random
 * bytes in unpadded standard base32, shown in groups of four joined with "-".
 *
 * The code is a secret in both forms, so neither is a String here: the caller
 * zeroes the array [generate] returns once it is shown, and the one
 * [normalize] returns once the factor's key is derived from it.
 */
object VaultRecoveryCode {

    /** Random bytes in a code: 160 bits. */
    const val CODE_BYTES = 20

    /** Base32 digits in a code, five bits each: the length of its normal form. */
    const val CODE_DIGITS = CODE_BYTES * 8 / 5

    private const val GROUP_SIZE = 4
    private const val SEPARATOR = '-'

    /** A new code in its display form. */
    fun generate(random: SecureRandom = SecureRandom()): CharArray {
        val raw = ByteArray(CODE_BYTES)
        var digits = CharArray(0)
        try {
            random.nextBytes(raw)
            digits = RemoteOathClient.base32Chars(raw)
            // One separator after every full group but the last.
            return CharArray(digits.size + (digits.size - 1) / GROUP_SIZE) { i ->
                if (i % (GROUP_SIZE + 1) == GROUP_SIZE) SEPARATOR else digits[i - i / (GROUP_SIZE + 1)]
            }
        } finally {
            raw.fill(0)
            digits.fill('\u0000')
        }
    }

    /**
     * The secret a typed [code] stands for: its upper-cased text without "-"
     * and " ", in UTF-8. Nothing else is dropped or corrected, so any other
     * difference makes another secret. [code] stays the caller's to zero.
     */
    fun normalize(code: CharArray): ByteArray {
        val kept = CharArray(code.size)
        var size = 0
        for (c in code) {
            if (c != SEPARATOR && c != ' ') kept[size++] = c.uppercaseChar()
        }
        val encoded = Charsets.UTF_8.encode(CharBuffer.wrap(kept, 0, size))
        try {
            return ByteArray(encoded.remaining()).also { encoded.get(it) }
        } finally {
            kept.fill('\u0000')
            encoded.array().fill(0)
        }
    }

    /**
     * Whether [secret], what [normalize] returned, can be a code at all:
     * [CODE_DIGITS] digits of the base32 alphabet, A to Z and 2 to 7.
     */
    fun isWellFormed(secret: ByteArray): Boolean =
        secret.size == CODE_DIGITS && secret.all { it in LETTERS || it in NUMERALS }

    private val LETTERS = 'A'.code.toByte()..'Z'.code.toByte()
    private val NUMERALS = '2'.code.toByte()..'7'.code.toByte()
}
