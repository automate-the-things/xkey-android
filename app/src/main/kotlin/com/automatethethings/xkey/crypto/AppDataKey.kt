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
package com.automatethethings.xkey.crypto

import java.security.SecureRandom
import javax.crypto.SecretKey
import javax.crypto.spec.SecretKeySpec

/**
 * The app data key: 256 AES bits held only in this process's memory while the
 * app is unsealed. [AppSealKeyring] keeps it wrapped at rest; [wipe] overwrites
 * the bytes when the app seals.
 */
class AppDataKey private constructor(private val bytes: ByteArray) {

    companion object {
        /** The key's size in bytes. */
        const val SIZE_BYTES = 32

        /** A new random key. */
        fun generate(random: SecureRandom = SecureRandom()): AppDataKey =
            AppDataKey(ByteArray(SIZE_BYTES).also(random::nextBytes))

        /** Takes [bytes] as the key and zeroes the caller's array. */
        internal fun adopt(bytes: ByteArray): AppDataKey {
            require(bytes.size == SIZE_BYTES) { "An app data key is $SIZE_BYTES bytes, got ${bytes.size}" }
            val key = AppDataKey(bytes.copyOf())
            bytes.fill(0)
            return key
        }
    }

    @Volatile
    private var wiped = false

    /** True once [wipe] ran. */
    fun isWiped(): Boolean = wiped

    /**
     * The key as an AES [SecretKey] for one operation.
     *
     * @throws IllegalStateException once wiped.
     */
    @Synchronized
    fun secretKey(): SecretKey {
        check(!wiped) { "The app data key was wiped" }
        return SecretKeySpec(bytes, "AES")
    }

    /** A copy of the key bytes, for wrapping; all zero once wiped. */
    @Synchronized
    internal fun copyBytes(): ByteArray = bytes.copyOf()

    /** Overwrites the key bytes with zeros. */
    @Synchronized
    fun wipe() {
        bytes.fill(0)
        wiped = true
    }
}
