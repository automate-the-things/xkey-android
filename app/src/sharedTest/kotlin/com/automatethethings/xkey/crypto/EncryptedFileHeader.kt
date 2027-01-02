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

package com.automatethethings.xkey.crypto

/**
 * The public key, as DER, of the one-time key an `.xkeyenc` [file] was encrypted
 * with. The header holds a version byte, the length in two bytes, high byte first,
 * and the key.
 */
internal fun oneTimePublicKeyOf(file: ByteArray): ByteArray {
    require(file.size > HEADER_SIZE && file[0] == 0x01.toByte()) { "not an .xkeyenc file of version 1" }
    val length = ((file[1].toInt() and 0xFF) shl 8) or (file[2].toInt() and 0xFF)
    require(length > 0 && file.size >= HEADER_SIZE + length) { "the header is cut off" }
    return file.copyOfRange(HEADER_SIZE, HEADER_SIZE + length)
}

/** The version byte and the two bytes of the length. */
private const val HEADER_SIZE = 3
