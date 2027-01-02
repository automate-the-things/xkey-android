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
package com.automatethethings.xkey.pin

import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Assert.assertEquals
import org.junit.Test
import org.junit.runner.RunWith

/**
 * [ApprovedPbkdf2] with the PBKDF2 of the Android version the test runs on.
 * The unit suite checks the same values with the host JVM's.
 */
@RunWith(AndroidJUnit4::class)
class ApprovedPbkdf2InstrumentedTest {

    /** RFC 7914, section 11. */
    @Test
    fun androidsOwnPbkdf2MatchesTheRfc7914Vectors() {
        assertEquals(
            "55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc" +
                "49ca9cccf179b645991664b39d77ef317c71b845b1e30bd509112041d3a19783",
            hex(ApprovedPbkdf2.derive("passwd".toByteArray(), "salt".toByteArray(), 1, 64, "test"))
        )
        assertEquals(
            "4ddcd8f60b98be21830cee5ef22701f9641a4418d04c0414aeff08876b34ab56" +
                "a1d425a1225833549adb841b51c9b3176a272bdebba1d078478f62b397f33c8d",
            hex(ApprovedPbkdf2.derive("Password".toByteArray(), "NaCl".toByteArray(), 80000, 64, "test"))
        )
    }

    /**
     * go-xkms publishes no fixed version 2 key. These were computed with
     * Python's hashlib.pbkdf2_hmac and go-xkms's version 2 parameters, not
     * with go-xkms itself.
     */
    @Test
    fun androidsOwnPbkdf2MatchesPythonsHashlibForVersion2() {
        val salt = ByteArray(32) { (0xe0 + it).toByte() }
        for ((inputHex, keyHex) in listOf(
            "7061737377643136" to "a69075c41efeb78a7a02ae8820bcd47710fd12fb88d7fb5732aa8ce6f77861e0",
            "313233343536" to "986a4569fac76c81c60fc7358defd6c97c6aa42a07290058445f44314d1df5b1",
            // Characters of two, three and four bytes in UTF-8.
            "4772c3bcc39f652de282ac2df09f9880" to "783183df5c8ee4381f2a7671254b913091056ba9ca01b348af3944f412557bf7"
        )) {
            val input = inputHex.chunked(2).map { it.toInt(16).toByte() }.toByteArray()
            assertEquals(inputHex, keyHex, hex(ApprovedPbkdf2.derive(input, salt, 600_000, 32, "test")))
        }
    }

    private fun hex(bytes: ByteArray): String =
        bytes.joinToString("") { "%02x".format(it.toInt() and 0xff) }
}
