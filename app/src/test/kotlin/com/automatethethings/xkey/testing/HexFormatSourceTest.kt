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
package com.automatethethings.xkey.testing

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * Bytes become hex text through `toLowerHex` and `toUpperHex` of the `util`
 * package. A main source that formats them with its own pattern is refused,
 * and a file on the list that no longer does so has to leave the list.
 */
class HexFormatSourceTest {

    private val root = listOf(File("src/main"), File("app/src/main")).first { it.isDirectory }

    @Test
    fun `only the listed files format hex with their own pattern`() {
        val sources = root.walkTopDown().filter { it.isFile && it.extension in setOf("kt", "java") }.toList()
        assertTrue("no main sources under ${root.absolutePath}", sources.isNotEmpty())
        val found = sources.filter { HEX_PATTERN.containsMatchIn(it.readText()) }
            .map { it.invariantSeparatorsPath.substringAfter("/com/automatethethings/xkey/") }
            .toSet()

        assertEquals("use toLowerHex or toUpperHex of the util package", emptySet<String>(), found - LISTED)
        assertEquals("no hex pattern left: take the file off the list", emptySet<String>(), LISTED - found)
    }

    @Test
    fun `the pattern finds both cases and an argument index`() {
        listOf(""""%02x".format(it)""", """"0x%02X"""", """"%1${'$'}02x"""", """"%1\${'$'}02X"""").forEach {
            assertTrue(it, HEX_PATTERN.containsMatchIn(it))
        }
        listOf(""""%02d"""", "bytes.toLowerHex()").forEach {
            assertFalse(it, HEX_PATTERN.containsMatchIn(it))
        }
    }

    private companion object {
        val HEX_PATTERN = Regex("""%(\d+\\?\$)?02[xX]""")

        val LISTED = setOf(
            // Their own copies, still to move to the helper.
            "ble/BleClient.kt",
            "ble/GattServer.kt",
            "ble/TcgEnrollmentCeremony.kt",
            "bootstrap/BootstrapClient.kt",
            "transport/StreamPairingSession.kt",
            // One tag byte in an error text, and percent-encoding of a URI.
            "piv/PivPublicKeyEncoding.kt",
            "truststore/TrustStoreRepository.kt"
        )
    }
}
