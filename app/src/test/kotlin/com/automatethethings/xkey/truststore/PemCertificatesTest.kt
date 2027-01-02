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
package com.automatethethings.xkey.truststore

import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

/** A certificate block, complete with its END line, that holds no certificate. */
internal const val MALFORMED_CERTIFICATE_PEM: String =
    "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"

/** [parsePemCertificates]: which blocks of a bundle parse, and how many do not. */
class PemCertificatesTest {

    private val first = TestCertificates.LEAF_A_PEM.trim()
    private val second = TestCertificates.LEAF_B_PEM.trim()
    private val truncated = first.lines().dropLast(1).joinToString("\n")

    private fun assertParsed(pem: String, expected: List<String>, malformed: Int) {
        val parsed = parsePemCertificates(pem)
        assertEquals(expected.map { TestCertificates.cert(it) }, parsed.certificates)
        assertEquals(malformed, parsed.malformed)
    }

    @Test
    fun `every certificate is returned in order with the text around it ignored`() {
        assertParsed("subject=one\n$first\nsubject=two\r\n$second\ntrailer", listOf(first, second), malformed = 0)
    }

    @Test
    fun `a block that does not parse is counted`() {
        assertParsed("$first\n$MALFORMED_CERTIFICATE_PEM$second", listOf(first, second), malformed = 1)
    }

    @Test
    fun `a block without an end is counted, last or before another one`() {
        assertParsed("$second\n$truncated", listOf(second), malformed = 1)
        assertParsed("$truncated\n$second", listOf(second), malformed = 1)
    }

    @Test
    fun `text without a block has neither certificates nor failures`() {
        assertParsed("no certificate here", emptyList(), malformed = 0)
    }

    @Test
    fun `the number of blocks is checked before any is parsed`() {
        var counted = 0
        val refused = assertThrows(IllegalStateException::class.java) {
            parsePemCertificates("$first\n$truncated\n$second") { blocks ->
                counted = blocks
                error("too many")
            }
        }
        assertEquals("too many", refused.message)
        assertEquals(3, counted)
    }
}
