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

package com.automatethethings.xkey.audit

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

/** The helper device tests remove their own audit rows with. */
class RunAuditRowsTest {

    private val table = mutableListOf<AuditLogEntity>()

    private fun helper(logs: Boolean = true, waitMs: Long = 50, onRead: () -> Unit = {}) = RunAuditRows(
        rowsOf = { type ->
            onRead()
            table.filter { it.operationType == type }
        },
        deleteRow = { id -> table.removeAll { it.id == id } },
        logs = { logs },
        waitMs = waitMs
    )

    private fun row(id: Long, type: AuditOperationType, keyId: String? = null, details: String? = null) =
        AuditLogEntity(id = id, operationType = type, keyId = keyId, details = details)

    private fun verified(id: Long, fileName: String) =
        row(id, AuditOperationType.FILE_VERIFIED, details = """{"fileName":"$fileName","signerCount":1}""")

    private fun ids() = table.map { it.id }

    @Test
    fun `a row names its key id and the whole value of a detail`() {
        val row = row(
            1,
            AuditOperationType.FILE_SIGNED,
            keyId = "key-7",
            details = """{"fileName":"own-7.jpg","signerCount":2}"""
        )

        assertTrue(row.names("key-7"))
        assertTrue(row.names("own-7.jpg"))
        assertFalse("a part of a value is not the value", row.names("own-7"))
        assertFalse("the name of a field is not a value", row.names("fileName"))
        assertFalse(row.names("other"))
    }

    @Test
    fun `a row without readable details names nothing but its key id`() {
        assertFalse(row(1, AuditOperationType.FILE_SIGNED).names("own"))
        assertFalse(row(1, AuditOperationType.FILE_SIGNED, details = "own").names("own"))
        assertTrue(row(1, AuditOperationType.FILE_SIGNED, keyId = "own", details = "own").names("own"))
    }

    @Test
    fun `only the expected rows are removed`() {
        table += verified(1, "holiday.jpg")
        table += verified(2, "own-7.jpg")
        table += verified(3, "own-77.jpg")
        table += row(4, AuditOperationType.FILE_SIGNED, keyId = "key-7", details = """{"fileName":"own-7.jpg"}""")
        val rows = helper()

        rows.expect(AuditOperationType.FILE_VERIFIED, "own-7.jpg")
        rows.removeExpected()

        assertEquals(listOf(1L, 3L, 4L), ids())
    }

    @Test
    fun `nothing is removed when nothing was expected`() {
        table += verified(1, "own-7.jpg")

        helper().removeExpected()

        assertEquals(listOf(1L), ids())
    }

    @Test
    fun `a row that comes late is waited for`() {
        var reads = 0
        val rows = helper(waitMs = 30_000) { if (++reads == 3) table += verified(1, "own-7.jpg") }

        rows.expect(AuditOperationType.FILE_VERIFIED, "own-7.jpg")
        rows.removeExpected()

        assertEquals(emptyList<Long>(), ids())
    }

    @Test
    fun `two expected rows with the same text are both waited for`() {
        table += verified(1, "own-7.jpg")
        var reads = 0
        val rows = helper(waitMs = 30_000) { if (++reads == 3) table += verified(2, "own-7.jpg") }

        repeat(2) { rows.expect(AuditOperationType.FILE_VERIFIED, "own-7.jpg") }
        rows.removeExpected()

        assertEquals(emptyList<Long>(), ids())
    }

    @Test
    fun `a row that never comes ends the wait and the others are still removed`() {
        table += row(1, AuditOperationType.KEY_DELETED, keyId = "key-7")
        table += verified(2, "holiday.jpg")
        val rows = helper()

        rows.expect(AuditOperationType.FILE_VERIFIED, "own-7.jpg")
        rows.expect(AuditOperationType.KEY_DELETED, "key-7")
        rows.removeExpected()

        assertEquals(listOf(2L), ids())
    }

    @Test
    fun `a log that is not running is not waited for`() {
        table += verified(1, "own-7.jpg")
        var reads = 0
        val rows = helper(logs = false, waitMs = 30_000) { reads++ }

        rows.expect(AuditOperationType.FILE_VERIFIED, "own-7.jpg")
        rows.removeExpected()

        assertEquals(0, reads)
        assertEquals(listOf(1L), ids())
    }

    @Test
    fun `an expectation is used once`() {
        val rows = helper()
        rows.expect(AuditOperationType.FILE_VERIFIED, "own-7.jpg")
        rows.removeExpected()
        table += verified(1, "own-7.jpg")

        rows.removeExpected()

        assertEquals(listOf(1L), ids())
    }

    @Test
    fun `an empty text is refused`() {
        assertThrows(IllegalArgumentException::class.java) { helper().expect(AuditOperationType.FILE_VERIFIED, " ") }
    }

    @Test
    fun `rows finds the rows of one text`() {
        table += verified(1, "holiday.jpg")
        table += verified(2, "own-7.jpg")

        assertEquals(listOf(2L), helper().rows(AuditOperationType.FILE_VERIFIED, "own-7.jpg").map { it.id })
    }
}
