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

import com.automatethethings.xkey.storage.XKeyDatabase
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeoutOrNull
import org.json.JSONObject

/**
 * The audit rows a device test causes, known by a text that only this run uses:
 * a file name, a serial number, a fingerprint or a key id.
 *
 * A device test writes into the audit log the app keeps for the person who uses
 * it, and the app can write to it at the same moment. So a test names each row it
 * causes with [expect], and [removeExpected] deletes those rows by their row ids
 * and no others. Name a row before the action that writes it, and name none where
 * no row is written.
 */
internal class RunAuditRows(
    private val rowsOf: suspend (AuditOperationType) -> List<AuditLogEntity>,
    private val deleteRow: suspend (Long) -> Unit,
    private val logs: () -> Boolean = AuditLogger::isInitialized,
    private val waitMs: Long = WAIT_MS
) {

    constructor(database: XKeyDatabase) : this(
        rowsOf = { type -> database.auditLogDao().getByOperationType(type) },
        deleteRow = { id ->
            database.openHelper.writableDatabase.delete("audit_logs", "id = ?", arrayOf<Any>(id))
        }
    )

    private val expected = mutableListOf<Pair<AuditOperationType, String>>()

    /** The rows of [type] that name [text]. */
    fun rows(type: AuditOperationType, text: String): List<AuditLogEntity> =
        runBlocking { rowsOf(type).filter { it.names(text) } }

    /** Notes that the test is about to cause one row of [type] that names [text]. */
    fun expect(type: AuditOperationType, text: String) {
        require(text.isNotBlank()) { "an empty text names no row" }
        expected += type to text
    }

    /**
     * Waits for the expected rows, which the log writes in the background, and
     * deletes them. A row that does not come, because the test failed before its
     * action, ends the wait after a few seconds and is no failure of its own.
     */
    fun removeExpected() {
        val counts = expected.groupingBy { it }.eachCount()
        expected.clear()
        if (!logs()) return
        runBlocking {
            withTimeoutOrNull(waitMs) {
                for ((row, count) in counts) {
                    while (rows(row).size < count) delay(POLL_MS)
                }
            }
            for (row in counts.keys) rows(row).forEach { deleteRow(it.id) }
        }
    }

    private suspend fun rows(row: Pair<AuditOperationType, String>) = rowsOf(row.first).filter { it.names(row.second) }

    private companion object {
        const val WAIT_MS = 5_000L
        const val POLL_MS = 20L
    }
}

/** Whether the row is about [text]: its key id, or the whole value of one of its details. */
internal fun AuditLogEntity.names(text: String): Boolean {
    if (keyId == text) return true
    val fields = details?.let { runCatching { JSONObject(it) }.getOrNull() } ?: return false
    return fields.keys().asSequence().any { fields.optString(it) == text }
}
