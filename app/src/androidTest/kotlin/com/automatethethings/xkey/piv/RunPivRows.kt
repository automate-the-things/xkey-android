/*
 * Copyright (c) 2025 Jeremy Hahn
 * Copyright (c) 2025 Automate The Things, LLC
 *
 * This file is part of xKey.
 *
 * xKey is dual-licensed:
 *
 * 1. GNU Affero General Public License v3.0 (AGPL-3.0)
 *    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
 *
 * 2. Commercial License
 *    Contact licensing@automatethethings.com for commercial licensing options.
 */
package com.automatethethings.xkey.piv

import android.content.Context
import com.automatethethings.xkey.storage.XKeyDatabase

/**
 * The PIV slots a test of the screens fills in the app's own database, which is
 * the one the screens read. The person who uses the app may have keys in the same
 * slots, so [claim] comes before the first change and fails when one of them is in
 * use. Until all of them are claimed nothing here writes or deletes anything,
 * [remove] included, which JUnit runs after a set-up that failed too.
 *
 * Rows go in with [write] and keys with [manager]; a key the app itself made in a
 * test is named with [madeByTheApp]. [remove] deletes those rows and keys and no
 * others.
 */
internal class RunPivRows(private val context: Context, vararg slots: PivSlot) {

    private val slots: Map<PivSlot, RunPivSlot> = slots.associateWith { RunPivSlot(it) }

    private val dao: PivSlotDao by lazy { XKeyDatabase.getInstance(context).pivSlotDao() }

    /** The rows [write] stored last, as they are in the database. */
    private val written = mutableMapOf<PivSlot, PivSlotEntity>()

    private var claimed = false

    /** Fails when one of the slots has a row of the app or a key in the Keystore. Call it before any change. */
    suspend fun claim() {
        slots.values.forEach { it.claim(context) }
        claimed = true
    }

    /**
     * Stores [row], in place of one this test wrote before. Fails when the slot has
     * got another row or a key since [claim], and leaves that as it is.
     */
    suspend fun write(row: PivSlotEntity) {
        val slot = requireNotNull(PivSlot.fromHexId(row.slotId)) { "${row.slotId} is no PIV slot" }
        val key = claimed(slot)
        PivSlotLocks.withSlot(slot) {
            val stored = dao.getBySlotId(slot.hexId)
            check((stored == null || stored == written[slot]) && !key.holdsAKey()) {
                "PIV slot ${slot.hexId} got a key after this test had found it empty. It stays as it is."
            }
            written[slot] = row.copy(id = dao.upsert(row))
        }
    }

    /** Deletes the row [write] stored in [slot], for a test of a slot that has none. */
    suspend fun delete(slot: PivSlot) {
        claimed(slot)
        deleteOwnRow(slot)
    }

    /** A manager that makes keys of this test in [slot], with their rows; see [RunPivSlot.manager]. */
    fun manager(slot: PivSlot): PivKeyManager = claimed(slot).manager(context, dao)

    /**
     * Notes that the key now in [slot] was made by the app in this test. Call it once
     * the app has finished, also when it failed.
     */
    suspend fun madeByTheApp(slot: PivSlot) {
        val key = claimed(slot)
        PivSlotLocks.withSlot(slot) { key.made() }
    }

    /**
     * Deletes what this test put into the slots: a key with its row when it is still
     * the test's, and a row of [write] when it is still the same one. Every slot is
     * tried; the first failure is thrown after that.
     */
    suspend fun remove() {
        if (!claimed) return
        val failures = mutableListOf<Throwable>()
        for ((slot, key) in slots) {
            failures.noteFailureOf { key.remove(dao) }
            failures.noteFailureOf { deleteOwnRow(slot) }
        }
        failures.throwFirst()
    }

    /**
     * The whole row is compared, because a row of a test may have no public key. No
     * field is left out: the screens change a row only when they use or delete a key,
     * or make a new one, and a row of [write] has no key. The id alone tells it from a
     * later row, because the database gives each stored row a new one.
     */
    private suspend fun deleteOwnRow(slot: PivSlot) {
        PivSlotLocks.withSlot(slot) {
            val own = written[slot] ?: return@withSlot
            if (dao.getBySlotId(slot.hexId) == own) dao.deleteBySlotId(slot.hexId)
            written -= slot
        }
    }

    private fun claimed(slot: PivSlot): RunPivSlot {
        check(claimed) { "Call claim() before a PIV slot is changed." }
        return requireNotNull(slots[slot]) { "PIV slot ${slot.hexId} is not one of the slots of this test." }
    }
}
