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
package com.automatethethings.xkey.applock

import android.util.Log
import kotlinx.coroutines.flow.Flow

/**
 * The wipes to run when the app locks. Whatever holds a secret in memory (a
 * desktop session's unlocked vault, a screen showing OATH codes or a
 * password) registers a wipe under its own name while it holds it, and
 * unregisters it when it lets go. On each lock [wipeAll] runs every wipe.
 *
 * The wipe is best-effort on the managed heap: it drops references and
 * overwrites the arrays the app owns; a copy the collector has not yet
 * reclaimed may remain.
 */
object LockWipeRegistry {

    private const val TAG = "LockWipeRegistry"

    /** A wipe that threw: its [name] and the [error]. */
    data class Failure(val name: String, val error: Throwable)

    private val wipes = LinkedHashMap<String, () -> Unit>()

    /** Registers [wipe] under [name], replacing any wipe already under it. */
    fun register(name: String, wipe: () -> Unit) {
        synchronized(wipes) { wipes[name] = wipe }
    }

    /** Removes the wipe under [name]; nothing happens if there is none. */
    fun unregister(name: String) {
        synchronized(wipes) { wipes.remove(name) }
    }

    /**
     * Runs every registered wipe once. A wipe that throws does not stop the
     * rest; each failure is logged and returned.
     */
    fun wipeAll(): List<Failure> {
        val snapshot = synchronized(wipes) { wipes.toList() }
        val failures = mutableListOf<Failure>()
        for ((name, wipe) in snapshot) {
            try {
                wipe()
            } catch (e: Exception) {
                Log.w(TAG, "Wipe $name failed on lock", e)
                failures += Failure(name, e)
            }
        }
        return failures
    }

    /**
     * Collects [locked] and runs [wipeAll] on each unlocked-to-locked
     * transition. Starting locked, staying locked or unlocking wipes nothing.
     */
    suspend fun wipeOnEachLock(locked: Flow<Boolean>) {
        var wasLocked: Boolean? = null
        locked.collect { now ->
            if (now && wasLocked == false) wipeAll()
            wasLocked = now
        }
    }

    /** The names of the wipes registered now (tests). */
    internal fun registeredNames(): Set<String> = synchronized(wipes) { wipes.keys.toSet() }

    /** Drops every registered wipe (tests). */
    internal fun clear() {
        synchronized(wipes) { wipes.clear() }
    }
}
