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

package com.automatethethings.xkey.settings

import androidx.datastore.core.DataStore
import androidx.datastore.preferences.core.PreferenceDataStoreFactory
import androidx.datastore.preferences.core.Preferences
import java.io.File
import java.util.UUID
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.job
import kotlinx.coroutines.runBlocking

/**
 * Settings that belong to one run of one test class. They are kept in a file of
 * their own, in a directory of their own, so a settings repository built over
 * [store] starts empty and never touches what the app keeps.
 *
 * @param parent Where the directory is made; the cache directory of the app on a device.
 * @param owner The name of the test class, which the name of the file starts with.
 */
internal class RunPreferences(parent: File, owner: String) : AutoCloseable {

    private val id = UUID.randomUUID().toString()

    /** Holds the file of this run and nothing else. */
    val directory = File(parent, "run-preferences-$id")

    private val file = File(directory, "$owner-$id.preferences_pb")

    private var opened = Opened(file)

    /** The store over the file of this run. A new one takes its place on [reopen]. */
    val store: DataStore<Preferences> get() = opened.store

    /**
     * Closes the store and opens the file again, as a restarted process does, so
     * what the new store reads comes from the file.
     */
    fun reopen(): DataStore<Preferences> {
        opened.close()
        opened = Opened(file)
        return store
    }

    /** Closes the store and deletes the directory of this run. */
    override fun close() {
        opened.close()
        check(directory.deleteRecursively()) { "$directory could not be deleted" }
    }

    /** One store over [file]; a second one may be made only after [close]. */
    private class Opened(file: File) {

        private val scope = CoroutineScope(Dispatchers.IO + SupervisorJob())

        val store: DataStore<Preferences> = PreferenceDataStoreFactory.create(scope = scope) { file }

        /**
         * Completed after the store gave the file free. The store does that when
         * the scope's job completes, and it asked to be told before this did.
         */
        private val ended = CompletableDeferred<Unit>().also { ended ->
            scope.coroutineContext.job.invokeOnCompletion { ended.complete(Unit) }
        }

        fun close() {
            scope.cancel()
            runBlocking { ended.await() }
        }
    }
}
