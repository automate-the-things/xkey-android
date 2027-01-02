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
import androidx.datastore.preferences.core.Preferences
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.core.stringPreferencesKey
import java.io.File
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

/** The settings file the device tests use in place of the app's own. */
class RunPreferencesTest {

    @get:Rule
    val folder = TemporaryFolder()

    private val key = stringPreferencesKey("word")

    private fun write(store: DataStore<Preferences>, word: String) {
        runBlocking { store.edit { it[key] = word } }
    }

    private fun read(store: DataStore<Preferences>): String? = runBlocking { store.data.first()[key] }

    @Test
    fun `a run starts empty and reads back what it wrote`() {
        RunPreferences(folder.root, "SomeTest").use { run ->
            assertNull(read(run.store))

            write(run.store, "own")

            assertEquals("own", read(run.store))
        }
    }

    @Test
    fun `a reopened store reads the file`() {
        RunPreferences(folder.root, "SomeTest").use { run ->
            repeat(20) { round ->
                val before = run.store
                write(before, "round $round")

                val after = run.reopen()

                assertNotEquals(before, after)
                assertEquals("round $round", read(after))
            }
        }
    }

    @Test
    fun `two runs of one class do not see each other`() {
        RunPreferences(folder.root, "SomeTest").use { one ->
            RunPreferences(folder.root, "SomeTest").use { two ->
                write(one.store, "one")

                assertNull(read(two.store))
            }
            assertEquals("the end of one run leaves the other alone", "one", read(one.reopen()))
        }
    }

    @Test
    fun `the file is named after the class and sits in the directory of the run`() {
        RunPreferences(folder.root, "SomeTest").use { run ->
            write(run.store, "own")

            val files = run.directory.walkTopDown().filter { it.isFile }.toList()

            assertEquals(folder.root, run.directory.parentFile)
            assertTrue("$files", files.isNotEmpty() && files.all { it.name.startsWith("SomeTest-") })
        }
    }

    @Test
    fun `the end of a run deletes its directory and nothing else`() {
        val kept = File(folder.root, "pin_settings.preferences_pb").apply { writeText("kept") }
        val run = RunPreferences(folder.root, "SomeTest")
        write(run.store, "own")

        run.close()

        assertEquals(listOf(kept), folder.root.listFiles()?.toList())
        assertEquals("kept", kept.readText())
    }

    @Test
    fun `a run that wrote nothing ends without an error`() {
        RunPreferences(folder.root, "SomeTest").close()

        assertEquals(0, folder.root.listFiles()?.size)
    }
}
