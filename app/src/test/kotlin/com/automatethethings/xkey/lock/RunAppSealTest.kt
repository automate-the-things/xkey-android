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

package com.automatethethings.xkey.lock

import android.app.Application
import android.content.Context
import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config

/** What [RunAppSeal] refuses and what it deletes, over files that stand for a keyring. */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36], application = Application::class)
class RunAppSealTest {

    private val app: Application = RuntimeEnvironment.getApplication()
    private val keyring = File(app.noBackupFilesDir, "app_seal")
    private val mark = File(app.noBackupFilesDir, RunAppSeal.MARK_FILE)
    private var rows = mapOf("passwords" to 0)

    private fun seal(owner: String = "this run") = RunAppSeal(app, owner) { rows }

    private fun makeKeyring(content: String = "credential") {
        keyring.mkdirs()
        File(keyring, "credential.bin").writeText(content)
    }

    private fun refusal(): String =
        assertThrows(IllegalStateException::class.java) { seal().requireNothingHeld() }.message!!

    @Test
    fun `an app without a keyring and without records is free for a test`() {
        // The app makes the directory at its start; what is no record does not count.
        File(app.filesDir, "software_keys").mkdirs()
        File(app.filesDir, "software_keys/other.lock").writeText("")

        seal().requireNothingHeld()

        assertFalse(keyring.exists())
        assertFalse(mark.exists())
    }

    @Test
    fun `a keyring stops the test, also an unfinished one`() {
        keyring.mkdirs()

        assertTrue(refusal(), "holds a keyring." in refusal())
        assertTrue(keyring.exists())
    }

    @Test
    fun `a keyring that an earlier run left is told apart`() {
        makeKeyring()
        seal("an earlier run").markOwn()

        assertTrue(refusal(), "a keyring that an earlier run of a seal test left" in refusal())
    }

    @Test
    fun `a record in any store stops the test and stays`() {
        for ((directory, name) in listOf("seal_store" to "a.sealed", "software_keys" to "b.key", "pqc_keys" to "c.key")) {
            val record = File(app.filesDir, "$directory/$name").apply { parentFile!!.mkdirs() }
            record.writeText("record")

            assertTrue(refusal(), "1 records in $directory" in refusal())

            assertEquals("record", record.readText())
            assertTrue(record.delete())
        }
        rows = mapOf("passwords" to 2, "OATH credentials" to 0)
        assertTrue(refusal(), "holds 2 passwords." in refusal())
        rows = mapOf("passwords" to 0, "OATH credentials" to 1)
        assertTrue(refusal(), "holds 1 OATH credentials." in refusal())
    }

    @Test
    fun `a keyring is deleted only with the mark of the one who made it`() {
        makeKeyring()
        assertFalse("no mark", seal().remove())

        seal("another run").markOwn()
        assertFalse("the mark of another run", seal().remove())
        assertTrue(File(keyring, "credential.bin").exists())
        assertTrue(mark.exists())

        assertTrue(seal("another run").remove())
        assertFalse(keyring.exists())
        assertFalse(mark.exists())
    }

    @Test
    fun `the mark of a keyring that is gone fits no later one`() {
        makeKeyring("of the test")
        seal().markOwn()
        makeKeyring("of the person")

        assertFalse(seal().isOwn())
        assertFalse(seal().remove())
        assertTrue(keyring.exists())
    }

    @Test
    fun `a keyring of the test that holds records by now stays`() {
        makeKeyring()
        seal().markOwn()
        rows = mapOf("passwords" to 1)

        assertFalse(seal().remove())
        assertTrue(keyring.exists())

        rows = emptyMap()
        assertTrue(seal().remove())
    }

    @Test
    fun `the notes of the move go with the keyring and nothing beside them`() {
        val notes = app.getSharedPreferences("app_seal", Context.MODE_PRIVATE)
        notes.edit().putStringSet("app_seal_migrated_scopes", setOf("a")).putInt("other", 1).commit()
        makeKeyring()
        seal().markOwn()

        assertTrue(seal().remove())

        assertEquals(mapOf("other" to 1), notes.all)
    }

    @Test
    fun `no mark is written where there is no keyring`() {
        seal().markOwn()

        assertFalse(mark.exists())
    }
}
