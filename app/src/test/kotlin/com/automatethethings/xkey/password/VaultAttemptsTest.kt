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
package com.automatethethings.xkey.password

import java.io.File
import java.io.IOException
import java.nio.file.Path
import kotlinx.coroutines.runBlocking
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

/** Unit tests for [VaultAttempts]: the counters on disk, per subject, and what must not read as zero. */
class VaultAttemptsTest {

    @get:Rule
    val folder = TemporaryFolder()

    private val directory: File by lazy { File(folder.root, "attempts") }

    private fun attempts(sync: (Path) -> Unit = VaultFiles::syncDirectory) = VaultAttempts(directory, sync)

    private fun fileOf(subject: String) = File(directory, "$subject.json")

    private inline fun <reified T : Throwable> refused(what: String = "", crossinline block: suspend () -> Unit): T =
        assertThrows(what, T::class.java) { runBlocking { block() } }

    @Test
    fun `a counter that was never written is zero, and reading makes no file`() = runBlocking {
        assertEquals(VaultUnlockAttempts(), attempts().read(SUBJECT))

        assertFalse(directory.exists())
    }

    @Test
    fun `every field survives a new instance, and a write replaces them all`() = runBlocking {
        attempts().write(SUBJECT, LOCKED)
        assertEquals(LOCKED, attempts().read(SUBJECT))

        attempts().write(SUBJECT, VaultUnlockAttempts())
        assertEquals(VaultUnlockAttempts(), attempts().read(SUBJECT))
        assertEquals(listOf("$SUBJECT.json"), directory.list()?.toList())
    }

    @Test
    fun `each subject has its own counter`() = runBlocking {
        attempts().write(SUBJECT, LOCKED)

        assertEquals(VaultUnlockAttempts(), attempts().read(OTHER))
        attempts().write(OTHER, VaultUnlockAttempts(failedAttempts = 1))
        assertEquals(LOCKED, attempts().read(SUBJECT))
        assertEquals(1, attempts().read(OTHER).failedAttempts)
    }

    @Test
    fun `a damaged counter is unreadable, never zero`() = runBlocking {
        attempts().write(SUBJECT, LOCKED)
        val file = fileOf(SUBJECT)
        val whole = file.readText()

        for (text in listOf("", "{", "[]", whole.dropLast(1), "$whole x")) {
            file.writeText(text)
            refused<PasswordVaultFactorsUnreadableException>(text) { attempts().read(SUBJECT) }
        }
        val counts = listOf("failed_attempts", "locked_until", "remaining_ms", "anchor_elapsed_ms")
        val edits = counts.flatMap { listOf(it to null, it to "3", it to 1.5, it to -2, it to JSONObject.NULL) } +
            listOf("failed_attempts" to Int.MAX_VALUE + 1L, "anchor_boot_id" to 7)
        for ((name, value) in edits) {
            file.writeText(JSONObject(whole).apply { if (value == null) remove(name) else put(name, value) }.toString())
            refused<PasswordVaultFactorsUnreadableException>("$name = $value") { attempts().read(SUBJECT) }
        }
        file.delete()
        file.mkdir()
        refused<PasswordVaultFactorsUnreadableException>("a directory") { attempts().read(SUBJECT) }
        Unit
    }

    @Test
    fun `a write syncs the directory's parent, then the directory after the rename`() = runBlocking {
        val syncs = mutableListOf<Pair<File, Set<String>>>()

        attempts { syncs += it.toFile().let { dir -> dir to dir.list().orEmpty().toSet() } }.write(SUBJECT, LOCKED)

        assertEquals(listOf(folder.root to setOf(directory.name), directory to setOf("$SUBJECT.json")), syncs)
    }

    @Test
    fun `a failed sync reaches the caller, and the write can be repeated`() = runBlocking {
        for (failing in listOf(folder.root, directory)) {
            val error = refused<IOException>(failing.name) {
                attempts { if (it.toFile() == failing) throw IOException("no sync") }.write(SUBJECT, LOCKED)
            }
            assertEquals("no sync", error.message)
            assertEquals(failing == directory, fileOf(SUBJECT).exists())
        }
        attempts().write(SUBJECT, LOCKED)

        assertEquals(LOCKED, attempts().read(SUBJECT))
    }

    @Test
    fun `a malformed subject is refused before any file access`() = runBlocking {
        for (subject in listOf("", "ab", SUBJECT.uppercase(), "../$SUBJECT", "$SUBJECT\n")) {
            refused<IllegalArgumentException>(subject) { attempts().read(subject) }
            refused<IllegalArgumentException>(subject) { attempts().write(subject, LOCKED) }
        }
        assertFalse(directory.exists())
    }

    private companion object {
        val SUBJECT = "ab".repeat(32)
        val OTHER = "cd".repeat(32)
        val LOCKED = VaultUnlockAttempts(
            failedAttempts = 5,
            lockedUntil = 1_700_000_300_000,
            remainingMs = 300_000,
            anchorElapsedMs = 42,
            anchorBootId = "example-boot"
        )
    }
}
