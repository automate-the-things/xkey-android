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

import java.io.FileDescriptor
import java.io.FileNotFoundException
import java.io.IOException
import java.io.SyncFailedException
import java.nio.file.DirectoryNotEmptyException
import java.nio.file.Files
import java.nio.file.Path
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

/** Unit tests for [VaultFiles.createDirectories] and [VaultFiles.replace]. */
class VaultFilesTest {

    @get:Rule
    val folder = TemporaryFolder()

    private val directory: Path by lazy { folder.root.toPath() }
    private val file: Path by lazy { directory.resolve("factors.json") }
    private val temporary: Path by lazy { directory.resolve("factors.json.tmp") }

    /** Each directory synced through [recordSync], in order, with the names it held at that moment. */
    private val syncs = mutableListOf<Pair<Path, List<String>>>()

    private fun recordSync(directory: Path) {
        syncs += directory to directory.toFile().list().orEmpty().sorted()
    }

    private val new = "new content".toByteArray()

    /** A directory that is not empty: nothing can be renamed over it. */
    private fun blockTarget() {
        Files.createDirectory(file)
        Files.write(file.resolve("inside"), "old content".toByteArray())
    }

    private fun assertTargetUntouched() =
        assertEquals("old content", String(Files.readAllBytes(file.resolve("inside"))))

    @Test
    fun `a missing ancestor whose sync failed is synced again by the next call`() {
        val a = directory.resolve("a")
        val c = a.resolve("b/c")
        val noSync = IOException("no sync")

        val error = assertThrows(IOException::class.java) {
            VaultFiles.createDirectories(c, outermost = c) { if (it == directory) throw noSync }
        }
        assertEquals(noSync, error)

        VaultFiles.createDirectories(c, outermost = c, ::recordSync)
        assertEquals(
            listOf(directory to listOf("a"), a to listOf("b"), a.resolve("b") to listOf("c")),
            syncs
        )
        assertTrue(Files.isDirectory(c))
    }

    @Test
    fun `a failed sync deletes no directory that was there or was made by another`() {
        val a = Files.createDirectory(directory.resolve("a"))
        assertThrows(IOException::class.java) {
            VaultFiles.createDirectories(a, outermost = a) { throw IOException("no sync") }
        }
        assertTrue(Files.isDirectory(a))

        // Another makes the last level while the one above it is synced.
        val c = a.resolve("b/c")
        val error = assertThrows(IOException::class.java) {
            VaultFiles.createDirectories(c, outermost = c) {
                if (it == a) Files.createDirectory(c) else throw IOException("no sync")
            }
        }
        assertEquals(emptyList<Throwable>(), error.suppressed.toList())
        assertTrue(Files.isDirectory(c))
    }

    @Test
    fun `a new directory that is no longer empty stays when its sync fails`() {
        val a = directory.resolve("a")
        val noSync = IOException("no sync")

        val error = assertThrows(IOException::class.java) {
            VaultFiles.createDirectories(a, outermost = a) {
                Files.write(a.resolve("inside"), new)
                throw noSync
            }
        }

        assertEquals(noSync, error)
        assertEquals(listOf(DirectoryNotEmptyException::class.java), error.suppressed.map { it.javaClass })
        assertTrue(Files.exists(a.resolve("inside")))
    }

    @Test
    fun `a failed rename removes the temporary file durably`() {
        blockTarget()

        assertThrows(IOException::class.java) { VaultFiles.replace(file, temporary, new, ::recordSync) }

        assertEquals(listOf(directory to listOf("factors.json")), syncs)
        assertTargetUntouched()
    }

    @Test
    fun `a failed clean-up is added to the failure it follows`() {
        blockTarget()
        val rename = assertThrows(IOException::class.java) { VaultFiles.replace(file, temporary, new, ::recordSync) }
        val noSync = IOException("no sync")

        val error = assertThrows(IOException::class.java) {
            VaultFiles.replace(file, temporary, new, syncDirectory = { throw noSync })
        }

        assertEquals(rename.toString(), error.toString())
        assertEquals(listOf(noSync), error.suppressed.toList())
        assertTargetUntouched()
    }

    @Test
    fun `a failed delete is added to the failure it follows, and nothing is synced`() {
        // In the temporary file's place, a directory that can be neither written nor unlinked.
        Files.createDirectory(temporary)
        Files.write(temporary.resolve("inside"), new)

        val error = assertThrows(FileNotFoundException::class.java) {
            VaultFiles.replace(file, temporary, new, ::recordSync)
        }

        assertEquals(
            listOf(DirectoryNotEmptyException::class.java),
            error.suppressed.map { it.javaClass }
        )
        assertEquals(emptyList<Any>(), syncs)
    }

    @Test
    fun `without a temporary file there is nothing to sync`() {
        val missing = directory.resolve("missing")

        assertThrows(FileNotFoundException::class.java) {
            VaultFiles.replace(missing.resolve("factors.json"), missing.resolve("factors.json.tmp"), new, ::recordSync)
        }

        assertEquals(emptyList<Any>(), syncs)
    }

    @Test
    fun `a rename that worked is synced once, and a failure of that reaches the caller`() {
        VaultFiles.replace(file, temporary, new, ::recordSync)
        assertEquals(listOf(directory to listOf("factors.json")), syncs)

        val noSync = IOException("no sync")
        var calls = 0
        val error = assertThrows(IOException::class.java) {
            VaultFiles.replace(file, temporary, "newer".toByteArray(), syncDirectory = {
                calls++
                throw noSync
            })
        }

        assertEquals(noSync, error)
        assertEquals(1, calls)
        assertEquals("newer", String(Files.readAllBytes(file)))
    }

    @Test
    fun `the temporary file is synced whole, before it is renamed`() {
        Files.write(file, "old content".toByteArray())
        val steps = mutableListOf<String>()

        VaultFiles.replace(file, temporary, new, { steps += "directory" }) { descriptor ->
            assertTrue(descriptor.valid())
            assertEquals("new content", String(Files.readAllBytes(temporary)))
            assertEquals("old content", String(Files.readAllBytes(file)))
            steps += "file"
        }

        assertEquals(listOf("file", "directory"), steps)
        assertEquals("new content", String(Files.readAllBytes(file)))
    }

    @Test
    fun `a failed sync of the temporary file leaves the old file in place`() {
        Files.write(file, "old content".toByteArray())
        val noSync = IOException("no sync")

        val error = assertThrows(IOException::class.java) {
            VaultFiles.replace(file, temporary, new, ::recordSync) { throw noSync }
        }

        assertEquals(noSync, error)
        assertEquals("old content", String(Files.readAllBytes(file)))
        assertEquals(listOf(directory to listOf("factors.json")), syncs)
    }

    @Test
    fun `the default sync of a file refuses an invalid descriptor`() {
        assertThrows(SyncFailedException::class.java) { VaultFiles.syncFile(FileDescriptor()) }
    }
}
