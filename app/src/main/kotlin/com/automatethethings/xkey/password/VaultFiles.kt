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
package com.automatethethings.xkey.password

import java.io.FileOutputStream
import java.nio.channels.FileChannel
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardCopyOption
import java.nio.file.StandardOpenOption

/** File access the vault's factor stores share. */
internal object VaultFiles {

    /**
     * Makes the entries of [directory] durable: a file renamed into it or
     * unlinked from it stays so after a power loss.
     *
     * @throws java.io.IOException if it cannot be synced.
     */
    fun syncDirectory(directory: Path) {
        FileChannel.open(directory, StandardOpenOption.READ).use { it.force(true) }
    }

    /**
     * Makes [directory] with those missing above it, and syncs their entries
     * from the top down. The levels from [outermost], which is [directory] or
     * above it, are synced even when they are there already: a crash may have
     * come between the call that made them and its sync.
     */
    fun createDirectories(directory: Path, outermost: Path, syncDirectory: (Path) -> Unit) {
        val levels = generateSequence(directory) { it.parent }
            .takeWhile { it.startsWith(outermost) || !Files.exists(it) }
            .toList()
        Files.createDirectories(directory)
        for (level in levels.asReversed()) level.parent?.let(syncDirectory)
    }

    /**
     * Stores [content] in [file], through [temporary] beside it: a crash
     * leaves the old file or the new one, and once this returns the new one is
     * durable. If the last step, the directory's sync, fails, the new file is
     * already in place.
     */
    fun replace(file: Path, temporary: Path, content: ByteArray, syncDirectory: (Path) -> Unit) {
        try {
            FileOutputStream(temporary.toFile()).use { out ->
                out.write(content)
                out.fd.sync()
            }
            Files.move(temporary, file, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING)
        } finally {
            Files.deleteIfExists(temporary)
        }
        syncDirectory(file.parent)
    }
}
