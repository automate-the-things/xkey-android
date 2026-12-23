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
import java.io.IOException
import java.nio.ByteBuffer
import java.nio.channels.FileChannel
import java.nio.charset.CharacterCodingException
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardCopyOption
import java.nio.file.StandardOpenOption
import java.util.Base64
import org.json.JSONArray
import org.json.JSONException
import org.json.JSONObject
import org.json.JSONTokener

/** File access the vault's factor stores share. */
internal object VaultFiles {

    /**
     * Makes the entries of [directory] durable: a file renamed into it or
     * unlinked from it stays so after a power loss.
     *
     * @throws IOException if it cannot be synced.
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

    /**
     * The JSON object that is all of [file].
     *
     * @throws IOException if the file cannot be read or holds anything else.
     *   The message carries nothing of the content.
     */
    fun readObject(file: Path): JSONObject =
        readValue(file) as? JSONObject ?: throw IOException("vault file is not a JSON object")

    /** The JSON array that is all of [file]; as [readObject] otherwise. */
    fun readArray(file: Path): JSONArray =
        readValue(file) as? JSONArray ?: throw IOException("vault file is not a JSON array")

    private fun readValue(file: Path): Any {
        val text = try {
            Charsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(Files.readAllBytes(file))).toString()
        } catch (e: CharacterCodingException) {
            throw IOException("vault file is not UTF-8")
        }
        // The parser takes a NUL for the end of the text.
        if ('\u0000' in text) throw IOException("vault file holds a NUL character")
        return try {
            val tokener = JSONTokener(text)
            val value = tokener.nextValue()
            // nextClean() would pass over a comment on Android.
            while (tokener.more()) {
                if (tokener.next() !in JSON_WHITESPACE) throw IOException("vault file goes on after its JSON value")
            }
            value
        } catch (e: JSONException) {
            // The parser's message quotes the file: leave it out.
            throw IOException("vault file is not JSON")
        }
    }

    private const val JSON_WHITESPACE = " \t\r\n"
}

/** A stored factor's [field] is at fault. The message names it, never its value. */
internal fun malformedField(field: String) = IOException("vault factor record: $field is missing or malformed")

/** The string [name] of a stored factor, or null if it is not there. */
internal fun JSONObject.optionalText(name: String): String? {
    if (!has(name)) return null
    return opt(name) as? String ?: throw malformedField(name)
}

/** The string [name] of a stored factor, which must not be empty. */
internal fun JSONObject.requiredText(name: String): String =
    optionalText(name)?.ifEmpty { null } ?: throw malformedField(name)

/** The base64 field [name] of a stored factor, which must not be empty, nor of another size than [size]. */
internal fun JSONObject.requiredBytes(name: String, size: Int? = null): ByteArray {
    val bytes = try {
        Base64.getDecoder().decode(requiredText(name))
    } catch (e: IllegalArgumentException) {
        throw malformedField(name)
    }
    if (size != null && bytes.size != size) throw malformedField(name)
    return bytes
}
