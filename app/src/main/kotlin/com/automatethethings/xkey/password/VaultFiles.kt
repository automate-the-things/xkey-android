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

import java.io.FileDescriptor
import java.io.FileOutputStream
import java.io.IOException
import java.nio.ByteBuffer
import java.nio.channels.FileChannel
import java.nio.charset.CharacterCodingException
import java.nio.file.FileAlreadyExistsException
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
     * Makes what was written to the open file [descriptor] durable.
     *
     * @throws IOException if it cannot be synced.
     */
    fun syncFile(descriptor: FileDescriptor) = descriptor.sync()

    /**
     * Makes [directory] with those missing above it, and syncs their entries
     * from the top down. The levels from [outermost], which is [directory] or
     * above it, are synced even when they are there already: a crash may have
     * come between the call that made them and its sync.
     *
     * If a sync fails, the directory just made for it is deleted again, so
     * that the next call makes and syncs it anew. A failure of that clean-up
     * is among the suppressed exceptions of the first one.
     *
     * A level above [outermost] that is there counts as durable. So if the
     * process ends between making such a level and its sync, or the clean-up
     * fails, a later call does not sync that level. A caller that needs this
     * too names a higher [outermost].
     */
    fun createDirectories(directory: Path, outermost: Path, syncDirectory: (Path) -> Unit) {
        val levels = generateSequence(directory) { it.parent }
            .takeWhile { it.startsWith(outermost) || !Files.exists(it) }
            .toList()
        for (level in levels.asReversed()) {
            val made = createDirectory(level)
            try {
                level.parent?.let(syncDirectory)
            } catch (failure: Throwable) {
                try {
                    // Fails if something has been put into it since.
                    if (made) Files.delete(level)
                } catch (cleanUp: Throwable) {
                    failure.addSuppressed(cleanUp)
                }
                throw failure
            }
        }
    }

    /** Makes [directory] unless it is there; returns whether this call made it. */
    private fun createDirectory(directory: Path): Boolean = try {
        Files.createDirectory(directory)
        true
    } catch (e: FileAlreadyExistsException) {
        if (!Files.isDirectory(directory)) throw e
        false
    }

    /**
     * Stores [content] in [file], through [temporary] beside it: a crash
     * leaves the old file or the new one, and once this returns the new one is
     * durable. If the last step, the directory's sync, fails, the new file is
     * already in place. If anything fails before that, the old file stays,
     * [temporary] is deleted and the directory synced, so that it does not come
     * back after a power loss. The caller gets the first failure; one of that
     * clean-up is among its suppressed exceptions.
     *
     * @param syncFile makes the written temporary file durable before the
     *   rename, or throws an [IOException]. For tests: the stores keep the default.
     */
    fun replace(
        file: Path,
        temporary: Path,
        content: ByteArray,
        syncDirectory: (Path) -> Unit,
        syncFile: (FileDescriptor) -> Unit = VaultFiles::syncFile
    ) {
        try {
            FileOutputStream(temporary.toFile()).use { out ->
                out.write(content)
                syncFile(out.fd)
            }
            Files.move(temporary, file, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING)
        } catch (failure: Throwable) {
            try {
                if (Files.deleteIfExists(temporary)) syncDirectory(file.parent)
            } catch (cleanUp: Throwable) {
                failure.addSuppressed(cleanUp)
            }
            throw failure
        }
        syncDirectory(file.parent)
    }

    /**
     * The JSON object that is all of [file].
     *
     * @throws IOException if the file cannot be read or holds anything else,
     *   or if an object in it, at any depth, names a field twice. The message
     *   carries nothing of the content.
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
        val value = try {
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
        // Android's parser keeps the last value of a name that is there twice.
        if (writtenNames(text) != keptNames(value)) throw IOException("vault file names a field twice")
        return value
    }

    /**
     * How many field names [text], which a parser took, holds: one for each
     * `:` outside a string.
     *
     * @throws IOException if there is anything outside the strings that is not
     *   JSON. Android's parser also takes comments, `=` for `:`, and strings
     *   without quotes or in single ones, which would make the count wrong.
     */
    private fun writtenNames(text: String): Int {
        var names = 0
        var at = 0
        while (at < text.length) {
            val start = at++
            when (text[start]) {
                '"' -> {
                    while (at < text.length && text[at] != '"') at += if (text[at] == '\\') 2 else 1
                    at++
                }
                ':' -> names++
                in JSON_PUNCTUATION, in JSON_WHITESPACE -> Unit
                else -> {
                    while (at < text.length && text[at] !in JSON_PUNCTUATION && text[at] !in JSON_WHITESPACE) at++
                    val literal = text.substring(start, at)
                    if (literal !in JSON_LITERALS && !JSON_NUMBER.matches(literal)) {
                        throw IOException("vault file is not strict JSON")
                    }
                }
            }
        }
        return names
    }

    /** How many fields the objects in [value] have, at every depth. */
    private fun keptNames(value: Any?): Int = when (value) {
        is JSONObject -> value.length() + value.keys().asSequence().sumOf { keptNames(value.opt(it)) }
        is JSONArray -> (0 until value.length()).sumOf { keptNames(value.opt(it)) }
        else -> 0
    }

    private const val JSON_WHITESPACE = " \t\r\n"
    private const val JSON_PUNCTUATION = "{}[],:"
    private val JSON_LITERALS = setOf("true", "false", "null")
    private val JSON_NUMBER = Regex("""-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][-+]?[0-9]+)?""")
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
