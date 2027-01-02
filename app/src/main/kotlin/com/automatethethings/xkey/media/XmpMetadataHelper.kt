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
package com.automatethethings.xkey.media

import android.content.ContentResolver
import android.content.Context
import android.net.Uri
import androidx.exifinterface.media.ExifInterface
import java.io.File
import java.io.FilterInputStream
import java.io.IOException
import java.io.InputStream
import java.nio.file.Files
import java.nio.file.NoSuchFileException
import java.nio.file.StandardCopyOption
import java.util.concurrent.CancellationException
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock

object XmpMetadataHelper {

    private const val XKEY_SIGNATURE_PREFIX = "XKEY_SIG:"

    /** The longest file name, in UTF-8 bytes, on the file systems Android uses. */
    private const val MAX_FILE_NAME_BYTES = 255

    fun writeSignature(filePath: String, data: ContentAuthenticityData) {
        if (MediaHasher.isJpegFile(filePath)) {
            writeExifSignature(filePath, data)
        } else {
            writeSidecarSignature(filePath, data)
        }
    }

    /**
     * The signature of the file at [filePath], embedded or in its sidecar.
     * Null means only that it has none: media that cannot be read, and
     * signature data that is there but cannot be read or parsed, throw.
     */
    fun readSignature(filePath: String): ContentAuthenticityData? = firstFound(
        { readEmbeddedSignature(File(filePath).inputStream(), mimeType = null, name = filePath) },
        { readSidecarSignature(filePath) }
    )

    /**
     * The first value one of [places] has, asked in order. A place that
     * throws does not stop the search; its error comes out only when no
     * place has a value, and then the first one does. A cancellation comes
     * out at once.
     */
    internal fun <T : Any> firstFound(vararg places: () -> T?): T? {
        var firstError: Exception? = null
        for (place in places) {
            try {
                place()?.let { return it }
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                if (firstError == null) firstError = e
            }
        }
        firstError?.let { throw it }
        return null
    }

    /**
     * Opens [file], or returns null when there is no such file. Any other
     * failure throws: [File.exists] would report a refused access as a
     * missing file. A name longer than a file system allows cannot exist.
     */
    internal fun openIfPresent(file: File): InputStream? {
        if (file.name.toByteArray().size > MAX_FILE_NAME_BYTES) return null
        return try {
            Files.newInputStream(file.toPath())
        } catch (_: NoSuchFileException) {
            null
        }
    }

    /**
     * The locks of [withContentLock]. A fixed number, so they need no
     * clean-up; contents that share one only wait for each other.
     */
    private val contentLocks = Array(32) { ReentrantLock() }

    /**
     * Runs [change] while no other thread of the app changes the stored
     * signature data of the content [contentHash] (in upper or lower case),
     * inside the media or in [privateStore]. Every change that depends on
     * what is stored reads, checks and writes in one [change]; otherwise a
     * later write can remove a signature stored in between.
     *
     * The thread that holds the lock may take it again for the same content.
     * [change] is for file work: it cannot suspend, must not wait for the
     * user or the main thread, and must not take the lock of other content.
     */
    fun <T> withContentLock(contentHash: String, change: () -> T): T =
        contentLocks[Math.floorMod(contentHash.lowercase().hashCode(), contentLocks.size)].withLock { change() }

    /** Where [persistSignature] put a signature. */
    enum class SignatureLocation { IN_FILE, PRIVATE_STORE }

    /**
     * Signatures the app could not write into the media itself. Set once
     * per process ([usePrivateStore]); null keeps the store off.
     */
    @Volatile
    internal var privateStore: PrivateSignatureStore? = null

    /** Keeps refused signatures under the app's no-backup files directory. */
    fun usePrivateStore(context: Context) {
        privateStore = PrivateSignatureStore(File(context.noBackupFilesDir, "media-signatures"))
    }

    /**
     * Writes [data] with [writeInFile]; when the write is refused (the
     * app may not write to another app's media) keeps it in
     * [privateStore] instead, keyed by its content hash. Throws when
     * neither holds it, so the caller can audit the failure. It replaces
     * what is there: a caller that must keep it checks first, in the same
     * [withContentLock].
     */
    fun persistSignature(data: ContentAuthenticityData, writeInFile: () -> Unit): SignatureLocation =
        withContentLock(data.contentHash) {
            try {
                writeInFile()
                SignatureLocation.IN_FILE
            } catch (e: Exception) {
                if (e !is IOException && e !is SecurityException) throw e
                val store = privateStore ?: throw IOException("no write access to the media and no private store", e)
                store.put(data)
                SignatureLocation.PRIVATE_STORE
            }
        }

    /**
     * Writes [data] into the JPEG at [uri] through [contentResolver], which
     * reaches files the app may write (its own) without a raw path.
     */
    fun writeSignature(contentResolver: ContentResolver, uri: Uri, data: ContentAuthenticityData) {
        val pfd = contentResolver.openFileDescriptor(uri, "rw")
            ?: throw java.io.FileNotFoundException("cannot open $uri for writing")
        pfd.use {
            val exif = ExifInterface(it.fileDescriptor)
            exif.setAttribute(ExifInterface.TAG_USER_COMMENT, XKEY_SIGNATURE_PREFIX + data.toJsonString())
            exif.saveAttributes()
        }
    }

    /**
     * The signature of the content at [uri], embedded or in [privateStore].
     * The content is a JPEG when [mimeType] or its first bytes say so
     * ([MediaHasher.isJpeg]). Null means only that it has none, as for
     * [readSignature].
     */
    fun readSignatureFromUri(contentResolver: ContentResolver, uri: Uri, mimeType: String?): ContentAuthenticityData? =
        firstFound(
            {
                val stream = contentResolver.openInputStream(uri) ?: throw IOException("the media did not open")
                readEmbeddedSignature(stream, mimeType, name = null)
            },
            { readPrivateSignature(contentResolver, uri) }
        )

    /**
     * A signature [persistSignature] kept for the content at [uri], if any.
     * [readSignatureFromUri] falls back to it, and the co-sign screen adds a
     * co-signature to it when the photo itself has no signature data.
     */
    internal fun readPrivateSignature(contentResolver: ContentResolver, uri: Uri): ContentAuthenticityData? {
        val store = privateStore ?: return null
        if (store.isEmpty()) return null
        val contentHash = try {
            AutoSignHash.contentHashUri(contentResolver, uri)
        } catch (_: AutoSignHash.TooLargeException) {
            // The signer refuses such a JPEG, so the store cannot hold it.
            return null
        }
        return store.get(contentHash)
    }

    /** Adds [entry] to the signature data of the file at [filePath]; throws when it has none. */
    fun appendSignature(filePath: String, entry: SignatureEntry) {
        fun stored() = readSignature(filePath)
            ?: throw IllegalStateException("No existing signature data found to append to")

        // The first read names the content to lock; only the one under the lock is written back.
        val contentHash = stored().contentHash
        withContentLock(contentHash) {
            val existing = stored()
            check(existing.contentHash.equals(contentHash, ignoreCase = true)) {
                "The signature data was replaced by data for other content"
            }
            writeSignature(filePath, existing.copy(signatures = existing.signatures + entry))
        }
    }

    fun getSidecarPath(filePath: String): String = "$filePath.xkeysig"

    private fun writeExifSignature(filePath: String, data: ContentAuthenticityData) {
        val exif = ExifInterface(filePath)
        exif.setAttribute(ExifInterface.TAG_USER_COMMENT, XKEY_SIGNATURE_PREFIX + data.toJsonString())
        exif.saveAttributes()
    }

    /**
     * The signature inside the media [source], which is closed; null when it
     * has none or is no JPEG by [mimeType], [name] and its first bytes.
     */
    private fun readEmbeddedSignature(source: InputStream, mimeType: String?, name: String?): ContentAuthenticityData? =
        source.buffered().use { stream ->
            stream.mark(MediaHasher.JPEG_HEAD_SIZE)
            val head = MediaHasher.readFully(stream, MediaHasher.JPEG_HEAD_SIZE)
            stream.reset()
            if (MediaHasher.isJpeg(mimeType, name, head)) readExifSignature(stream) else null
        }

    private fun readExifSignature(source: InputStream): ContentAuthenticityData? {
        val stream = ErrorKeepingStream(source)
        val comment = ExifInterface(stream).getAttribute(ExifInterface.TAG_USER_COMMENT)
        if (comment == null || !comment.startsWith(XKEY_SIGNATURE_PREFIX)) {
            // A read cut short does not tell that there is no signature.
            stream.error?.let { throw it }
            return null
        }
        return ContentAuthenticityData.fromJsonString(comment.removePrefix(XKEY_SIGNATURE_PREFIX))
    }

    /** Remembers the first read error of [source], because [ExifInterface] swallows it. */
    private class ErrorKeepingStream(source: InputStream) : FilterInputStream(source) {
        var error: IOException? = null
            private set

        override fun read(): Int = keepError { super.read() }
        override fun read(b: ByteArray, off: Int, len: Int): Int = keepError { super.read(b, off, len) }
        override fun skip(n: Long): Long = keepError { super.skip(n) }
        override fun available(): Int = keepError { super.available() }

        private inline fun <T> keepError(read: () -> T): T = try {
            read()
        } catch (e: IOException) {
            if (error == null) error = e
            throw e
        }
    }

    private fun writeSidecarSignature(filePath: String, data: ContentAuthenticityData) {
        File(getSidecarPath(filePath)).writeText(data.toJsonString())
    }

    private fun readSidecarSignature(filePath: String): ContentAuthenticityData? =
        openIfPresent(File(getSidecarPath(filePath)))?.use {
            ContentAuthenticityData.fromJsonString(it.reader().readText())
        }
}

/**
 * Signatures kept in app-private storage, one file per content hash, for
 * media the app may not write to. Verification hashes the content it is
 * shown and looks the hash up here, so a signature survives the file
 * being read-only to the app.
 */
class PrivateSignatureStore(private val dir: File) {

    /**
     * Stores [data] under its content hash, replacing any earlier one. Each
     * call writes a temporary file of its own, so two calls never mix; a
     * caller that adds to the earlier entry reads it in the same
     * [XmpMetadataHelper.withContentLock].
     */
    fun put(data: ContentAuthenticityData) {
        val target = file(data.contentHash)
            ?: throw IllegalArgumentException("content hash is not a SHA-256 hex digest")
        // Asked again after mkdirs: another call may have created it meanwhile.
        if (!dir.isDirectory && !dir.mkdirs() && !dir.isDirectory) throw IOException("cannot create $dir")
        val temp = File.createTempFile("${target.name}.", ".tmp", dir)
        var stored = false
        try {
            temp.writeText(data.toJsonString())
            // Not File.renameTo: it answers only true or false, and with writes at the
            // same time it was seen to refuse a move that Files.move then made.
            Files.move(temp.toPath(), target.toPath(), StandardCopyOption.ATOMIC_MOVE)
            stored = true
        } catch (e: IOException) {
            throw IOException("cannot store signature in $dir", e)
        } finally {
            if (!stored) temp.delete()
        }
    }

    /**
     * The signature stored for [contentHash], or null when there is none. An
     * entry that is there but cannot be read or parsed throws.
     */
    fun get(contentHash: String): ContentAuthenticityData? {
        val entry = file(contentHash) ?: return null
        return XmpMetadataHelper.openIfPresent(entry)?.use {
            ContentAuthenticityData.fromJsonString(it.reader().readText())
        }
    }

    /**
     * True when nothing is stored, so a reader can skip hashing. Throws when
     * the directory is there but cannot be listed.
     */
    fun isEmpty(): Boolean = try {
        Files.newDirectoryStream(dir.toPath()).use { entries ->
            entries.none { it.fileName.toString().endsWith(SUFFIX) }
        }
    } catch (_: NoSuchFileException) {
        true
    }

    private fun file(contentHash: String): File? =
        if (HEX_SHA256.matches(contentHash)) File(dir, contentHash + SUFFIX) else null

    private companion object {
        const val SUFFIX = ".json"
        val HEX_SHA256 = Regex("[0-9a-f]{64}")
    }
}
