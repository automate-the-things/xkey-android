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
package com.automatethethings.xkey.media

import android.content.ContentResolver
import android.content.Context
import android.net.Uri
import androidx.exifinterface.media.ExifInterface
import java.io.File
import java.io.IOException
import java.io.InputStream
import java.nio.file.Files
import java.nio.file.NoSuchFileException
import java.util.concurrent.CancellationException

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
     * Null means only that it has none: signature data that is there but
     * cannot be read or parsed throws.
     */
    fun readSignature(filePath: String): ContentAuthenticityData? = firstFound(
        { if (MediaHasher.isJpegFile(filePath)) readExifSignature(filePath) else null },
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
     * Writes [data] with [writeInFile]; when the write is refused (on API
     * 30+ the app may not write to another app's media) keeps it in
     * [privateStore] instead, keyed by its content hash. Throws when
     * neither holds it, so the caller can audit the failure.
     */
    fun persistSignature(data: ContentAuthenticityData, writeInFile: () -> Unit): SignatureLocation {
        try {
            writeInFile()
            return SignatureLocation.IN_FILE
        } catch (e: Exception) {
            if (e !is IOException && e !is SecurityException) throw e
            val store = privateStore ?: throw IOException("no write access to the media and no private store", e)
            store.put(data)
            return SignatureLocation.PRIVATE_STORE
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
     * The signature embedded in the content at [uri]. The content is a JPEG
     * when [mimeType] or its first bytes say so ([MediaHasher.isJpeg]).
     */
    fun readSignatureFromUri(contentResolver: ContentResolver, uri: Uri, mimeType: String?): ContentAuthenticityData? {
        try {
            contentResolver.openInputStream(uri)?.buffered()?.use { stream ->
                stream.mark(MediaHasher.JPEG_HEAD_SIZE)
                val head = MediaHasher.readFully(stream, MediaHasher.JPEG_HEAD_SIZE)
                stream.reset()
                if (MediaHasher.isJpeg(mimeType, head = head)) readExifSignatureFromStream(stream)?.let { return it }
            }
        } catch (_: Exception) { }
        return readPrivateSignature(contentResolver, uri)
    }

    /** A signature [persistSignature] kept for the content at [uri], if any. */
    private fun readPrivateSignature(contentResolver: ContentResolver, uri: Uri): ContentAuthenticityData? {
        val store = privateStore ?: return null
        if (store.isEmpty()) return null
        return try {
            store.get(AutoSignHash.contentHashUri(contentResolver, uri))
        } catch (_: Exception) {
            null
        }
    }

    fun appendSignature(filePath: String, entry: SignatureEntry) {
        val existing = readSignature(filePath)
        if (existing != null) {
            val updated = existing.copy(signatures = existing.signatures + entry)
            writeSignature(filePath, updated)
        } else {
            throw IllegalStateException("No existing signature data found to append to")
        }
    }

    fun getSidecarPath(filePath: String): String = "$filePath.xkeysig"

    private fun writeExifSignature(filePath: String, data: ContentAuthenticityData) {
        val exif = ExifInterface(filePath)
        exif.setAttribute(ExifInterface.TAG_USER_COMMENT, XKEY_SIGNATURE_PREFIX + data.toJsonString())
        exif.saveAttributes()
    }

    private fun readExifSignature(filePath: String): ContentAuthenticityData? {
        return try {
            val exif = ExifInterface(filePath)
            val comment = exif.getAttribute(ExifInterface.TAG_USER_COMMENT) ?: return null
            if (!comment.startsWith(XKEY_SIGNATURE_PREFIX)) return null
            ContentAuthenticityData.fromJsonString(comment.removePrefix(XKEY_SIGNATURE_PREFIX))
        } catch (_: Exception) {
            null
        }
    }

    private fun readExifSignatureFromStream(inputStream: InputStream): ContentAuthenticityData? {
        return try {
            val exif = ExifInterface(inputStream)
            val comment = exif.getAttribute(ExifInterface.TAG_USER_COMMENT) ?: return null
            if (!comment.startsWith(XKEY_SIGNATURE_PREFIX)) return null
            ContentAuthenticityData.fromJsonString(comment.removePrefix(XKEY_SIGNATURE_PREFIX))
        } catch (_: Exception) {
            null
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

    /** Stores [data] under its content hash, replacing any earlier one. */
    fun put(data: ContentAuthenticityData) {
        val target = file(data.contentHash)
            ?: throw IllegalArgumentException("content hash is not a SHA-256 hex digest")
        if (!dir.isDirectory && !dir.mkdirs()) throw IOException("cannot create $dir")
        val temp = File(dir, "${target.name}.tmp")
        temp.writeText(data.toJsonString())
        if (!temp.renameTo(target)) {
            temp.delete()
            throw IOException("cannot store signature in $dir")
        }
    }

    /** The signature stored for [contentHash], or null. */
    fun get(contentHash: String): ContentAuthenticityData? {
        val f = file(contentHash) ?: return null
        if (!f.isFile) return null
        return try {
            ContentAuthenticityData.fromJsonString(f.readText())
        } catch (_: Exception) {
            null
        }
    }

    /** True when nothing is stored, so a reader can skip hashing. */
    fun isEmpty(): Boolean = dir.list()?.none { it.endsWith(SUFFIX) } ?: true

    private fun file(contentHash: String): File? =
        if (HEX_SHA256.matches(contentHash)) File(dir, contentHash + SUFFIX) else null

    private companion object {
        const val SUFFIX = ".json"
        val HEX_SHA256 = Regex("[0-9a-f]{64}")
    }
}
