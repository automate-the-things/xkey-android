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
package com.automatethethings.xkey.media

import android.content.ContentResolver
import android.net.Uri
import androidx.exifinterface.media.ExifInterface
import com.automatethethings.xkey.testing.ReleaseMocks
import io.mockk.every
import io.mockk.mockk
import org.json.JSONException
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import java.io.File
import java.io.IOException
import java.io.InputStream
import java.io.SequenceInputStream
import java.util.concurrent.CancellationException

/**
 * Unit tests for the file-type routing and the failure branches of
 * [XmpMetadataHelper]'s sidecar path.
 *
 * `XmpMetadataHelperTest` proves the happy path for `.mp4` and `.png`; the JPEG
 * / EXIF half lives in `XmpMetadataHelperInstrumentedTest` because it needs a
 * real encoder. What is left, and what this suite covers, is:
 *
 *  - every extension the internal mime-type table knows (`.webp`, `.mkv`,
 *    `.mov`) plus the unknown-extension fallback, since an unrecognised file
 *    must still get a sidecar rather than being silently dropped;
 *  - extension matching being case-insensitive, so a `.MOV` from a camera app
 *    is routed the same way as a `.mov`;
 *  - the reader's failure branches: null means only that there is no sidecar.
 *    A corrupt or unreadable one throws, so no caller can report a signature
 *    it could not read as "unsigned".
 *
 * The errors of the signature inside a JPEG are here too; Robolectric gives
 * [ExifInterface] what it needs to write the fixtures.
 *
 * Everything is written under a [TemporaryFolder], so no state outlives a test.
 */
@RunWith(RobolectricTestRunner::class)
class XmpMetadataHelperSidecarBranchTest {

    @get:Rule
    val releaseMocks = ReleaseMocks()

    @get:Rule
    val tempFolder = TemporaryFolder()

    private fun sampleData(hash: String = "a".repeat(64)) = ContentAuthenticityData(
        contentHash = hash,
        signatures = listOf(
            SignatureEntry(
                keyFingerprint = "SHA256:testfp",
                signerName = "Alice",
                algorithm = "ES256",
                value = "MEUCIQD",
                timestamp = "2026-01-15T10:30:00Z",
                role = SignerRole.CREATOR
            )
        )
    )

    /** Creates an empty media file of the given name and returns its path. */
    private fun mediaFile(name: String): String {
        val file = tempFolder.newFile(name)
        file.writeBytes(ByteArray(32))
        return file.absolutePath
    }

    private fun sidecarOf(path: String) = File(XmpMetadataHelper.getSidecarPath(path))

    // -------------------------------------------------------------------------
    // File-type routing
    // -------------------------------------------------------------------------

    @Test
    fun `every non-JPEG media type round-trips through a sidecar`() {
        val names = listOf(
            "clip.webp", "clip.mkv", "clip.mov", "clip.mp4", "clip.png",
            "clip.heic", "clip", "clip.tar.gz"
        )

        for (name in names) {
            val path = mediaFile(name)
            val data = sampleData(hash = name.hashCode().toString().padStart(64, '0'))

            XmpMetadataHelper.writeSignature(path, data)

            assertTrue("$name must be signed via a sidecar", sidecarOf(path).exists())
            assertEquals(name, data.contentHash, XmpMetadataHelper.readSignature(path)!!.contentHash)
        }
    }

    @Test
    fun `an uppercase extension is routed like its lowercase form`() {
        val upper = mediaFile("CLIP.MOV")

        XmpMetadataHelper.writeSignature(upper, sampleData(hash = "b".repeat(64)))

        assertTrue(sidecarOf(upper).exists())
        assertEquals("b".repeat(64), XmpMetadataHelper.readSignature(upper)!!.contentHash)
    }

    @Test
    fun `getSidecarPath only appends and never rewrites the name`() {
        assertEquals("/a/b/c.mov.xkeysig", XmpMetadataHelper.getSidecarPath("/a/b/c.mov"))
        assertEquals("/a/b/c.xkeysig", XmpMetadataHelper.getSidecarPath("/a/b/c"))
        assertEquals(
            "a sidecar of a sidecar is still just an append",
            "/a/b/c.mp4.xkeysig.xkeysig",
            XmpMetadataHelper.getSidecarPath("/a/b/c.mp4.xkeysig")
        )
        assertEquals("/a/my clip.mp4.xkeysig", XmpMetadataHelper.getSidecarPath("/a/my clip.mp4"))
    }

    // -------------------------------------------------------------------------
    // Reader failure branches
    // -------------------------------------------------------------------------

    @Test
    fun `a sidecar holding malformed JSON is a read error`() {
        val path = mediaFile("corrupt.mp4")
        for (damaged in listOf("{ this is not json", "", "{}")) {
            sidecarOf(path).writeText(damaged)

            assertThrows(damaged, JSONException::class.java) { XmpMetadataHelper.readSignature(path) }
        }
    }

    @Test
    fun `a sidecar that cannot be read is a read error`() {
        // A directory occupying the sidecar path: it is there, but no file.
        val path = mediaFile("blocked.mp4")
        tempFolder.newFolder("blocked.mp4.xkeysig")

        assertThrows(IOException::class.java) { XmpMetadataHelper.readSignature(path) }
    }

    @Test
    fun `a sidecar name too long for the file system is no signature`() {
        // The media's name has 254 bytes, its sidecar's would have 262.
        assertNull(XmpMetadataHelper.readSignature(mediaFile("a".repeat(250) + ".mp4")))
        // 132 characters but 256 bytes.
        assertNull(XmpMetadataHelper.openIfPresent(File(tempFolder.root, "é".repeat(124) + ".xkeysig")))
    }

    @Test
    fun `media that cannot be read is a read error`() {
        assertThrows(IOException::class.java) {
            XmpMetadataHelper.readSignature(File(tempFolder.root, "absent.jpg").path)
        }
        assertThrows(IOException::class.java) { XmpMetadataHelper.readSignature(tempFolder.newFolder("dir.mp4").path) }
    }

    // -------------------------------------------------------------------------
    // The signature inside a JPEG
    // -------------------------------------------------------------------------

    /** A JPEG with [comment] as its EXIF user comment. */
    private fun jpegFile(name: String, comment: String?): File = tempFolder.newFile(name).also { file ->
        file.writeBytes(MediaSigningServiceFixture.jpeg())
        ExifInterface(file.path).apply {
            setAttribute(ExifInterface.TAG_USER_COMMENT, comment)
            saveAttributes()
        }
    }

    private fun readFromUri(open: () -> InputStream?): ContentAuthenticityData? {
        val resolver = mockk<ContentResolver> { every { openInputStream(any()) } answers { open() } }
        return XmpMetadataHelper.readSignatureFromUri(resolver, Uri.parse("content://media/1"), "image/jpeg")
    }

    /** Gives [data], then fails where the stream would end. */
    private fun cutShort(data: ByteArray): InputStream = SequenceInputStream(
        data.inputStream(),
        object : InputStream() {
            override fun read(): Int = throw IOException("the source failed")
        }
    )

    @Test
    fun `a damaged signature inside a JPEG is a read error`() {
        val jpeg = jpegFile("damaged.jpg", "XKEY_SIG:{ damaged")

        assertThrows(JSONException::class.java) { XmpMetadataHelper.readSignature(jpeg.path) }
        assertThrows(JSONException::class.java) { readFromUri { jpeg.inputStream() } }
    }

    @Test
    fun `a good sidecar is returned although the signature inside the JPEG is damaged`() {
        val jpeg = jpegFile("both.jpg", "XKEY_SIG:{ damaged")
        sidecarOf(jpeg.path).writeText(sampleData().toJsonString())

        assertEquals(sampleData(), XmpMetadataHelper.readSignature(jpeg.path))
    }

    @Test
    fun `a JPEG without a signature and a file that is no image are no signature`() {
        val images = listOf(
            jpegFile("plain.jpg", null),
            jpegFile("foreign.jpg", "taken with a camera"),
            File(mediaFile("no-image.jpg")),
            tempFolder.newFile("empty.jpg")
        )

        for (image in images) {
            assertNull(image.name, XmpMetadataHelper.readSignature(image.path))
            assertNull(image.name, readFromUri { image.inputStream() })
        }
    }

    @Test
    fun `a JPEG whose stream fails before a signature is found is a read error`() {
        val start = MediaSigningServiceFixture.jpeg().copyOf(8)

        val thrown = assertThrows(IOException::class.java) { readFromUri { cutShort(start) } }

        assertEquals("the source failed", thrown.message)
    }

    @Test
    fun `a signature read before the stream fails is returned`() {
        val signed = jpegFile("signed.jpg", "XKEY_SIG:" + sampleData().toJsonString()).readBytes()

        assertEquals(sampleData(), readFromUri { cutShort(signed) })
    }

    // -------------------------------------------------------------------------
    // The order of places
    // -------------------------------------------------------------------------

    @Test
    fun `a value in a later place wins over an earlier error`() {
        assertEquals("b", XmpMetadataHelper.firstFound({ throw IOException("first") }, { null }, { "b" }, { "c" }))
    }

    @Test
    fun `the first error comes out when no place has a value`() {
        val thrown = assertThrows(IOException::class.java) {
            XmpMetadataHelper.firstFound<String>({ null }, { throw IOException("first") }, { error("second") })
        }

        assertEquals("first", thrown.message)
        assertNull(XmpMetadataHelper.firstFound<String>({ null }, { null }))
    }

    @Test
    fun `a cancellation stops the search at once`() {
        assertThrows(CancellationException::class.java) {
            XmpMetadataHelper.firstFound({ throw CancellationException("stopped") }, { "b" })
        }
    }

    @Test
    fun `readSignature does not create a sidecar as a side effect`() {
        val path = mediaFile("readonly.mp4")

        assertNull(XmpMetadataHelper.readSignature(path))

        assertFalse(sidecarOf(path).exists())
    }

    // -------------------------------------------------------------------------
    // appendSignature
    // -------------------------------------------------------------------------

    @Test
    fun `appendSignature refuses a corrupt sidecar`() {
        val path = mediaFile("corrupt-append.mp4")
        sidecarOf(path).writeText("not a manifest")

        assertThrows(JSONException::class.java) {
            XmpMetadataHelper.appendSignature(
                path,
                SignatureEntry(
                    keyFingerprint = "fp",
                    signerName = null,
                    algorithm = "ES256",
                    value = "sig",
                    timestamp = "2026-01-01T00:00:00Z"
                )
            )
        }

        assertEquals("nothing is written", "not a manifest", sidecarOf(path).readText())
    }

    @Test
    fun `appendSignature refuses media without a signature`() {
        val path = mediaFile("unsigned-append.mp4")

        assertThrows(IllegalStateException::class.java) {
            XmpMetadataHelper.appendSignature(path, sampleData().signatures.single())
        }

        assertFalse(sidecarOf(path).exists())
    }

    @Test
    fun `appendSignature accumulates co-signers in order`() {
        val path = mediaFile("cosign.mkv")
        XmpMetadataHelper.writeSignature(path, sampleData(hash = "c".repeat(64)))

        XmpMetadataHelper.appendSignature(
            path,
            SignatureEntry("fp-w", "Bob", "ES256", "sig-w", "2026-01-02T00:00:00Z", SignerRole.WITNESS)
        )
        XmpMetadataHelper.appendSignature(
            path,
            SignatureEntry("fp-a", "Carol", "ES384", "sig-a", "2026-01-03T00:00:00Z", SignerRole.ATTESTOR)
        )

        val read = XmpMetadataHelper.readSignature(path)!!
        assertEquals("the content hash is never rewritten", "c".repeat(64), read.contentHash)
        assertEquals(3, read.signatures.size)
        assertEquals(listOf("SHA256:testfp", "fp-w", "fp-a"), read.signatures.map { it.keyFingerprint })
        assertEquals(
            listOf(SignerRole.CREATOR, SignerRole.WITNESS, SignerRole.ATTESTOR),
            read.signatures.map { it.role }
        )
    }
}
