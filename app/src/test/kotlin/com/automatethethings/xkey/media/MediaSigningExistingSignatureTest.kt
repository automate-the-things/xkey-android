// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Copyright (c) 2026 Jeremy Hahn
 * Copyright (c) 2026 Automate The Things, LLC
 *
 * This file is part of xkey-android.
 *
 * xkey-android is dual-licensed:
 *
 * 1. GNU Affero General Public License, version 3 only (AGPL-3.0-only)
 *    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
 *
 * 2. Commercial License
 *    Contact licensing@automatethethings.com for commercial licensing options.
 */

package com.automatethethings.xkey.media

import android.app.Application
import androidx.exifinterface.media.ExifInterface
import com.automatethethings.xkey.audit.AuditLogger
import com.automatethethings.xkey.crypto.KeystoreManager
import com.automatethethings.xkey.media.MediaSigningServiceFixture.Capture
import com.automatethethings.xkey.media.MediaSigningServiceFixture.Companion.IMAGES
import com.automatethethings.xkey.media.MediaSigningServiceFixture.Companion.KEY_ID
import com.automatethethings.xkey.media.MediaSigningServiceFixture.Companion.VIDEOS
import io.mockk.coEvery
import io.mockk.verify
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.io.File

/**
 * [MediaSigningService] never replaces signatures a capture already has: it
 * skips a capture with a signature for its content, and leaves one alone
 * whose signature data it cannot read.
 */
@RunWith(RobolectricTestRunner::class)
@Config(application = Application::class, sdk = [36])
class MediaSigningExistingSignatureTest {

    private companion object {
        const val DAMAGED = "{\"version\":1,\"contentHash\":"
    }

    @get:Rule
    val tempFolder = TemporaryFolder()

    private lateinit var fixture: MediaSigningServiceFixture
    private lateinit var privateDir: File
    private var seed = 0

    @Before
    fun setUp() {
        fixture = MediaSigningServiceFixture(tempFolder.newFolder("media"))
        fixture.setUp()
        privateDir = File(tempFolder.root, "private")
        XmpMetadataHelper.privateStore = PrivateSignatureStore(privateDir)
        fixture.start()
        fixture.awaitSigning()
    }

    @After
    fun tearDown() {
        XmpMetadataHelper.privateStore = null
        fixture.tearDown()
    }

    private fun jpeg(withPath: Boolean = true): Capture = fixture.addCapture(
        IMAGES, "IMG_${++seed}.jpg", MediaSigningServiceFixture.jpeg(), "image/jpeg", withPath
    )

    private fun photo(): Capture =
        fixture.addCapture(IMAGES, "IMG_${++seed}.png", MediaSigningServiceFixture.png(seed), "image/png")

    private fun video(): Capture =
        fixture.addCapture(VIDEOS, "VID_${++seed}.mp4", MediaSigningServiceFixture.video(seed), "video/mp4")

    private fun hashOf(capture: Capture): String = AutoSignHash.contentHash(capture.original, capture.mimeType)

    private fun entry(role: SignerRole) = SignatureEntry(
        keyFingerprint = "ab".repeat(32),
        signerName = role.name,
        algorithm = "ES256",
        value = "c2lnbmF0dXJl",
        timestamp = "2026-01-02T03:04:05Z",
        role = role
    )

    /** What a creator and a co-signer left for [contentHash]. */
    private fun coSigned(contentHash: String) = ContentAuthenticityData(
        contentHash = contentHash,
        signatures = listOf(entry(SignerRole.CREATOR), entry(SignerRole.ATTESTOR))
    )

    private fun embed(capture: Capture, comment: String) = ExifInterface(capture.file.path).run {
        setAttribute(ExifInterface.TAG_USER_COMMENT, comment)
        saveAttributes()
    }

    private fun privateEntry(capture: Capture) = File(privateDir, "${hashOf(capture)}.json")

    /** The file, its sidecar and its private entry, as bytes; null for one that is not there. */
    private fun stored(capture: Capture): List<ByteArray?> =
        listOf(capture.file, capture.sidecar, privateEntry(capture)).map { if (it.isFile) it.readBytes() else null }

    /** Runs [action] and asserts that no signature was made for [capture] and nothing of it was written. */
    private fun assertLeftAlone(capture: Capture, action: () -> Unit) {
        val before = stored(capture)
        action()
        assertTrue("no key use", fixture.signCalls.isEmpty())
        before.zip(stored(capture)).forEach { (old, new) -> assertArrayEquals(old, new) }
        verify(exactly = 0) { AuditLogger.logMediaAutoSigned(any(), any(), any()) }
    }

    private fun assertNoAudit() =
        verify(exactly = 0) { AuditLogger.logKeyUsed(any(), any(), any(), any(), any(), any(), any()) }

    /** Exactly one failed key use was audited, with the class name of the error only. */
    private fun assertOneFailure() {
        verify(exactly = 1) { AuditLogger.logKeyUsed(any(), any(), any(), any(), any(), any(), any()) }
        verify(exactly = 1) {
            AuditLogger.logKeyUsed(KEY_ID, any(), any(), "media_auto_sign", false, "JSONException", any())
        }
    }

    private fun assertSkipped(capture: Capture) {
        assertLeftAlone(capture) { fixture.deliver(capture.uri) }
        assertNoAudit()
    }

    /** Two change events leave [capture] alone and record one failure. */
    private fun assertRefused(capture: Capture) {
        assertLeftAlone(capture) {
            fixture.deliver(capture.uri)
            fixture.deliver(capture.uri)
        }
        assertOneFailure()
    }

    private fun assertSignedByEvent(capture: Capture) {
        fixture.deliver(capture.uri)
        val data = XmpMetadataHelper.readSignature(capture.file.path)!!
        assertEquals(hashOf(capture), data.contentHash)
        assertEquals(listOf(SignerRole.CREATOR), data.signatures.map { it.role })
        assertEquals(1, fixture.signCalls.size)
        verify(exactly = 1) { AuditLogger.logMediaAutoSigned(any(), any(), capture.uri.toString()) }
        assertNoAudit()
    }

    // -------------------------------------------------------------------------
    // Already signed
    // -------------------------------------------------------------------------

    @Test
    fun `a change event leaves a co-signed JPEG alone`() {
        val jpeg = jpeg()
        XmpMetadataHelper.writeSignature(jpeg.file.path, coSigned(hashOf(jpeg)))

        assertSkipped(jpeg)
    }

    @Test
    fun `a change event leaves a photo and a video with a co-signed sidecar alone`() {
        listOf(photo(), video()).forEach {
            XmpMetadataHelper.writeSignature(it.file.path, coSigned(hashOf(it)))

            assertSkipped(it)
        }
    }

    @Test
    fun `a content hash in upper case is the same content`() {
        val photo = photo()
        XmpMetadataHelper.writeSignature(photo.file.path, coSigned(hashOf(photo).uppercase()))

        assertSkipped(photo)
    }

    @Test
    fun `a change event leaves a JPEG without a path alone whose signatures are in the private store`() {
        val jpeg = jpeg(withPath = false).apply { writable = false }
        XmpMetadataHelper.privateStore!!.put(coSigned(hashOf(jpeg)))

        assertSkipped(jpeg)
    }

    @Test
    fun `a JPEG whose path does not open is found signed through its URI`() {
        val jpeg = jpeg()
        XmpMetadataHelper.writeSignature(jpeg.file.path, coSigned(hashOf(jpeg)))
        jpeg.path = File(tempFolder.root, "gone/${jpeg.file.name}").path

        assertSkipped(jpeg)
    }

    @Test
    fun `a block for other content does not hide the private entry for this one`() {
        val jpeg = jpeg()
        XmpMetadataHelper.writeSignature(jpeg.file.path, coSigned("00".repeat(32)))
        XmpMetadataHelper.privateStore!!.put(coSigned(hashOf(jpeg)))

        assertSkipped(jpeg)
    }

    @Test
    fun `a damaged sidecar does not hide the private entry`() {
        val video = video()
        video.sidecar.writeText(DAMAGED)
        XmpMetadataHelper.privateStore!!.put(coSigned(hashOf(video)))

        assertSkipped(video)
    }

    /** While the key is used, a copy of the capture is signed into the private store and co-signed. */
    @Test
    fun `signatures stored for the content while the key was used are not replaced`() {
        val jpeg = jpeg(withPath = false).apply { writable = false }
        val stored = coSigned(hashOf(jpeg))
        var uses = 0
        coEvery { anyConstructed<KeystoreManager>().signApproved(any(), any(), any(), any()) } answers {
            uses++
            XmpMetadataHelper.privateStore!!.put(stored)
            MediaSigningServiceFixture.SIGNATURE.copyOf()
        }

        fixture.deliver(jpeg.uri)

        assertEquals("the key was used", 1, uses)
        assertEquals(stored, XmpMetadataHelper.privateStore!!.get(hashOf(jpeg)))
        fixture.assertUnsigned(jpeg)
        verify(exactly = 0) { AuditLogger.logMediaAutoSigned(any(), any(), any()) }
        assertNoAudit()
    }

    // -------------------------------------------------------------------------
    // Signature data that cannot be read
    // -------------------------------------------------------------------------

    @Test
    fun `a change event leaves a damaged sidecar alone and records one failure`() {
        val video = video()
        video.sidecar.writeText(DAMAGED)

        assertRefused(video)
    }

    @Test
    fun `the catch-up leaves a damaged sidecar alone and records one failure`() {
        fixture.timeOut()
        val photo = photo()
        photo.sidecar.writeText(DAMAGED)

        assertLeftAlone(photo) {
            fixture.start()
            fixture.awaitSigning()
            fixture.deliver(photo.uri)
        }
        assertOneFailure()
        assertEquals("the capture is handled", null, fixture.pausedSince())
    }

    @Test
    fun `a change event leaves a JPEG with a damaged block alone and records one failure`() {
        val jpeg = jpeg()
        embed(jpeg, "XKEY_SIG:$DAMAGED")

        assertRefused(jpeg)
    }

    @Test
    fun `a change event leaves a damaged private entry alone and records one failure`() {
        val jpeg = jpeg(withPath = false).apply { writable = false }
        assertTrue(privateDir.mkdirs())
        privateEntry(jpeg).writeText(DAMAGED)

        assertRefused(jpeg)
    }

    // -------------------------------------------------------------------------
    // Nothing to keep
    // -------------------------------------------------------------------------

    @Test
    fun `a file edited after signing is signed`() {
        val photo = photo()
        XmpMetadataHelper.writeSignature(photo.file.path, coSigned("00".repeat(32)))

        assertSignedByEvent(photo)
    }

    @Test
    fun `an empty signature list is signed`() {
        val jpeg = jpeg()
        XmpMetadataHelper.writeSignature(jpeg.file.path, coSigned(hashOf(jpeg)).copy(signatures = emptyList()))

        assertSignedByEvent(jpeg)
    }

    @Test
    fun `a JPEG whose path does not open is signed into the private store`() {
        val jpeg = jpeg()
        jpeg.path = File(tempFolder.root, "gone/${jpeg.file.name}").path
        assertFalse(privateEntry(jpeg).exists())

        fixture.deliver(jpeg.uri)

        assertEquals(1, fixture.signCalls.size)
        assertTrue("the private store must hold the signature", privateEntry(jpeg).isFile)
        assertNoAudit()
    }
}
