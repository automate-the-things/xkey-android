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

package com.automatethethings.xkey.ui

import android.content.ComponentName
import android.content.ContentProvider
import android.content.ContentValues
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.ProviderInfo
import android.content.res.AssetFileDescriptor
import android.database.Cursor
import android.database.MatrixCursor
import android.net.Uri
import android.os.Bundle
import android.provider.DocumentsContract
import com.automatethethings.xkey.R
import com.automatethethings.xkey.media.ContentAuthenticityData
import com.automatethethings.xkey.media.MediaHasher
import com.automatethethings.xkey.media.SignatureEntry
import com.automatethethings.xkey.media.XmpMetadataHelper
import com.automatethethings.xkey.testing.MainLooperWait
import com.automatethethings.xkey.testing.ReleaseMocks
import io.mockk.every
import io.mockk.mockkObject
import kotlinx.coroutines.CancellationException
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.android.controller.ActivityController
import java.io.File
import java.io.FileNotFoundException
import java.io.IOException
import java.io.InputStream
import java.util.concurrent.atomic.AtomicBoolean

/** An [EmptyProvider] that has a row for every document it is asked for. */
class ListingProvider : EmptyProvider() {
    override fun query(
        uri: Uri,
        projection: Array<out String>?,
        selection: String?,
        selectionArgs: Array<out String>?,
        sortOrder: String?
    ): Cursor = MatrixCursor(arrayOf(DocumentsContract.Document.COLUMN_DOCUMENT_ID)).apply {
        addRow(arrayOf(DocumentsContract.getDocumentId(uri)))
    }
}

/** An [EmptyProvider] that answers every open with no stream. */
class NoStreamProvider : EmptyProvider() {
    override fun openTypedAssetFile(uri: Uri, mimeTypeFilter: String, opts: Bundle?): AssetFileDescriptor? = null
}

/** A provider the viewer can ask for a type; the streams come from the resolver's shadow. */
open class EmptyProvider : ContentProvider() {
    override fun onCreate() = true
    override fun getType(uri: Uri): String? = null
    override fun insert(uri: Uri, values: ContentValues?): Uri? = null
    override fun delete(uri: Uri, selection: String?, selectionArgs: Array<out String>?) = 0
    override fun update(uri: Uri, values: ContentValues?, selection: String?, selectionArgs: Array<out String>?) = 0
    override fun query(
        uri: Uri,
        projection: Array<out String>?,
        selection: String?,
        selectionArgs: Array<out String>?,
        sortOrder: String?
    ): Cursor? = null
}

/**
 * The media viewer when the signatures of a file cannot be read or checked: it
 * says so, and says "no signatures" only of a file that has none.
 */
@RunWith(RobolectricTestRunner::class)
class VerifiedMediaViewerErrorTest : VerifyTestBase() {

    private companion object {
        const val AUTHORITY = "com.example.documents"
        const val VERIFIED_MARK = "✓"
    }

    /** This class mocks objects of its own, beside those of the base class. */
    @get:Rule
    val releaseOwnMocks = ReleaseMocks()

    private val none get() = text(R.string.verified_viewer_no_signatures)
    private val checkFailed get() = text(R.string.verified_viewer_check_failed)

    private val photo get() = File(context.cacheDir, "photo.png")
    private val sidecar get() = File(context.cacheDir, "photo.png.xkeysig")

    private fun view(uri: Uri): ActivityController<*> = open(
        VerifiedMediaViewerActivity::class.java,
        Intent(context, VerifiedMediaViewerActivity::class.java).setDataAndType(uri, "image/png")
    )

    private fun viewPhoto(): ActivityController<*> {
        photo.writeBytes(media)
        return view(Uri.fromFile(photo))
    }

    /** Waits for one of the two texts, so that the wrong one fails at once. */
    private fun assertSays(expected: String, controller: ActivityController<*>) {
        await("the check ends") { shownTexts(controller).any { it == none || it == checkFailed } }
        assertEquals(listOf(expected), shownTexts(controller).filter { it == none || it == checkFailed })
        assertEquals("the audit log", emptyList<Boolean>(), logged.toList())
    }

    private fun signed(): String {
        val signer = newKeyPair()
        storeContact(signer, "signer-1")
        return ContentAuthenticityData(contentHash = contentHash, signatures = listOf(entry(signer))).toJsonString()
    }

    override fun check(signatures: List<SignatureEntry>, text: String, hash: String): ActivityController<*> {
        sidecar.writeText(ContentAuthenticityData(contentHash = hash, signatures = signatures).toJsonString())
        return viewPhoto().also { awaitText(it, text) }
    }

    // --- a file on the device ------------------------------------------

    @Test
    fun `a file with neither signature nor sidecar has no signatures`() = assertSays(none, viewPhoto())

    @Test
    fun `a damaged sidecar could not be checked`() {
        sidecar.writeText("{\"contentHash\": ")

        assertSays(checkFailed, viewPhoto())
    }

    @Test
    fun `a sidecar that cannot be opened could not be checked`() {
        assertTrue("a directory opens for nobody", sidecar.mkdir())

        assertSays(checkFailed, viewPhoto())
    }

    @Test
    fun `an error of the check is no missing signature and is logged by its class`() {
        mockkObject(MediaHasher)
        every { MediaHasher.contentHashMatchesUri(any(), any(), any(), any()) } throws IllegalStateException(SECRET)
        sidecar.writeText(signed())

        val controller = viewPhoto()

        assertSays(checkFailed, controller)
        assertLoggedByClassName(controller)
    }

    @Test
    fun `a cancelled check shows nothing`() {
        val asked = AtomicBoolean()
        mockkObject(MediaHasher)
        every { MediaHasher.contentHashMatchesUri(any(), any(), any(), any()) } answers {
            asked.set(true)
            throw CancellationException(SECRET)
        }
        sidecar.writeText(signed())

        val controller = viewPhoto()
        await("the check starts") { asked.get() }

        val silent = MainLooperWait.holds { shownTexts(controller).none { it == none || it == checkFailed } }
        assertTrue("a cancelled check shows a result", silent)
        assertNothingEscaped()
    }

    @Test
    fun `a signature inside the file is read before a damaged sidecar`() {
        val inside = ContentAuthenticityData.fromJsonString(signed())
        mockkObject(XmpMetadataHelper)
        every { XmpMetadataHelper.readSignatureFromUri(any(), any(), any()) } returns inside
        sidecar.writeText("damaged")

        val controller = viewPhoto()

        awaitText(controller, VERIFIED_MARK)
        assertFalse(holds(controller, checkFailed))
    }

    @Test
    fun `a good sidecar is used although the media itself could not be read`() {
        mockkObject(XmpMetadataHelper)
        every { XmpMetadataHelper.readSignatureFromUri(any(), any(), any()) } throws IOException(SECRET)
        sidecar.writeText(signed())

        val controller = viewPhoto()

        awaitText(controller, VERIFIED_MARK)
        assertFalse(holds(controller, checkFailed))
    }

    @Test
    fun `a signature read from the temporary copy is used although the sidecar is damaged`() {
        val inside = ContentAuthenticityData.fromJsonString(signed())
        mockkObject(XmpMetadataHelper)
        every { XmpMetadataHelper.readSignature(any()) } returns inside
        sidecar.writeText("damaged")

        val controller = viewPhoto()

        awaitText(controller, VERIFIED_MARK)
        assertFalse(holds(controller, checkFailed))
        assertFalse("the copy is deleted", File(context.cacheDir, "verify_temp.png").exists())
    }

    // --- media of a content provider -------------------------------------

    private fun serve(uri: Uri, open: () -> InputStream?) =
        shadowOf(context.contentResolver).registerInputStreamSupplier(uri) { open() }

    /** Makes [AUTHORITY] a documents provider and returns the photo in a tree of it. */
    private fun documentInTree(): Uri {
        registerDocumentsProvider()
        val tree = DocumentsContract.buildTreeDocumentUri(AUTHORITY, "dir")
        return DocumentsContract.buildDocumentUriUsingTree(tree, "dir/photo.png")
            .also { serve(it) { media.inputStream() } }
    }

    private fun registerDocumentsProvider() {
        val name = ComponentName(context, EmptyProvider::class.java)
        val packages = shadowOf(context.packageManager)
        packages.addOrUpdateProvider(
            ProviderInfo().apply {
                packageName = name.packageName
                this.name = name.className
                authority = AUTHORITY
            }
        )
        packages.addIntentFilterForProvider(name, IntentFilter(DocumentsContract.PROVIDER_INTERFACE))
    }

    private fun sidecarOf(document: Uri): Uri =
        DocumentsContract.buildDocumentUriUsingTree(document, "dir/photo.png.xkeysig")

    @Test
    fun `media that cannot be read could not be checked`() {
        val uri = Uri.parse("content://com.example.files/1")
        serve(uri) { throw FileNotFoundException(SECRET) }

        assertSays(checkFailed, view(uri))
    }

    @Test
    fun `media its provider does not open could not be checked`() {
        val uri = Uri.parse("content://com.example.files/1")
        serve(uri) { null }

        assertSays(checkFailed, view(uri))
    }

    @Test
    fun `the sidecar of a document in a tree is still found`() {
        val document = documentInTree()
        val stored = signed()
        serve(sidecarOf(document)) { stored.byteInputStream() }

        awaitText(view(document), VERIFIED_MARK)
    }

    @Test
    fun `a document whose sidecar is missing has no signatures`() {
        val document = documentInTree()
        serve(sidecarOf(document)) { throw FileNotFoundException("no such document") }

        assertSays(none, view(document))
    }

    @Test
    fun `a document whose provider refuses the sidecar address has no signatures`() {
        val document = documentInTree()
        serve(sidecarOf(document)) { throw SecurityException("not a child of the tree") }

        assertSays(none, view(document))
    }

    @Test
    fun `a sidecar document its provider opens without a stream could not be checked`() {
        val document = documentInTree()
        Robolectric.setupContentProvider(NoStreamProvider::class.java, AUTHORITY)
        assertNull(context.contentResolver.openInputStream(sidecarOf(document)))

        assertSays(checkFailed, view(document))
    }

    @Test
    fun `an unexpected error of the sidecar's provider could not be checked`() {
        val document = documentInTree()
        serve(sidecarOf(document)) { throw IllegalStateException(SECRET) }

        val controller = view(document)

        assertSays(checkFailed, controller)
        assertLoggedByClassName(controller)
    }

    @Test
    fun `a refused sidecar document its provider lists could not be checked`() {
        val document = documentInTree()
        Robolectric.setupContentProvider(ListingProvider::class.java, AUTHORITY)
        serve(sidecarOf(document)) { throw SecurityException(SECRET) }

        assertSays(checkFailed, view(document))
    }

    @Test
    fun `a document outside a tree has no signatures`() {
        registerDocumentsProvider()
        val document = DocumentsContract.buildDocumentUri(AUTHORITY, "photo.png")
        serve(document) { media.inputStream() }

        assertSays(none, view(document))
    }

    @Test
    fun `an opened sidecar of a document that cannot be read could not be checked`() {
        val document = documentInTree()
        serve(sidecarOf(document)) {
            object : InputStream() {
                override fun read(): Int = throw IOException("the read failed")
            }
        }

        assertSays(checkFailed, view(document))
    }
}
