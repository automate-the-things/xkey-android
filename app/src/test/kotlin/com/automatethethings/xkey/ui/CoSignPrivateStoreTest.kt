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

import android.app.Application
import android.content.ContentProvider
import android.content.ContentValues
import android.database.Cursor
import android.net.Uri
import android.os.Looper
import android.os.ParcelFileDescriptor
import android.view.View
import android.widget.ArrayAdapter
import android.widget.Spinner
import com.automatethethings.xkey.R
import com.automatethethings.xkey.crypto.KeyPresence
import com.automatethethings.xkey.crypto.KeystoreManager
import com.automatethethings.xkey.crypto.PqcSoftwareKeyStore
import com.automatethethings.xkey.crypto.SoftwareKeyStore
import com.automatethethings.xkey.media.AutoSignHash
import com.automatethethings.xkey.media.CoSignPayload
import com.automatethethings.xkey.media.CoSignResponse
import com.automatethethings.xkey.media.ContentAuthenticityData
import com.automatethethings.xkey.media.MediaSigningServiceFixture
import com.automatethethings.xkey.media.PrivateSignatureStore
import com.automatethethings.xkey.media.SignatureEntry
import com.automatethethings.xkey.media.SignerRole
import com.automatethethings.xkey.media.XmpMetadataHelper
import com.automatethethings.xkey.qr.QrCodeGenerator
import com.automatethethings.xkey.testing.MainLooperWait
import com.automatethethings.xkey.testing.ReleaseMocks
import com.google.android.material.snackbar.Snackbar
import io.mockk.every
import io.mockk.mockk
import io.mockk.mockkObject
import io.mockk.mockkStatic
import io.mockk.spyk
import kotlinx.coroutines.Job
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import java.io.File
import java.io.FileNotFoundException
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger

/**
 * A witness's answer is added where the photo's signature is kept: to the
 * entry in the app's private store when the photo itself has none, and to the
 * photo when it has. The photos are real JPEGs behind a content provider that
 * counts every open for writing.
 */
@RunWith(RobolectricTestRunner::class)
@Config(application = Application::class, sdk = [36])
class CoSignPrivateStoreTest {

    @get:Rule
    val folder = TemporaryFolder()

    @get:Rule
    val releaseMocks = ReleaseMocks()

    /** Serves [photo] at [PHOTO]; a write is counted, and refused while [writable] is false. */
    class PhotoProvider : ContentProvider() {
        override fun onCreate(): Boolean = true

        override fun getType(uri: Uri): String = "image/jpeg"

        override fun openFile(uri: Uri, mode: String): ParcelFileDescriptor {
            if ('w' in mode) {
                writes.incrementAndGet()
                if (!writable) throw FileNotFoundException("no write access to $uri")
            }
            return ParcelFileDescriptor.open(photo, ParcelFileDescriptor.parseMode(mode))
        }

        override fun query(
            uri: Uri,
            projection: Array<out String>?,
            selection: String?,
            selectionArgs: Array<out String>?,
            sortOrder: String?
        ): Cursor? = null

        override fun insert(uri: Uri, values: ContentValues?): Uri? = null

        override fun delete(uri: Uri, selection: String?, selectionArgs: Array<out String>?): Int = 0

        override fun update(
            uri: Uri,
            values: ContentValues?,
            selection: String?,
            selectionArgs: Array<out String>?
        ): Int = 0
    }

    /** Every message the screen showed, in order. */
    private val messages = mutableListOf<String>()

    private lateinit var storeDir: File
    private lateinit var store: PrivateSignatureStore
    private var storeBefore: PrivateSignatureStore? = null

    private val jpeg = MediaSigningServiceFixture.jpeg()
    private val hash = AutoSignHash.contentHash(jpeg, "image/jpeg")

    @Before
    fun setUp() {
        PqcSoftwareKeyStore.clearSharedForTest()
        val platform = mockk<KeyStore>(relaxed = true)
        every { platform.containsAlias(any()) } returns false
        mockkStatic(KeyStore::class)
        every { KeyStore.getInstance(any<String>()) } returns platform
        mockkObject(QrCodeGenerator)
        every { QrCodeGenerator.generate(any(), any()) } answers {
            android.graphics.Bitmap.createBitmap(1, 1, android.graphics.Bitmap.Config.ARGB_8888)
        }
        mockkStatic(Snackbar::class)
        every { Snackbar.make(any<View>(), any<CharSequence>(), any()) } answers {
            synchronized(messages) { messages += secondArg<CharSequence>().toString() }
            callOriginal()
        }

        photo = folder.newFile("photo.jpg").apply { writeBytes(jpeg) }
        writes.set(0)
        writable = true
        Robolectric.setupContentProvider(PhotoProvider::class.java, PHOTO.authority)

        storeDir = folder.newFolder("signatures")
        store = PrivateSignatureStore(storeDir)
        storeBefore = XmpMetadataHelper.privateStore
        XmpMetadataHelper.privateStore = store
    }

    @After
    fun tearDown() {
        XmpMetadataHelper.privateStore = storeBefore
        PqcSoftwareKeyStore.clearSharedForTest()
    }

    /** The photo has no signature data and the store has: the answer joins the stored entry, not the photo. */
    @Test
    fun anAnswerIsAddedToThePrivateEntryAndThePhotoIsNotWritten() {
        store.put(signed(hash))
        val activity = showingRequest()

        answer(activity, hash)
        awaitAdded(activity)

        assertCoSigned(checkNotNull(store.get(hash)))
        assertEquals("the screen shows what is stored", store.get(hash), get(activity, "currentSignatureData"))
        assertPhotoNotWritten(jpeg)
        assertNoTempCopy()
    }

    /** The same witness answers twice: the second answer is refused and stores nothing. */
    @Test
    fun aSecondAnswerOfOneWitnessLeavesThePrivateEntryAsItIs() {
        store.put(signed(hash))
        val activity = showingRequest()
        answer(activity, hash)
        awaitAdded(activity)
        val stored = entryFile(hash).readBytes()
        assertTrue("could not age the stored entry", entryFile(hash).setLastModified(AGED))

        answer(activity, hash)
        awaitMessage(activity.getString(R.string.cosign_duplicate_signer, WITNESS_FINGERPRINT.take(16)))

        assertArrayEquals("the stored entry changed", stored, entryFile(hash).readBytes())
        assertEquals("the stored entry was written again", AGED, entryFile(hash).lastModified())
        assertPhotoNotWritten(jpeg)
        assertNoTempCopy()
    }

    /** The photo now has other content, which has its own entry: the answer is for neither. */
    @Test
    fun anAnswerIsRefusedWhenThePhotoWasReplacedAfterItsRequest() {
        val other = jpeg.copyOf().also { it[it.size - 3] = 0x1F }
        val otherHash = AutoSignHash.contentHash(other, "image/jpeg")
        assertNotEquals("the two photos must differ in content", hash, otherHash)
        store.put(signed(hash))
        store.put(signed(otherHash))
        val activity = showingRequest()
        photo.writeBytes(other)

        answer(activity, hash)
        awaitRefusal(activity, activity.getString(R.string.cosign_error_not_for_media))

        assertEquals(signed(hash), store.get(hash))
        assertEquals(signed(otherHash), store.get(otherHash))
        assertPhotoNotWritten(other)
        assertNoTempCopy()
    }

    /** The stored entry is gone when the answer arrives: there is nothing to add to. */
    @Test
    fun anAnswerIsRefusedWhenNeitherPlaceHasSignatureData() {
        store.put(signed(hash))
        val activity = showingRequest()
        assertTrue("could not remove the stored entry", entryFile(hash).delete())

        answer(activity, hash)
        awaitRefusal(activity, activity.getString(R.string.cosign_no_signature_data))

        assertEquals("something was stored", emptyList<String>(), storeDir.list()!!.toList())
        assertPhotoNotWritten(jpeg)
        assertNoTempCopy()
    }

    /** The photo's own signature data comes first: the private entry for it is left alone. */
    @Test
    fun aPhotoWithItsOwnSignatureDataIsWrittenAndThePrivateEntryIsNot() {
        XmpMetadataHelper.writeSignature(photo.path, signed(hash))
        store.put(signed(hash))
        val activity = showingRequest()

        answer(activity, hash)
        awaitAdded(activity)

        assertCoSigned(checkNotNull(XmpMetadataHelper.readSignature(photo.path)))
        assertEquals("the photo is opened for writing once", 1, writes.get())
        assertEquals(signed(hash), store.get(hash))
        assertNoTempCopy()
    }

    /** A photo that cannot be written fails; its answer does not go to the private entry instead. */
    @Test
    fun aRefusedWriteOfThePhotoDoesNotFallBackToThePrivateEntry() {
        XmpMetadataHelper.writeSignature(photo.path, signed(hash))
        store.put(signed(hash))
        val before = photo.readBytes()
        val activity = showingRequest()
        writable = false

        answer(activity, hash)
        awaitRefusal(activity, "no write access to $PHOTO")

        assertEquals("the write was never tried", 1, writes.get())
        assertArrayEquals("the photo changed", before, photo.readBytes())
        assertEquals(signed(hash), store.get(hash))
        assertNoTempCopy()
    }

    /** Two witnesses answer on two screens at the same time: the stored entry has both. */
    @Test
    fun overlappingAnswersOfTwoWitnessesAreBothKeptInThePrivateEntry() {
        store.put(signed(hash))
        val one = showingRequest()
        val other = showingRequest()

        overlap({ answer(one, hash) }, { answer(other, hash, SECOND_WITNESS, SECOND_NAME) })
        awaitOutcomes(one.getString(R.string.cosign_appended, NAME), one.getString(R.string.cosign_appended, SECOND_NAME))

        assertBothCoSigned(checkNotNull(store.get(hash)))
        assertEquals("only the entry is stored", listOf(entryFile(hash).name), storeDir.list()!!.toList())
        assertPhotoNotWritten(jpeg)
        assertNoTempCopy()
    }

    /** Two witnesses answer on one screen at the same time: the photo's own signature data has both. */
    @Test
    fun overlappingAnswersOfTwoWitnessesAreBothKeptInThePhoto() {
        XmpMetadataHelper.writeSignature(photo.path, signed(hash))
        val activity = showingRequest()

        overlap({ answer(activity, hash) }, { answer(activity, hash, SECOND_WITNESS, SECOND_NAME) })
        awaitOutcomes(
            activity.getString(R.string.cosign_appended, NAME),
            activity.getString(R.string.cosign_appended, SECOND_NAME)
        )

        assertBothCoSigned(checkNotNull(XmpMetadataHelper.readSignature(photo.path)))
        assertEquals("something was stored privately", emptyList<String>(), storeDir.list()!!.toList())
        assertNoTempCopy()
    }

    /** One witness's answer is scanned on two screens at the same time: one is stored, the other is a duplicate. */
    @Test
    fun overlappingAnswersOfOneWitnessStoreOneInThePrivateEntry() {
        store.put(signed(hash))
        val one = showingRequest()
        val other = showingRequest()

        overlap({ answer(one, hash) }, { answer(other, hash) })
        awaitTwoOutcomes(one)

        assertCoSigned(checkNotNull(store.get(hash)))
        assertOneAddedAndOneDuplicate(one)
        assertPhotoNotWritten(jpeg)
        assertNoTempCopy()
    }

    /** The same for a photo with its own signature data, on one screen. */
    @Test
    fun overlappingAnswersOfOneWitnessStoreOneInThePhoto() {
        XmpMetadataHelper.writeSignature(photo.path, signed(hash))
        val activity = showingRequest()

        overlap({ answer(activity, hash) }, { answer(activity, hash) })
        awaitTwoOutcomes(activity)

        assertCoSigned(checkNotNull(XmpMetadataHelper.readSignature(photo.path)))
        assertOneAddedAndOneDuplicate(activity)
        assertEquals("the photo is opened for writing once", 1, writes.get())
        assertNoTempCopy()
    }

    /**
     * Runs [first] and holds its answer between the read of the stored data
     * and the write, starts [second], and lets the first go on once the
     * second has read the data too. With the lock the second cannot read
     * before the first has written, so that wait has a bound.
     */
    private fun overlap(first: () -> Unit, second: () -> Unit) {
        val firstHasRead = CountDownLatch(1)
        val secondHasRead = CountDownLatch(1)
        val firstMayWrite = CountDownLatch(1)
        val reads = AtomicInteger()
        mockkObject(CoSignPayload)
        every { CoSignPayload.appendAttestor(any(), any()) } answers {
            val result = callOriginal()
            if (reads.incrementAndGet() == 1) {
                firstHasRead.countDown()
                check(firstMayWrite.await(MainLooperWait.DEADLINE_MS, TimeUnit.MILLISECONDS)) { "never let go" }
            } else {
                secondHasRead.countDown()
            }
            result
        }
        try {
            first()
            MainLooperWait.until("the first answer never read the stored data") { firstHasRead.count == 0L }
            second()
            secondHasRead.await(OVERLAP_MS, TimeUnit.MILLISECONDS)
        } finally {
            firstMayWrite.countDown()
        }
    }

    private fun awaitOutcomes(vararg texts: String) = texts.forEach { awaitMessage(it) }

    private fun duplicateText(activity: CoSignActivity) =
        activity.getString(R.string.cosign_duplicate_signer, WITNESS_FINGERPRINT.take(16))

    private fun outcomes(activity: CoSignActivity): List<String> {
        val texts = setOf(activity.getString(R.string.cosign_appended, NAME), duplicateText(activity))
        return shown().filter { it in texts }
    }

    private fun awaitTwoOutcomes(activity: CoSignActivity) =
        MainLooperWait.until("the two answers never both ended") { outcomes(activity).size == 2 }

    private fun assertOneAddedAndOneDuplicate(activity: CoSignActivity) = assertEquals(
        "one answer is added and the other refused",
        listOf(activity.getString(R.string.cosign_appended, NAME), duplicateText(activity)).sorted(),
        outcomes(activity).sorted()
    )

    private fun assertBothCoSigned(data: ContentAuthenticityData) {
        assertEquals(hash, data.contentHash)
        assertEquals("the owner's entry changed", CREATOR, data.signatures.first())
        val added = data.signatures.drop(1)
        assertEquals(
            "a co-signature is missing",
            setOf(WITNESS_FINGERPRINT to NAME, SECOND_FINGERPRINT to SECOND_NAME),
            added.map { it.keyFingerprint to it.signerName }.toSet()
        )
        assertEquals(listOf(SignerRole.ATTESTOR, SignerRole.ATTESTOR), added.map { it.role })
    }

    private fun assertCoSigned(data: ContentAuthenticityData) {
        assertEquals(hash, data.contentHash)
        assertEquals("the owner's entry changed", CREATOR, data.signatures.first())
        val added = data.signatures.drop(1).single()
        assertEquals(SignerRole.ATTESTOR, added.role)
        assertEquals(WITNESS_FINGERPRINT, added.keyFingerprint)
        assertEquals(NAME, added.signerName)
    }

    private fun assertPhotoNotWritten(content: ByteArray) {
        assertEquals("the photo was opened for writing", 0, writes.get())
        assertArrayEquals("the photo changed", content, photo.readBytes())
        assertNull("the photo has signature data", XmpMetadataHelper.readSignature(photo.path))
    }

    private fun assertNoTempCopy() {
        val left = RuntimeEnvironment.getApplication().cacheDir.list().orEmpty().filter { it.startsWith("cosign-") }
        assertEquals("the temporary copy was left behind", emptyList<String>(), left)
    }

    private fun shown(): List<String> = synchronized(messages) { messages.toList() }

    private fun awaitAdded(activity: CoSignActivity) {
        val added = MainLooperWait.holds { shownSignatures(activity)?.size == 2 }
        assertTrue("the answer was never added; shown: ${shown()}", added)
    }

    private fun awaitMessage(text: String) =
        MainLooperWait.until("\"$text\" was never shown") { text in shown() }

    private fun awaitRefusal(activity: CoSignActivity, reason: String) {
        val expected = activity.getString(R.string.cosign_append_failed, reason)
        val prefix = activity.getString(R.string.cosign_append_failed, "")
        MainLooperWait.until("the answer was never refused") { shown().any { it.startsWith(prefix) } }
        assertEquals(expected, shown().single { it.startsWith(prefix) })
    }

    private fun entryFile(contentHash: String) = File(storeDir, "$contentHash.json")

    private fun signed(contentHash: String) =
        ContentAuthenticityData(contentHash = contentHash, signatures = listOf(CREATOR))

    private fun shownSignatures(activity: CoSignActivity): List<SignatureEntry>? =
        (get(activity, "currentSignatureData") as ContentAuthenticityData?)?.signatures

    /** The owner's screen with the photo selected and its request QR shown. */
    private fun showingRequest(): CoSignActivity {
        val activity = initiator()
        invoke(activity, "onMediaSelected", PHOTO)
        val load = get(activity, "mediaLoad") as Job
        MainLooperWait.until("the photo's signatures never loaded") { load.isCompleted }
        assertEquals("the photo's signature is not shown", listOf(CREATOR), shownSignatures(activity))
        invoke(activity, "generateInitiatorQR")
        MainLooperWait.until("the request QR was never shown") {
            (get(activity, "qrImageView") as View).visibility == View.VISIBLE
        }
        return activity
    }

    private fun answer(
        activity: CoSignActivity,
        contentHash: String,
        witness: KeyPair = WITNESS,
        name: String = NAME
    ) = invoke(activity, "onResponseScanned", responseTo(contentHash, witness, name))

    private fun invoke(activity: CoSignActivity, name: String, vararg args: Any) {
        val method = CoSignActivity::class.java.declaredMethods.single { it.name == name && it.parameterCount == args.size }
        method.isAccessible = true
        method.invoke(activity, *args)
    }

    private fun initiator(): CoSignActivity {
        val activity = Robolectric.buildActivity(CoSignActivity::class.java).setup().get()
        val loaded = get(activity, "signingKeysLoaded") as Job
        MainLooperWait.until("the screen's signing keys never loaded") { loaded.isCompleted }
        shadowOf(Looper.getMainLooper()).idle()
        val keystore = spyk(KeystoreManager(activity))
        every { keystore.ed25519Prefs() } returns null
        val software = mockk<SoftwareKeyStore>()
        every { software.presence(any()) } returns KeyPresence.ABSENT
        every { keystore.softwareKeys() } returns software
        every { keystore.getPublicKeyDER(KEY_ID, any(), any()) } returns byteArrayOf(1, 2, 3)
        set(activity, "keystoreManager", keystore)
        set(activity, "signingKeyIds", listOf(KEY_ID))
        set(activity, "signingKeyTypes", listOf("signing"))
        set(activity, "signingKeyMaterials", listOf<ByteArray?>(null))
        val spinner = get(activity, "keySpinner") as Spinner
        spinner.adapter = ArrayAdapter(activity, android.R.layout.simple_spinner_item, listOf(KEY_ID))
        spinner.setSelection(0)
        shadowOf(Looper.getMainLooper()).idle()
        return activity
    }

    private fun field(name: String) =
        CoSignActivity::class.java.getDeclaredField(name).apply { isAccessible = true }

    private fun set(target: Any, name: String, value: Any?) = field(name).set(target, value)

    private fun get(target: Any, name: String): Any? = field(name).get(target)

    private companion object {
        const val KEY_ID = "cosign-key"

        /** A file time long past, in whole seconds. */
        const val AGED = 1_000_000_000_000L

        val PHOTO: Uri = Uri.parse("content://com.automatethethings.xkey.test.photos/1")

        /** What the provider serves, and what it was asked to write. */
        @Volatile
        lateinit var photo: File

        @Volatile
        var writable = true
        val writes = AtomicInteger()

        val CREATOR = SignatureEntry(
            keyFingerprint = "c1".repeat(32),
            signerName = "Camera key",
            algorithm = "ES256",
            value = "AAAA",
            timestamp = "2026-01-01T00:00:00Z",
            role = SignerRole.CREATOR
        )

        /** How long the first of two overlapping answers is held for the second to read. */
        const val OVERLAP_MS = 2_000L

        const val NAME = "witness"
        const val SECOND_NAME = "second witness"

        val WITNESS: KeyPair = newKey()
        val WITNESS_FINGERPRINT = CoSignPayload.fingerprint(WITNESS.public.encoded)
        val SECOND_WITNESS: KeyPair = newKey()
        val SECOND_FINGERPRINT = CoSignPayload.fingerprint(SECOND_WITNESS.public.encoded)

        fun newKey(): KeyPair =
            KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()

        /** A witness response genuinely signed over [hash] by [witness], who is called [name]. */
        fun responseTo(hash: String, witness: KeyPair, name: String): String {
            val signature = Signature.getInstance("SHA256withECDSA").run {
                initSign(witness.private)
                update(ByteArray(hash.length / 2) { hash.substring(it * 2, it * 2 + 2).toInt(16).toByte() })
                sign()
            }
            val encoder = java.util.Base64.getEncoder()
            return CoSignResponse(
                signature = encoder.encodeToString(signature),
                fingerprint = CoSignPayload.fingerprint(witness.public.encoded),
                signerName = name,
                algorithm = "ES256",
                hash = hash,
                publicKey = encoder.encodeToString(witness.public.encoded)
            ).toJsonString()
        }
    }
}
