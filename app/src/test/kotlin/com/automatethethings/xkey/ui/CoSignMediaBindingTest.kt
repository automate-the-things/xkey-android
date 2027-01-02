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
package com.automatethethings.xkey.ui

import android.app.Application
import android.net.Uri
import android.os.Looper
import android.view.View
import android.view.ViewGroup
import android.widget.ArrayAdapter
import android.widget.ImageView
import android.widget.Spinner
import android.widget.TextView
import com.automatethethings.xkey.R
import com.automatethethings.xkey.crypto.KeyPresence
import com.automatethethings.xkey.crypto.KeystoreManager
import com.automatethethings.xkey.crypto.SoftwareKeyStore
import com.automatethethings.xkey.media.CoSignPayload
import com.automatethethings.xkey.media.CoSignResponse
import com.automatethethings.xkey.media.ContentAuthenticityData
import com.automatethethings.xkey.media.SignatureEntry
import com.automatethethings.xkey.media.XmpMetadataHelper
import com.automatethethings.xkey.qr.QrCodeGenerator
import com.automatethethings.xkey.testing.MainLooperWait
import com.automatethethings.xkey.testing.releaseMocks
import io.mockk.every
import io.mockk.mockk
import io.mockk.mockkObject
import io.mockk.mockkStatic
import io.mockk.spyk
import kotlinx.coroutines.Job
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import java.io.File
import java.io.IOException
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

/**
 * A co-sign request or a witness's co-signature is published only for the
 * media it was made for. The initiator QR's key read suspends; a file
 * selected while it was pending used to let the earlier file's QR show under
 * the newly selected file, and a witness response to that QR was then
 * appended to the newly selected file.
 */
@RunWith(RobolectricTestRunner::class)
@Config(application = Application::class, sdk = [36])
class CoSignMediaBindingTest {

    @get:Rule
    val folder = TemporaryFolder()

    private val payloads = mutableListOf<String>()
    private val appended = mutableListOf<String>()

    private lateinit var fileA: File
    private lateinit var fileB: File

    @Before
    fun setUp() {
        com.automatethethings.xkey.crypto.PqcSoftwareKeyStore.clearSharedForTest()
        val platform = mockk<KeyStore>(relaxed = true)
        every { platform.containsAlias(any()) } returns false
        mockkStatic(KeyStore::class)
        every { KeyStore.getInstance(any<String>()) } returns platform

        fileA = folder.newFile("a.jpg").apply { writeText("A") }
        fileB = folder.newFile("b.jpg").apply { writeText("B") }

        mockkObject(QrCodeGenerator)
        every { QrCodeGenerator.generate(any(), any()) } answers {
            synchronized(payloads) { payloads += firstArg<String>() }
            android.graphics.Bitmap.createBitmap(1, 1, android.graphics.Bitmap.Config.ARGB_8888)
        }
        // Each file's signature data names its own content hash: the file's
        // one byte of content picks it.
        mockkObject(XmpMetadataHelper)
        every { XmpMetadataHelper.readSignatureFromUri(any(), any(), any()) } answers {
            dataOf(File(secondArg<Uri>().path!!).readText())
        }
        every { XmpMetadataHelper.readSignature(any()) } answers { dataOf(File(firstArg<String>()).readText()) }
        every { XmpMetadataHelper.appendSignature(any(), any()) } answers {
            synchronized(appended) { appended += File(firstArg<String>()).readText() }
        }
    }

    @After
    fun tearDown() {
        com.automatethethings.xkey.crypto.PqcSoftwareKeyStore.clearSharedForTest()
        releaseMocks()
    }

    /**
     * The finding: file A's QR read is pending, file B is selected, then the
     * read completes. No QR for A is drawn and no request naming A's hash is
     * made.
     */
    @Test
    fun aKeyReadPendingAcrossAMediaChangePublishesNothing() {
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1)
        val activity = initiator { keystore ->
            every { keystore.getPublicKeyDER(KEY_ID, any(), any()) } answers {
                entered.countDown()
                release.await(30, TimeUnit.SECONDS)
                DER
            }
        }
        select(activity, fileA)
        invoke(activity, "generateInitiatorQR")
        val job = get(activity, "initiatorQrJob") as Job
        assertTrue("the QR's key read never started", entered.await(30, TimeUnit.SECONDS))

        select(activity, fileB)
        release.countDown()
        MainLooperWait.until("the pending QR job never finished") { job.isCompleted }
        shadowOf(Looper.getMainLooper()).idle()

        val qr = get(activity, "qrImageView") as ImageView
        assertNotEquals("file A's QR shows while file B is selected", View.VISIBLE, qr.visibility)
        assertTrue("a request for file A was made after file B was selected: $payloads", payloads.none { HASH_A in it })
    }

    /** With no media change the pending read still publishes its QR. */
    @Test
    fun aKeyReadWithNoMediaChangePublishesTheQr() {
        val release = CountDownLatch(1)
        val activity = initiator { keystore ->
            every { keystore.getPublicKeyDER(KEY_ID, any(), any()) } answers {
                release.await(30, TimeUnit.SECONDS)
                DER
            }
        }
        select(activity, fileA)
        invoke(activity, "generateInitiatorQR")
        val job = get(activity, "initiatorQrJob") as Job
        release.countDown()
        MainLooperWait.until("the QR job never finished") { job.isCompleted }
        shadowOf(Looper.getMainLooper()).idle()

        assertEquals("the selected file's QR is drawn", View.VISIBLE, (get(activity, "qrImageView") as ImageView).visibility)
        assertEquals(1, payloads.size)
        assertTrue("the QR does not name file A's hash", HASH_A in payloads[0])
    }

    /**
     * A witness response to file A's request, scanned while file B is
     * selected, is refused: it is never appended to file B.
     */
    @Test
    fun aResponseToAnotherFilesRequestIsRefused() {
        val activity = initiator { keystore -> every { keystore.getPublicKeyDER(KEY_ID, any(), any()) } returns DER }
        select(activity, fileA)
        generated(activity)
        assertTrue(payloads.single().contains(HASH_A))

        select(activity, fileB)
        invoke(activity, "onResponseScanned", responseTo(HASH_A))
        // A refusal appends nothing; an append would land within this window.
        val deadline = System.nanoTime() + 5_000_000_000L
        while (System.nanoTime() < deadline && synchronized(appended) { appended.isEmpty() }) {
            shadowOf(Looper.getMainLooper()).idle()
            Thread.sleep(10)
        }
        assertTrue("file A's co-signature was appended to file B: $appended", synchronized(appended) { appended.isEmpty() })
    }

    /** A response to the selected file's own request is appended to it. */
    @Test
    fun aResponseToTheSelectedFilesRequestIsAppended() {
        val activity = initiator { keystore -> every { keystore.getPublicKeyDER(KEY_ID, any(), any()) } returns DER }
        select(activity, fileA)
        select(activity, fileB)
        generated(activity)
        assertTrue(payloads.single().contains(HASH_B))

        invoke(activity, "onResponseScanned", responseTo(HASH_B))
        MainLooperWait.until("the response was never appended") { synchronized(appended) { appended.isNotEmpty() } }
        assertEquals(listOf("B"), appended)
    }

    /**
     * A signature read that fails is not "no signatures", and the previous
     * file's signatures do not stay on the card.
     */
    @Test
    fun aFailedSignatureReadReplacesTheCard() {
        val activity = initiator { }
        val signer = SignatureEntry(
            keyFingerprint = "fp", signerName = "signer-1", algorithm = "ES256", value = "sig",
            timestamp = "2026-11-12T00:00:00Z"
        )
        every { XmpMetadataHelper.readSignatureFromUri(any(), any(), any()) } returns
            dataOf("A").copy(signatures = listOf(signer))
        select(activity, fileA)
        assertTrue("file A's hash is on the card", card(activity).any { HASH_A.take(16) in it })

        every { XmpMetadataHelper.readSignatureFromUri(any(), any(), any()) } throws IOException("the read failed")
        select(activity, fileB)

        assertEquals(
            listOf(activity.getString(R.string.verified_viewer_check_failed)),
            card(activity).drop(1)
        )
    }

    /** A response whose media cannot be read is not appended, and the media keeps its bytes. */
    @Test
    fun aResponseIsNotWrittenToMediaThatCannotBeRead() {
        val activity = initiator { keystore -> every { keystore.getPublicKeyDER(KEY_ID, any(), any()) } returns DER }
        select(activity, fileA)
        generated(activity)
        val error = "the stored signature is damaged"
        every { XmpMetadataHelper.readSignature(any()) } throws IOException(error)

        invoke(activity, "onResponseScanned", responseTo(HASH_A))

        val expected = activity.getString(R.string.cosign_append_failed, error)
        MainLooperWait.until("the failed append was never shown") {
            shadowOf(Looper.getMainLooper()).idle()
            texts(activity.window.decorView).any { it == expected }
        }
        assertEquals("nothing is appended", emptyList<String>(), synchronized(appended) { appended.toList() })
        assertEquals("the media is unchanged", "A", fileA.readText())
    }

    /** The texts of the signatures card, its title first. */
    private fun card(activity: CoSignActivity): List<String> =
        texts(get(activity, "signaturesContainer") as View)

    private fun texts(view: View): List<String> = when (view) {
        is TextView -> listOf(view.text.toString())
        is ViewGroup -> (0 until view.childCount).flatMap { texts(view.getChildAt(it)) }
        else -> emptyList()
    }

    private fun dataOf(content: String) =ContentAuthenticityData(
        contentHash = if (content == "A") HASH_A else HASH_B,
        signatures = listOf<SignatureEntry>()
    )

    /** Selects [file] as the user would, and waits for its signature read. */
    private fun select(activity: CoSignActivity, file: File) {
        invoke(activity, "onMediaSelected", Uri.fromFile(file))
        val load = get(activity, "mediaLoad") as Job
        MainLooperWait.until("the media's signatures never loaded") { load.isCompleted }
        shadowOf(Looper.getMainLooper()).idle()
    }

    private fun generated(activity: CoSignActivity) {
        invoke(activity, "generateInitiatorQR")
        MainLooperWait.until("Generate QR never finished") {
            (get(activity, "initiatorQrJob") as Job?)?.isCompleted != false
        }
        shadowOf(Looper.getMainLooper()).idle()
    }

    private fun invoke(activity: CoSignActivity, name: String, vararg args: Any) {
        val method = CoSignActivity::class.java.declaredMethods.single { it.name == name && it.parameterCount == args.size }
        method.isAccessible = true
        method.invoke(activity, *args)
    }

    private fun initiator(stub: (KeystoreManager) -> Unit): CoSignActivity {
        val activity = Robolectric.buildActivity(CoSignActivity::class.java).setup().get()
        val loaded = get(activity, "signingKeysLoaded") as kotlinx.coroutines.CompletableDeferred<*>
        MainLooperWait.until("the screen's signing keys never loaded") { loaded.isCompleted }
        shadowOf(Looper.getMainLooper()).idle()
        val keystore = spyk(KeystoreManager(activity))
        every { keystore.ed25519Prefs() } returns null
        val software = mockk<SoftwareKeyStore>()
        every { software.presence(any()) } returns KeyPresence.ABSENT
        every { keystore.softwareKeys() } returns software
        stub(keystore)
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
        val DER = byteArrayOf(1, 2, 3)
        val HASH_A = "a".repeat(64)
        val HASH_B = "b".repeat(64)
        private val WITNESS: KeyPair =
            KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()

        /** A witness response genuinely signed over [hash] by [WITNESS]. */
        fun responseTo(hash: String): String {
            val signature = Signature.getInstance("SHA256withECDSA").run {
                initSign(WITNESS.private)
                update(ByteArray(hash.length / 2) { hash.substring(it * 2, it * 2 + 2).toInt(16).toByte() })
                sign()
            }
            val encoder = java.util.Base64.getEncoder()
            return CoSignResponse(
                signature = encoder.encodeToString(signature),
                fingerprint = CoSignPayload.fingerprint(WITNESS.public.encoded),
                signerName = "witness",
                algorithm = "ES256",
                hash = hash,
                publicKey = encoder.encodeToString(WITNESS.public.encoded)
            ).toJsonString()
        }
    }
}
