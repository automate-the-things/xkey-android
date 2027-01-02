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
import android.widget.ArrayAdapter
import android.widget.Spinner
import com.automatethethings.xkey.crypto.KeyPresence
import com.automatethethings.xkey.crypto.KeystoreManager
import com.automatethethings.xkey.crypto.SoftwareKeyStore
import com.automatethethings.xkey.media.CoSignAcceptance
import com.automatethethings.xkey.media.CoSignParseResult
import com.automatethethings.xkey.media.CoSignPayload
import com.automatethethings.xkey.media.CoSignPayloadError
import com.automatethethings.xkey.media.CoSignRefusal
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
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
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
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.MessageDigest
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.time.Clock
import java.util.Base64

/**
 * A witness's co-sign response is bound to the request it answers by its
 * own data: it names the request's hash and carries the witness's public
 * key, and the owner appends it only to the media whose request QR it
 * answers. A response to file A's request, scanned while file B's request
 * QR is showing, used to be appended to file B.
 */
@RunWith(RobolectricTestRunner::class)
@Config(application = Application::class, sdk = [36])
class CoSignBoundResponseTest {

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
     * The finding's sequence: file A's request QR is shown, file B is
     * selected and its request QR shown, then the witness's response to A's
     * request is scanned. It is refused and file B is left unchanged.
     */
    @Test
    fun aResponseToAnEarlierRequestIsRefusedWhileAnotherRequestShows() {
        val activity = initiator()
        select(activity, fileA)
        generated(activity)
        assertTrue("file A's request QR was not shown", payloads.single().contains(HASH_A))
        select(activity, fileB)
        generated(activity)
        assertTrue("file B's request QR was not shown", payloads.last().contains(HASH_B))

        invoke(activity, "onResponseScanned", response(witness, HASH_A))
        // A refusal appends nothing; an append would land within this window.
        val deadline = System.nanoTime() + 5_000_000_000L
        while (System.nanoTime() < deadline && synchronized(appended) { appended.isEmpty() }) {
            shadowOf(Looper.getMainLooper()).idle()
            Thread.sleep(10)
        }
        assertTrue("file A's co-signature was appended to file B: $appended", synchronized(appended) { appended.isEmpty() })
    }

    /** A response to file B's request while that request is showing is appended to file B. */
    @Test
    fun aResponseToTheShowingRequestIsAppended() {
        val activity = initiator()
        select(activity, fileA)
        generated(activity)
        select(activity, fileB)
        generated(activity)

        invoke(activity, "onResponseScanned", response(witness, HASH_B))
        MainLooperWait.until("the response was never appended") { synchronized(appended) { appended.isNotEmpty() } }
        assertEquals(listOf("B"), appended)
    }

    // -----------------------------------------------------------------
    // The one owner-side check of a response against its request
    // -----------------------------------------------------------------

    @Test
    fun aResponseToTheRequestFromItsOwnKeyIsAccepted() {
        val accepted = accept(response(witness, HASH_A), HASH_A)
        assertTrue("refused: $accepted", accepted is CoSignAcceptance.Accepted)
        assertEquals(fingerprintOf(witness), (accepted as CoSignAcceptance.Accepted).entry.keyFingerprint)
    }

    @Test
    fun aResponseNamingAnotherHashIsRefused() {
        assertEquals(refused(CoSignRefusal.OTHER_REQUEST), accept(response(witness, HASH_A), HASH_B))
    }

    @Test
    fun aResponseWhosePublicKeyIsNotItsFingerprintsIsRefused() {
        val other = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()
        val raw = JSONObject(response(witness, HASH_A)).put("fp", fingerprintOf(other)).toString()
        assertEquals(refused(CoSignRefusal.FINGERPRINT_MISMATCH), accept(raw, HASH_A))
    }

    @Test
    fun aResponseWhoseSignatureIsNotOverTheRequestHashIsRefused() {
        // Signed over B's hash, but naming A's: the signature does not verify over A's.
        val overB = JSONObject(response(witness, HASH_B))
        val raw = JSONObject(response(witness, HASH_A)).put("sig", overB.getString("sig")).toString()
        assertEquals(refused(CoSignRefusal.BAD_SIGNATURE), accept(raw, HASH_A))
    }

    @Test
    fun aResponseWithoutTheHashIsRefusedAsFromAnOlderWitness() {
        val raw = JSONObject(response(witness, HASH_A)).apply { remove("hash") }.toString()
        assertEquals(CoSignPayloadError.WitnessTooOld("hash"), (CoSignPayload.parseResponse(raw) as CoSignParseResult.Failed).error)
    }

    @Test
    fun aResponseWithoutThePublicKeyIsRefusedAsFromAnOlderWitness() {
        val raw = JSONObject(response(witness, HASH_A)).apply { remove("pub") }.toString()
        assertEquals(CoSignPayloadError.WitnessTooOld("pub"), (CoSignPayload.parseResponse(raw) as CoSignParseResult.Failed).error)
    }

    @Test
    fun theWitnessResponseCarriesTheRequestHashAndItsPublicKey() {
        val json = JSONObject(
            CoSignResponse(
                signature = "AAEC",
                fingerprint = fingerprintOf(witness),
                signerName = "witness",
                algorithm = "ES256",
                hash = HASH_A,
                publicKey = Base64.getEncoder().encodeToString(witness.public.encoded)
            ).toJsonString()
        )
        assertEquals(1, json.getInt("v"))
        assertEquals(HASH_A, json.getString("hash"))
        assertEquals(Base64.getEncoder().encodeToString(witness.public.encoded), json.getString("pub"))
    }

    private fun accept(raw: String, requestHash: String): CoSignAcceptance {
        val parsed = CoSignPayload.parseResponse(raw)
        assertTrue("not parsed: $parsed", parsed is CoSignParseResult.Ok)
        return CoSignPayload.acceptResponse((parsed as CoSignParseResult.Ok).value, requestHash, Clock.systemUTC())
    }

    private fun refused(reason: CoSignRefusal) = CoSignAcceptance.Refused(reason)

    private fun fingerprintOf(keys: KeyPair): String =
        MessageDigest.getInstance("SHA-256").digest(keys.public.encoded).joinToString("") { "%02x".format(it) }

    private val witness: KeyPair = KeyPairGenerator.getInstance("EC")
        .apply { initialize(ECGenParameterSpec("secp256r1")) }
        .generateKeyPair()

    /** The response a witness holding [keys] makes to a request for [hash], as raw QR JSON. */
    private fun response(keys: KeyPair, hash: String): String {
        val signature = Signature.getInstance("SHA256withECDSA").apply {
            initSign(keys.private)
            update(hash.chunked(2).map { it.toInt(16).toByte() }.toByteArray())
        }.sign()
        val fingerprint = MessageDigest.getInstance("SHA-256").digest(keys.public.encoded)
            .joinToString("") { "%02x".format(it) }
        return JSONObject().apply {
            put("v", 1)
            put("sig", Base64.getEncoder().encodeToString(signature))
            put("fp", fingerprint)
            put("name", "witness")
            put("alg", "ES256")
            put("hash", hash)
            put("pub", Base64.getEncoder().encodeToString(keys.public.encoded))
        }.toString()
    }

    private fun dataOf(content: String) = ContentAuthenticityData(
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

    /** Shows the selected file's request QR, and waits for it. */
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

    private fun initiator(): CoSignActivity {
        val activity = Robolectric.buildActivity(CoSignActivity::class.java).setup().get()
        val loaded = get(activity, "signingKeysLoaded") as kotlinx.coroutines.CompletableDeferred<*>
        MainLooperWait.until("the screen's signing keys never loaded") { loaded.isCompleted }
        shadowOf(Looper.getMainLooper()).idle()
        val keystore = spyk(KeystoreManager(activity))
        every { keystore.ed25519Prefs() } returns null
        val software = mockk<SoftwareKeyStore>()
        every { software.presence(any()) } returns KeyPresence.ABSENT
        every { keystore.softwareKeys() } returns software
        every { keystore.getPublicKeyDER(KEY_ID, any(), any()) } returns DER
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
    }
}
