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

import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.view.View
import android.widget.CompoundButton
import android.widget.ImageView
import android.widget.Spinner
import android.widget.TextView
import com.automatethethings.xkey.R
import com.automatethethings.xkey.crypto.KeystoreManager
import com.automatethethings.xkey.media.CoSignRequest
import com.automatethethings.xkey.media.ContentAuthenticityData
import com.automatethethings.xkey.settings.MediaSigningSettingsRepository
import com.automatethethings.xkey.storage.entity.KeyEntity
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.android.controller.ActivityController
import org.robolectric.fakes.RoboMenuItem
import org.robolectric.shadows.ShadowDialog
import java.security.KeyPairGenerator

/**
 * The reads behind a button or a choice, on the co-sign, settings, contacts
 * and key detail screens: a failed one is reported, never as "there are no
 * keys", and gives no QR code and nothing on the clipboard.
 */
@RunWith(RobolectricTestRunner::class)
class ActionLoadFailureTest : LoadFailureTestBase() {

    private val noKeys get() = text(R.string.file_operation_no_keys)

    /** Stores a signing key whose material is on this phone. */
    private fun storeSigningKey(keyId: String) = runBlocking {
        real.keyDao().insert(
            KeyEntity(
                keyId = keyId, keyType = "signing", algorithm = "ES256", label = "label-$keyId", keySizeBits = 256,
                source = "local"
            )
        )
        FakeAndroidKeyStore.keys[KeystoreManager.generalKeyAlias(keyId)] =
            KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.generateKeyPair().private
    }

    private fun click(controller: ActivityController<*>, label: Int) {
        views(controller.get().window.decorView).filterIsInstance<TextView>()
            .single { it.isClickable && it.text.toString() == text(label) }
            .performClick()
    }

    private fun field(name: String) = CoSignActivity::class.java.getDeclaredField(name).apply { isAccessible = true }

    private fun keySpinner(controller: ActivityController<CoSignActivity>) =
        field("keySpinner").get(controller.get()) as Spinner

    /** Waits for the co-sign screen's first key read to end. */
    private fun awaitFirstRead(controller: ActivityController<CoSignActivity>) {
        val loaded = field("signingKeysLoaded").get(controller.get()) as CompletableDeferred<*>
        await("the first read of the signing keys has ended") { loaded.isCompleted }
        shadowOf(controller.get().mainLooper).idle()
        assertNothingEscaped()
    }

    private fun openCoSign(): ActivityController<CoSignActivity> =
        open(CoSignActivity::class.java).also {
            awaitFirstRead(it)
            giveSignature(it)
        }

    private fun giveSignature(controller: ActivityController<CoSignActivity>) {
        field("currentSignatureData")
            .set(controller.get(), ContentAuthenticityData(contentHash = "00", signatures = emptyList()))
    }

    private fun scanRequest(controller: ActivityController<CoSignActivity>) {
        val request = CoSignRequest("ab".repeat(32), "SHA-256", "cd".repeat(32)).toJsonString()
        CoSignActivity::class.java.getDeclaredMethod("onRequestScanned", String::class.java)
            .apply { isAccessible = true }
            .invoke(controller.get(), request)
    }

    private fun dialogTexts(): List<String> =
        ShadowDialog.getLatestDialog()?.window?.decorView
            ?.let { root -> views(root).filterIsInstance<TextView>().map { it.text.toString() } }
            ?: emptyList()

    @Test
    fun `co-sign Generate QR after a failed key read says so and reads the keys again`() {
        storeSigningKey("key-2")
        failing = setOf("keys.getAll")
        val controller = openCoSign()

        click(controller, R.string.cosign_generate_qr)
        awaitText(controller, loadFailed)
        assertFalse("a failed read is not an empty key store", noKeys in shownTexts(controller))
        assertLoggedByClassName(controller)
        await("the press read the keys again") { attemptsOf("keys.getAll") == 2 }

        failing = emptySet()
        click(controller, R.string.cosign_generate_qr)
        await("the keys can be chosen") { keySpinner(controller).adapter?.count == 1 }
    }

    @Test
    fun `a co-sign request scanned after a failed key read says so and the next scan reads again`() {
        storeSigningKey("key-2")
        failing = setOf("keys.getAll")
        val controller = openCoSign()

        scanRequest(controller)
        awaitText(controller, loadFailed)
        assertFalse("a failed read is not an empty key store", noKeys in shownTexts(controller))
        assertNull("nothing is approved without a key", ShadowDialog.getLatestDialog())

        failing = emptySet()
        scanRequest(controller)
        await("the request is shown for approval") { text(R.string.cosign_approve_title) in dialogTexts() }
    }

    @Test
    fun `the chosen co-sign key survives a failed key read after a recreation`() {
        storeSigningKey("key-2")
        storeSigningKey("key-3")
        val controller = openCoSign()
        val other = 1 - keySpinner(controller).selectedItemPosition
        keySpinner(controller).setSelection(other)
        val chosen = keySpinner(controller).selectedItem.toString()

        failing = setOf("keys.getAll#2")
        controller.recreate()
        awaitFirstRead(controller)
        giveSignature(controller)
        click(controller, R.string.cosign_generate_qr)

        await("the second read filled the list") { keySpinner(controller).adapter?.count == 2 }
        assertEquals(chosen, keySpinner(controller).selectedItem.toString())
    }

    @Test
    fun `a co-sign screen without keys still says that there are none`() {
        val controller = openCoSign()

        click(controller, R.string.cosign_generate_qr)

        awaitText(controller, noKeys)
    }

    @Test
    fun `a failed read of the own public key gives no co-sign QR`() {
        storeSigningKey("key-2")
        failing = setOf("policy.deletion")
        val controller = openCoSign()

        click(controller, R.string.cosign_generate_qr)

        awaitText(controller, text(R.string.cosign_owner_key_unavailable))
        val qr = field("qrImageView").get(controller.get()) as ImageView
        assertFalse("no QR code is drawn", qr.visibility == View.VISIBLE)
        assertNull(qr.drawable)
        assertLoggedByClassName(controller)
    }

    @Test
    fun `a failed key read leaves the media signing settings as they are`() {
        val settings = MediaSigningSettingsRepository(context)
        runBlocking {
            settings.setAutoSignEnabled(true)
            settings.setSigningKeyId("key-2")
            settings.setSignPhotos(true)
        }
        storeSigningKey("key-2")
        failing = setOf("keys.getAll")
        val controller = open(SettingsActivity::class.java)
        awaitText(controller, loadFailed)
        assertLoggedByClassName(controller)
        // The switches store nothing until the whole screen has loaded.
        val initializing = SettingsActivity::class.java.getDeclaredField("isInitializing").apply { isAccessible = true }
        await("the settings have finished loading") { !initializing.getBoolean(controller.get()) }

        fun switch(label: Int) = views(controller.get().window.decorView).filterIsInstance<CompoundButton>()
            .single { it.text.toString() == text(label) }
        fun stored() = runBlocking { settings.settingsFlow.first() }

        switch(R.string.settings_media_signing_photos).performClick()
        await("the photo switch still works") { !stored().signPhotos }
        switch(R.string.settings_media_signing_auto).performClick()
        await("the main switch still works") { !stored().autoSignEnabled }
        await("the text goes with the key choice") { loadFailed !in shownTexts(controller) }
        assertEquals("the chosen key", "key-2", stored().signingKeyId)
    }

    /** Asks the contacts screen for the own key's QR code and waits for the refusal. */
    private fun assertContactsRefuseTheQr() {
        val controller = open(ContactManagementActivity::class.java)
        controller.get().onOptionsItemSelected(RoboMenuItem(1))

        await("the refusal is shown") { text(R.string.key_public_key_unavailable) in dialogTexts() }
        assertFalse("a failed read is not an empty key store", text(R.string.contact_export_no_keys) in dialogTexts())
        assertLoggedByClassName(controller)
    }

    @Test
    fun `contacts do not say that there is no key to export when the keys were not read`() {
        storeSigningKey("key-2")
        failing = setOf("keys.getAll")
        assertContactsRefuseTheQr()
    }

    @Test
    fun `contacts do not say that there is no key to export when the public key was not read`() {
        storeSigningKey("key-2")
        failing = setOf("policy.deletion")
        assertContactsRefuseTheQr()
    }

    @Test
    fun `a failed read of the public key copies nothing on the key detail screen`() {
        storeSigningKey("key-2")
        failing = setOf("policy.deletion")
        val controller = open(
            KeyDetailActivity::class.java,
            Intent(context, KeyDetailActivity::class.java).putExtra(KeyDetailActivity.EXTRA_KEY_ID, "key-2")
        )
        awaitText(controller, text(R.string.key_action_export_public_key))

        click(controller, R.string.key_action_export_public_key)

        awaitText(controller, text(R.string.key_public_key_unavailable))
        val clipboard = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        assertNull("nothing is copied", clipboard.primaryClip)
        assertTrue("the read was tried", attemptsOf("policy.deletion") > 0)
        assertLoggedByClassName(controller)
    }
}
