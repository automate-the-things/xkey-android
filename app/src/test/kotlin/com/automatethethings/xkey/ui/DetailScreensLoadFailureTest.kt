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

import android.app.Activity
import android.content.Intent
import android.os.Looper
import android.view.View
import android.widget.CheckBox
import android.widget.RadioButton
import com.automatethethings.xkey.R
import com.automatethethings.xkey.storage.entity.KeyEntity
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.ParameterizedRobolectricTestRunner
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.android.controller.ActivityController
import com.automatethethings.xkey.storage.entity.SharingPolicyType as StoredSharingPolicy

/**
 * The detail screens when their row cannot be read: they stay open and say
 * so, and only a row that is gone closes them.
 */
@RunWith(ParameterizedRobolectricTestRunner::class)
class DetailScreensLoadFailureTest(private val screen: Screen) : LoadFailureTestBase() {

    /** A screen of the table; [rereads] if it reads again when it is started again. */
    class Screen(
        val type: Class<out Activity>,
        val read: String,
        val extra: String,
        val id: String,
        val rereads: Boolean = true,
        val shown: String = ROW
    ) {
        override fun toString(): String = type.simpleName
    }

    companion object {
        @JvmStatic
        @ParameterizedRobolectricTestRunner.Parameters(name = "{0}")
        fun screens(): List<Array<Any>> = listOf(
            Screen(
                CertificateDetailActivity::class.java, "certificates.getBySerial",
                CertificateDetailActivity.EXTRA_SERIAL_NUMBER, "1", rereads = false
            ),
            Screen(KeyDetailActivity::class.java, "keys.observeByKeyId", KeyDetailActivity.EXTRA_KEY_ID, "key-1"),
            Screen(
                PasskeyDetailActivity::class.java, "keys.getByKeyId", PasskeyDetailActivity.EXTRA_KEY_ID, "key-1"
            ),
            Screen(
                PivSlotDetailActivity::class.java, "piv.getBySlotId", PivSlotDetailActivity.EXTRA_SLOT_ID, "9A",
                shown = "ECDSA P-256"
            ),
            Screen(
                OathCredentialDetailActivity::class.java, "oath.getByOathId",
                OathCredentialDetailActivity.EXTRA_OATH_ID, "oath-1"
            )
        ).map { arrayOf(it) }
    }

    private fun openScreen(): ActivityController<*> =
        open(screen.type, Intent(context, screen.type).putExtra(screen.extra, screen.id))

    /** Returns to the screen: it reads again, or starts no new read if it does not [Screen.rereads]. */
    private fun restart(controller: ActivityController<*>) {
        if (screen.rereads) return returnAndReadAgain(controller, screen.read)
        val before = attemptsOf(screen.read)
        returnTo(controller)
        shadowOf(Looper.getMainLooper()).idle()
        assertEquals("the screen starts no new read", before, attemptsOf(screen.read))
    }

    /** What makes the screen read its row again. */
    private fun readAgain(controller: ActivityController<*>) {
        if (screen.rereads) restart(controller) else controller.recreate()
    }

    @Test
    fun `a failed read shows the text on the open screen`() {
        store()
        failing = setOf(screen.read)

        val controller = openScreen()
        awaitText(controller, loadFailed)

        assertFalse("a failed read is not a deletion", controller.get().isFinishing)
        assertLoggedByClassName(controller)
    }

    @Test
    fun `a row that is gone closes the screen`() {
        val controller = openScreen()

        await("the screen closes") { controller.get().isFinishing }
    }

    @Test
    fun `the next successful read shows the row and removes the text`() {
        store()
        failing = setOf(screen.read)
        val controller = openScreen()
        awaitText(controller, loadFailed)
        failing = emptySet()

        readAgain(controller)
        awaitText(controller, screen.shown)

        await("the text is gone") { loadFailed !in shownTexts(controller) }
    }

    @Test
    fun `a row that was shown stays when a later read fails`() {
        store()
        val controller = openScreen()
        awaitText(controller, screen.shown)
        failing = setOf(screen.read)

        restart(controller)
        if (screen.rereads) awaitText(controller, loadFailed)

        assertTrue("the row stays", shownTexts(controller).any { screen.shown in it })
        assertFalse(controller.get().isFinishing)
        assertEquals(if (screen.rereads) 1 else 0, shownTexts(controller).count { it == loadFailed })
    }
}

/** Stores [ROW]'s key as shared with selected devices. */
private fun LoadFailureTestBase.sharedKey(insert: suspend (KeyEntity) -> Unit) = runBlocking {
    insert(
        KeyEntity(
            keyId = "key-1", keyType = "fido2", algorithm = "ES256", label = "my-row", keySizeBits = 256,
            source = "xkmsd", shareable = true, sharingPolicy = StoredSharingPolicy.SELECTED_PEERS
        )
    )
}

/** The key detail screen when only the devices the key is shared with cannot be read. */
@RunWith(RobolectricTestRunner::class)
class SharingCardLoadFailureTest : LoadFailureTestBase() {

    private fun openKey(): ActivityController<*> {
        sharedKey { real.keyDao().insert(it) }
        return open(
            KeyDetailActivity::class.java,
            Intent(context, KeyDetailActivity::class.java).putExtra(KeyDetailActivity.EXTRA_KEY_ID, "key-1")
        )
    }

    @Test
    fun `unread devices are neither none nor zero and the rest of the key is shown`() {
        failing = setOf("sharing.getAllowedPeersForKey")

        val controller = openKey()
        awaitText(controller, loadFailed)

        val texts = shownTexts(controller)
        assertTrue("the key is shown", texts.any { ROW in it })
        assertFalse("no claim about devices", text(R.string.sharing_no_devices_selected) in texts)
        assertFalse("no count of 0", context.getString(R.string.sharing_badge_selected, 0) in texts)
        assertLoggedByClassName(controller)
    }

    @Test
    fun `a key shared with no device still says so`() {
        val controller = openKey()

        awaitText(controller, text(R.string.sharing_no_devices_selected))

        assertFalse(loadFailed in shownTexts(controller))
    }
}

/**
 * The sharing sheet offers a policy only once the key, its row and its devices
 * are read. The key's row is read twice, by the device list and by the signal
 * that the key was replaced, and each of the two fails alone here.
 */
@RunWith(ParameterizedRobolectricTestRunner::class)
class SharingSheetLoadFailureTest(private val read: String) : LoadFailureTestBase() {

    companion object {
        @JvmStatic
        @ParameterizedRobolectricTestRunner.Parameters(name = "{0}")
        fun reads(): List<Array<Any>> = listOf(
            "keys.getByKeyId", "policy.observeGrants", "policy.observePolicyRow",
            "policy.observeKeyInstance#1", "policy.observeKeyInstance#2"
        ).map { arrayOf(it) }
    }

    private lateinit var sheet: KeySharingBottomSheet

    private fun openSheet(): ActivityController<*> {
        sharedKey { real.keyDao().insert(it) }
        val controller = open(KeySharingBottomSheetDesktopSendTest.HostActivity::class.java)
        val fragments = controller.get().supportFragmentManager
        KeySharingBottomSheet.show(fragments, "key-1")
        fragments.executePendingTransactions()
        sheet = fragments.fragments.filterIsInstance<KeySharingBottomSheet>().single()
        return controller
    }

    private fun sheetViews(): List<View> = views(sheet.requireDialog().window!!.decorView)

    private fun texts() = shownTexts(sheet.requireDialog().window!!.decorView)

    private fun policies() = sheetViews().filterIsInstance<RadioButton>()

    private fun storedPolicy() = runBlocking { real.keyDao().getByKeyId("key-1")!!.sharingPolicy }

    @Test
    fun `an unread sheet offers and saves nothing`() {
        failing = setOf(read)
        val controller = openSheet()
        await("the text is shown") { loadFailed in texts() }

        assertEquals("the policies", 3, policies().size)
        assertTrue("no policy can be chosen", policies().none { it.isEnabled })
        assertTrue("no device can be chosen", sheetViews().filterIsInstance<CheckBox>().none { it.isShown })
        assertFalse("unread is not no devices", text(R.string.sharing_no_paired_devices) in texts())
        val chosen = policies().filter { it.isChecked }
        for (description in listOf(R.string.sharing_policy_private_desc, R.string.sharing_policy_all_peers_desc)) {
            sheetViews().first { (it as? android.widget.TextView)?.text?.toString() == text(description) }
                .performClick()
        }
        assertEquals("a description chooses nothing", chosen, policies().filter { it.isChecked })
        assertEquals(StoredSharingPolicy.SELECTED_PEERS, storedPolicy())
        assertTrue("the sheet stays open", sheet.requireDialog().isShowing)
        assertLoggedByClassName(controller)
    }

    @Test
    fun `a sheet whose reads succeed offers every policy`() {
        openSheet()

        await("the policies are offered") { policies().size == 3 && policies().all { it.isEnabled } }

        assertEquals(text(R.string.sharing_policy_selected_peers), policies().single { it.isChecked }.text.toString())
        await("no paired devices") { text(R.string.sharing_no_paired_devices) in texts() }
        assertFalse(loadFailed in texts())
    }
}
