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
package com.automatethethings.xkey.applock

import android.app.Application
import android.content.Context
import android.content.Intent
import android.os.Looper
import android.view.View
import android.view.ViewGroup
import android.widget.TextView
import androidx.appcompat.app.AlertDialog
import androidx.recyclerview.widget.RecyclerView
import androidx.room.Room
import androidx.test.core.app.ApplicationProvider
import com.automatethethings.xkey.crypto.KeystoreAeadCipher
import com.automatethethings.xkey.lock.AppLock
import com.automatethethings.xkey.lock.LockReason
import com.automatethethings.xkey.oath.OathCredentialEntity
import com.automatethethings.xkey.oath.OathSecretManager
import com.automatethethings.xkey.password.PasswordDao
import com.automatethethings.xkey.password.PasswordEntity
import com.automatethethings.xkey.password.PasswordRepository
import com.automatethethings.xkey.password.fixtureSecret
import com.automatethethings.xkey.storage.XKeyDatabase
import com.automatethethings.xkey.testing.MainLooperWait
import com.automatethethings.xkey.testing.releaseMocks
import com.automatethethings.xkey.testing.unlockAppLockForTest
import com.automatethethings.xkey.ui.DesktopBackupDialogsTestHost
import com.automatethethings.xkey.ui.FakeAndroidKeyStore
import com.automatethethings.xkey.ui.OathActivity
import com.automatethethings.xkey.ui.OathAdapter
import com.automatethethings.xkey.ui.OathCredentialDetailActivity
import com.automatethethings.xkey.ui.PasswordManagementActivity
import io.mockk.coEvery
import io.mockk.every
import io.mockk.mockk
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import org.robolectric.shadows.ShadowDialog
import java.time.Duration
import java.util.concurrent.atomic.AtomicReference

/**
 * On a lock the screens drop the secrets they hold: the open password detail
 * dialog is emptied and dismissed, the OATH list drops its codes and stops
 * computing new ones, the OATH detail screen closes, and the desktop backup
 * dialogs close, wiping their password fields.
 *
 * "A lock" here is [LockWipeRegistry.wipeAll], what the app runs on each
 * unlocked-to-locked transition.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36], application = Application::class)
class LockWipeUiTest {

    private val context = ApplicationProvider.getApplicationContext<Context>()
    private val marker: Byte = 0x7f

    @Before
    fun setUp() {
        LockWipeRegistry.clear()
        unlockAppLockForTest()
    }

    @After
    fun tearDown() {
        PasswordManagementActivity.repositoryForTest = null
        XKeyDatabase.closeAndClear()
        FakeAndroidKeyStore.clear()
        LockWipeRegistry.clear()
        AppLock.resetForTest()
        releaseMocks()
    }

    @Test
    fun `a lock empties and dismisses the open password detail dialog`() {
        val secret = fixtureSecret(7)
        passwords(PasswordEntity(
            passwordId = "pw-1",
            name = "Example",
            title = "Example",
            username = "user@example.com",
            passwordEncrypted = byteArrayOf(marker) + secret.toByteArray(Charsets.UTF_8),
            createdAt = 1_000L,
            updatedAt = 2_000L
        ))
        val activity = Robolectric.buildActivity(PasswordManagementActivity::class.java).setup().get()
        idle()
        openRow(activity.window.decorView, 0)
        val dialog = ShadowDialog.getLatestDialog() as AlertDialog
        val message = dialog.findViewById<TextView>(android.R.id.message)!!
        assertTrue("the detail shows the password", message.text.contains(secret))

        LockWipeRegistry.wipeAll()
        idle()

        assertFalse("no dialog showing", dialog.isShowing)
        assertEquals("the password text is gone", "", message.text.toString())
    }

    @Test
    fun `a dismissed password detail dialog leaves no wipe behind`() {
        passwords(PasswordEntity(
            passwordId = "pw-1",
            name = "Example",
            title = "Example",
            username = null,
            passwordEncrypted = byteArrayOf(marker) + fixtureSecret(8).toByteArray(Charsets.UTF_8),
            createdAt = 1_000L,
            updatedAt = 2_000L
        ))
        val activity = Robolectric.buildActivity(PasswordManagementActivity::class.java).setup().get()
        idle()
        openRow(activity.window.decorView, 0)
        val dialog = ShadowDialog.getLatestDialog() as AlertDialog
        val before = registered()

        dialog.dismiss()
        idle()

        assertEquals("the dialog's wipe is unregistered on dismiss", before - 1, registered())
    }

    @Test
    fun `a lock leaves the OATH list adapter empty and computes no new codes`() {
        oathDatabase()
        val controller = Robolectric.buildActivity(OathActivity::class.java).setup()
        val adapter = oathAdapter(controller.get().window.decorView)
        awaitItems(adapter)
        assertTrue("the list shows a code", adapter.currentList.first().code != null)

        LockWipeRegistry.wipeAll()
        awaitEmpty(adapter)
        assertEquals(0, adapter.itemCount)

        // The ticker refreshes every second: two more seconds bring nothing back.
        repeat(4) {
            shadowOf(Looper.getMainLooper()).idleFor(Duration.ofMillis(500))
            Thread.sleep(50)
        }
        assertEquals(0, adapter.itemCount)
        controller.pause().stop().destroy()
    }

    @Test
    fun `the OATH list empties while the app lock is locked and fills again on unlock`() {
        oathDatabase()
        val controller = Robolectric.buildActivity(OathActivity::class.java).setup()
        val adapter = oathAdapter(controller.get().window.decorView)
        awaitItems(adapter)

        assertTrue(AppLock.machine.lock(LockReason.ACTION))
        awaitEmpty(adapter)
        assertEquals("no code while locked", 0, adapter.itemCount)

        assertTrue(AppLock.machine.unlocked())
        awaitItems(adapter)
        assertTrue("the code is back", adapter.currentList.first().code != null)
        controller.pause().stop().destroy()
    }

    @Test
    fun `a lock closes the OATH detail screen`() {
        oathDatabase()
        val intent = Intent(context, OathCredentialDetailActivity::class.java)
            .putExtra(OathCredentialDetailActivity.EXTRA_OATH_ID, OATH_ID)
        val activity = Robolectric.buildActivity(OathCredentialDetailActivity::class.java, intent).setup().get()
        assertFalse(activity.isFinishing)

        LockWipeRegistry.wipeAll()
        idle()

        assertTrue("the detail screen finishes", activity.isFinishing)
    }

    @Test
    fun `a closed OATH screen leaves no wipe behind`() {
        oathDatabase()
        val before = registered()
        val controller = Robolectric.buildActivity(OathActivity::class.java).setup()

        controller.pause().stop().destroy()

        assertEquals(before, registered())
    }

    @Test
    fun `a lock closes the desktop backup create dialog and wipes its password fields`() {
        val host = DesktopBackupDialogsTestHost()
        try {
            host.open(0)
            host.idle()
            val dialog = host.shownDialog()
            val fields = host.fields(dialog)
            fields.forEach { it.setText(fixtureSecret(9)) }

            LockWipeRegistry.wipeAll()
            host.idle()

            assertFalse("no dialog showing", host.anyDialogShowing())
            assertTrue("fields wiped", fields.all { it.text.isEmpty() })
        } finally {
            host.close()
        }
    }

    @Test
    fun `a lock closes the desktop backup entry menu`() {
        val host = DesktopBackupDialogsTestHost()
        try {
            host.dialogs.show()
            host.idle()
            val menu = host.shownDialog()

            LockWipeRegistry.wipeAll()
            host.idle()

            assertFalse(menu.isShowing)
        } finally {
            host.close()
        }
    }

    // ------------------------------------------------------------------ helpers

    private fun idle() = shadowOf(Looper.getMainLooper()).idle()

    private fun registered(): Int = LockWipeRegistry.registeredNames().size

    private fun passwords(vararg entities: PasswordEntity) {
        val dao = mockk<PasswordDao>(relaxed = true)
        val cipher = mockk<KeystoreAeadCipher>()
        every { cipher.encrypt(any()) } answers { byteArrayOf(marker) + firstArg<ByteArray>() }
        every { cipher.decrypt(any()) } answers {
            firstArg<ByteArray>().copyOfRange(1, firstArg<ByteArray>().size)
        }
        coEvery { dao.getAll() } returns entities.toList()
        entities.forEach { e -> coEvery { dao.getByPasswordId(e.passwordId) } returns e }
        PasswordManagementActivity.repositoryForTest = PasswordRepository(dao, cipher)
    }

    private fun oathDatabase() {
        FakeAndroidKeyStore.install()
        val database = Room.inMemoryDatabaseBuilder(context, XKeyDatabase::class.java)
            .allowMainThreadQueries()
            .build()
        @Suppress("UNCHECKED_CAST")
        val field = XKeyDatabase::class.java.getDeclaredField("instanceRef").apply { isAccessible = true }
        (field.get(null) as AtomicReference<XKeyDatabase?>).set(database)
        val secret = "12345678901234567890".toByteArray(Charsets.US_ASCII)
        runBlocking {
            database.oathCredentialDao().insert(
                OathCredentialEntity(
                    oathId = OATH_ID,
                    oathType = "TOTP",
                    algorithm = "SHA1",
                    issuer = "Example",
                    accountName = "user@example.com",
                    secretEncrypted = OathSecretManager().encryptSecret(secret),
                    createdAt = 1_000L
                )
            )
        }
    }

    private fun oathAdapter(root: View): OathAdapter {
        val recycler = find(root) { it is RecyclerView && it.adapter is OathAdapter } as RecyclerView?
        assertNotNull("the OATH list", recycler)
        return recycler!!.adapter as OathAdapter
    }

    /** Waits for the list to load: Room delivers its rows off the main thread. */
    private fun awaitItems(adapter: OathAdapter) {
        repeat(100) {
            idle()
            if (adapter.itemCount > 0) return
            Thread.sleep(50)
        }
        assertTrue("the OATH list never loaded", adapter.itemCount > 0)
    }

    /**
     * Waits for the list to drop its rows: a list adapter compares its old and
     * new rows on a thread of its own, which idling the main looper once does
     * not wait for.
     */
    private fun awaitEmpty(adapter: OathAdapter) {
        val empty = MainLooperWait.holds { adapter.itemCount == 0 }
        if (!empty) fail("the OATH list never emptied; shown: ${adapter.currentList}")
    }

    private fun openRow(root: View, position: Int) {
        val recycler = find(root) { it is RecyclerView } as RecyclerView
        recycler.measure(
            View.MeasureSpec.makeMeasureSpec(1080, View.MeasureSpec.EXACTLY),
            View.MeasureSpec.makeMeasureSpec(1920, View.MeasureSpec.EXACTLY)
        )
        recycler.layout(0, 0, 1080, 1920)
        val holder = recycler.findViewHolderForAdapterPosition(position)
        assertNotNull("row $position laid out", holder)
        holder!!.itemView.performClick()
        idle()
    }

    private fun find(root: View, match: (View) -> Boolean): View? {
        if (match(root)) return root
        if (root is ViewGroup) {
            for (i in 0 until root.childCount) {
                find(root.getChildAt(i), match)?.let { return it }
            }
        }
        return null
    }

    private companion object {
        const val OATH_ID = "oath-1"
    }
}
