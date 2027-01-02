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
import android.os.Looper
import android.view.View
import android.view.ViewGroup
import android.widget.TextView
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.widget.Toolbar
import androidx.room.Room
import com.automatethethings.xkey.R
import com.automatethethings.xkey.crypto.AppSealKeyring
import com.automatethethings.xkey.lock.AppLock
import com.automatethethings.xkey.lock.AppSeal
import com.automatethethings.xkey.storage.XKeyDatabase
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.android.controller.ActivityController
import org.robolectric.annotation.Config
import org.robolectric.shadows.ShadowDialog
import java.io.File
import java.util.concurrent.atomic.AtomicReference

/**
 * The home screen's Lock and Seal xKey actions can be reached on screen: the
 * screen has a toolbar that is its action bar, the toolbar's menu holds both
 * actions, and picking Seal xKey from it asks for confirmation.
 *
 * A phone without a hardware menu key has no other way to open the options
 * menu, so with no action bar both actions were out of reach.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36], application = Application::class)
class MainActivityAppBarMenuTest {

    private lateinit var app: Application
    private lateinit var keyringDir: File
    private var controller: ActivityController<MainActivity>? = null

    @Before
    fun setUp() {
        app = RuntimeEnvironment.getApplication()
        FakeAndroidKeyStore.install()
        val database = Room.inMemoryDatabaseBuilder(app, XKeyDatabase::class.java)
            .allowMainThreadQueries()
            .build()
        @Suppress("UNCHECKED_CAST")
        val instance = XKeyDatabase::class.java.getDeclaredField("instanceRef")
            .apply { isAccessible = true }
            .get(null) as AtomicReference<XKeyDatabase?>
        instance.set(database)
        AppSealKeyring.uninstallForTest()
        AppSeal.resetForTest()
        AppLock.resetForTest()
        keyringDir = File(app.noBackupFilesDir, "main_activity_app_bar_menu_test")
        val keyring = AppSealKeyring(keyringDir, bootCount = { 1 })
        keyring.create()
        AppSealKeyring.install(keyring)
        AppSeal.state.markUnsealed()
    }

    @After
    fun tearDown() {
        controller?.let { runCatching { it.pause().stop().destroy() } }
        AppLock.resetForTest()
        AppSealKeyring.uninstallForTest()
        AppSeal.resetForTest()
        keyringDir.deleteRecursively()
        XKeyDatabase.closeAndClear()
        FakeAndroidKeyStore.clear()
    }

    private fun idleMainLooper() {
        shadowOf(Looper.getMainLooper()).idle()
    }

    /** The first visible [Toolbar] under [view], depth first. */
    private fun findToolbar(view: View): Toolbar? {
        if (view is Toolbar && view.visibility == View.VISIBLE) return view
        if (view is ViewGroup) {
            for (i in 0 until view.childCount) {
                findToolbar(view.getChildAt(i))?.let { return it }
            }
        }
        return null
    }

    @Test
    fun `the lock and seal actions sit in the screen's toolbar and seal asks first`() {
        val activity = Robolectric.buildActivity(MainActivity::class.java).setup()
            .also { controller = it }
            .get()
        idleMainLooper()

        assertNotNull(
            "the home screen has no action bar, so its Lock and Seal actions have no on-screen anchor",
            activity.supportActionBar,
        )
        val toolbar = findToolbar(activity.findViewById(R.id.main))
        assertNotNull("the home screen shows no toolbar", toolbar)
        toolbar!!

        // The toolbar is the action bar: its menu is the activity's options menu.
        activity.invalidateOptionsMenu()
        idleMainLooper()
        val menu = toolbar.menu
        assertNotNull("the toolbar has no Lock action", menu.findItem(R.id.action_lock))
        assertNotNull("the toolbar has no Seal xKey action", menu.findItem(R.id.action_seal))
        assertTrue(menu.findItem(R.id.action_lock).isVisible)
        assertTrue(menu.findItem(R.id.action_seal).isVisible)

        // Picking Seal xKey from the toolbar's menu runs the activity's handler,
        // which asks before sealing.
        assertTrue(menu.performIdentifierAction(R.id.action_seal, 0))
        idleMainLooper()
        assertFalse("sealed without asking", AppSeal.isSealed)

        val dialog = ShadowDialog.getLatestDialog() as AlertDialog
        assertTrue("no dialog showing", dialog.isShowing)
        val title = dialog.findViewById<TextView>(androidx.appcompat.R.id.alertTitle)?.text?.toString()
        assertEquals(app.getString(R.string.app_seal_confirm_title), title)
    }
}
