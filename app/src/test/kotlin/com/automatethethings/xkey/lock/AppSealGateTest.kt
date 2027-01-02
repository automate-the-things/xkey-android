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

package com.automatethethings.xkey.lock

import android.app.Activity
import android.app.Application
import android.content.DialogInterface
import android.os.Looper
import android.view.MotionEvent
import androidx.appcompat.app.AlertDialog
import androidx.room.Room
import com.automatethethings.xkey.R
import com.automatethethings.xkey.crypto.AppSealKeyring
import com.automatethethings.xkey.storage.XKeyDatabase
import com.automatethethings.xkey.ui.AppLockActivity
import com.automatethethings.xkey.ui.FakeAndroidKeyStore
import com.automatethethings.xkey.ui.MainActivity
import com.automatethethings.xkey.ui.UnsealActivity
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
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
 * While the app is sealed the app lock's gate routes every gated screen to the
 * unseal screen instead of the lock screen, and the Seal action next to Lock
 * seals after a confirmation.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36], application = Application::class)
class AppSealGateTest {

    private lateinit var app: Application
    private lateinit var keyringDir: File
    private val controllers = mutableListOf<ActivityController<out Activity>>()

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
        keyringDir = File(app.noBackupFilesDir, "app_seal_gate_test")
        val keyring = AppSealKeyring(keyringDir, bootCount = { 1 })
        keyring.create()
        AppSealKeyring.install(keyring)
        AppSeal.state.markUnsealed()
        app.registerActivityLifecycleCallbacks(AppLockGate)
    }

    @After
    fun tearDown() {
        controllers.forEach { runCatching { it.pause().stop().destroy() } }
        app.unregisterActivityLifecycleCallbacks(AppLockGate)
        AppLock.resetForTest()
        AppSealKeyring.uninstallForTest()
        AppSeal.resetForTest()
        keyringDir.deleteRecursively()
        XKeyDatabase.closeAndClear()
        FakeAndroidKeyStore.clear()
    }

    private fun <A : Activity> launch(type: Class<A>): ActivityController<A> =
        Robolectric.buildActivity(type).setup().also { controllers += it }

    /** The class names of every activity started since the last call. */
    private fun starts(): List<String> {
        val shadow = shadowOf(app)
        val names = mutableListOf<String>()
        while (true) {
            val intent = shadow.nextStartedActivity ?: return names
            names += intent.component?.className.orEmpty()
        }
    }

    @Test
    fun unsealScreenIsNotGated() {
        assertFalse(AppLockGate.isGated(Robolectric.buildActivity(UnsealActivity::class.java).get()))
    }

    @Test
    fun sealedAppRoutesToUnsealNotLock() {
        AppSeal.seal(SealReason.ACTION)
        launch(Activity::class.java)
        shadowOf(Looper.getMainLooper()).idle()

        val started = starts()
        assertTrue(started.contains(UnsealActivity::class.java.name))
        assertFalse(started.contains(AppLockActivity::class.java.name))
    }

    @Test
    fun sealingWhileOpenRoutesTheFrontScreen() {
        AppLock.machine.unlocked()
        launch(Activity::class.java)
        shadowOf(Looper.getMainLooper()).idle()
        assertEquals(emptyList<String>(), starts())

        assertTrue(AppSeal.seal(SealReason.ACTION))
        shadowOf(Looper.getMainLooper()).idle()

        assertTrue(starts().contains(UnsealActivity::class.java.name))
        assertTrue(AppLock.machine.isLocked)
    }

    /** The lock's own timeout is longer here, so only the seal's has passed. */
    @Test
    fun aTouchFromTheSealDeadlineOnSeals() {
        var now = 0L
        AppSeal.start(AppSealState(clock = { now }, bootCount = { 1 }))
        AppSeal.state.markUnsealed()
        AppSeal.sealTimeoutMs = 60_000L
        AppLock.resetForTest { now }
        AppLock.machine.unlocked()
        val activity = launch(Activity::class.java).get()

        now = 59_999L
        touch(activity)
        now = 60_000L
        touch(activity)
        assertFalse("a touch before the deadline starts the timer again", AppSeal.isSealed)

        now = 120_000L
        touch(activity)
        shadowOf(Looper.getMainLooper()).idle()

        assertTrue(AppSeal.isSealed)
        assertEquals(SealReason.TIMEOUT, AppSeal.state.reason)
        assertTrue(AppLock.machine.isLocked)
        assertTrue(starts().contains(UnsealActivity::class.java.name))
    }

    private fun touch(activity: Activity) {
        val down = MotionEvent.obtain(0L, 0L, MotionEvent.ACTION_DOWN, 1f, 1f, 0)
        activity.window.callback.dispatchTouchEvent(down)
        down.recycle()
    }

    @Test
    fun sealActionSealsAfterConfirmation() {
        AppLock.machine.unlocked()
        val activity = launch(MainActivity::class.java).get()
        shadowOf(Looper.getMainLooper()).idle()
        starts()

        assertTrue(shadowOf(activity).clickMenuItem(R.id.action_seal))
        shadowOf(Looper.getMainLooper()).idle()
        assertFalse(AppSeal.isSealed)

        val dialog = ShadowDialog.getLatestDialog() as AlertDialog
        dialog.getButton(DialogInterface.BUTTON_POSITIVE).performClick()
        shadowOf(Looper.getMainLooper()).idle()

        assertTrue(AppSeal.isSealed)
        assertEquals(SealReason.ACTION, AppSeal.state.reason)
        assertTrue(starts().contains(UnsealActivity::class.java.name))
    }
}
