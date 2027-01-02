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

package com.automatethethings.xkey.applock

import android.app.Activity
import android.app.Application
import android.content.Intent
import android.os.Looper
import android.text.Editable
import android.text.InputType
import android.text.TextWatcher
import android.view.View
import android.view.ViewGroup
import android.widget.EditText
import android.widget.TextView
import androidx.appcompat.app.AlertDialog
import androidx.recyclerview.widget.RecyclerView
import androidx.room.Room
import com.automatethethings.xkey.lock.AppLock
import com.automatethethings.xkey.lock.AppLockGate
import com.automatethethings.xkey.lock.LockReason
import com.automatethethings.xkey.password.PasswordRecord
import com.automatethethings.xkey.password.PasswordRepository
import com.automatethethings.xkey.pin.PinManager
import com.automatethethings.xkey.storage.XKeyDatabase
import com.automatethethings.xkey.testing.MainLooperWait
import com.automatethethings.xkey.ui.AppLockActivity
import com.automatethethings.xkey.ui.ContactManagementActivity
import com.automatethethings.xkey.ui.CryptoSigningActivity
import com.automatethethings.xkey.ui.DesktopCodeDeadline
import com.automatethethings.xkey.ui.DesktopKeysActivity
import com.automatethethings.xkey.ui.FakeAndroidKeyStore
import com.automatethethings.xkey.ui.KeyDetailActivity
import com.automatethethings.xkey.ui.KeyManagementActivity
import com.automatethethings.xkey.ui.MainActivity
import com.automatethethings.xkey.ui.MonotonicClock
import com.automatethethings.xkey.ui.OathActivity
import com.automatethethings.xkey.ui.OathCredentialDetailActivity
import com.automatethethings.xkey.ui.PasskeyDetailActivity
import com.automatethethings.xkey.ui.PasskeysActivity
import com.automatethethings.xkey.ui.PasswordManagementActivity
import com.automatethethings.xkey.ui.PinManagementActivity
import com.automatethethings.xkey.ui.PivActivity
import com.automatethethings.xkey.ui.PivSlotDetailActivity
import com.automatethethings.xkey.ui.TransparentBiometricActivity
import com.google.android.material.floatingactionbutton.ExtendedFloatingActionButton
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.sync.Mutex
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
import org.robolectric.shadows.ShadowSystemClock
import java.time.Duration
import java.util.concurrent.atomic.AtomicReference

/**
 * While the app is locked no secret screen shows its content: [AppLockGate]
 * hides a gated screen's content view whenever the app is locked while that
 * screen is started (when it starts or resumes locked, and at the moment of a
 * lock while it is shown) and starts the lock screen over it. The content
 * comes back only when the screen resumes unlocked or the app unlocks.
 *
 * Each screen is created with no intent extras; one that needs an extra may
 * finish early, and the gate still covers it.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36], application = Application::class)
class LockedActivityGuardTest {

    private lateinit var app: Application
    private val controllers = mutableListOf<ActivityController<out Activity>>()
    private lateinit var wipes: CoroutineScope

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
        AppLock.resetForTest()
        LockWipeRegistry.clear()
        // As the app collects it at start-up.
        wipes = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
        wipes.launch { LockWipeRegistry.wipeOnEachLock(AppLockState.locked) }
        app.registerActivityLifecycleCallbacks(AppLockGate)
    }

    @After
    fun tearDown() {
        controllers.toList().forEach(::close)
        idleMain()
        app.unregisterActivityLifecycleCallbacks(AppLockGate)
        wipes.cancel()
        LockWipeRegistry.clear()
        AppLock.resetForTest()
        XKeyDatabase.closeAndClear()
        FakeAndroidKeyStore.clear()
    }

    // -----------------------------------------------------------------
    // Resuming while locked
    // -----------------------------------------------------------------

    @Test
    fun everySecretScreenResumedWhileLockedHidesItsContentAndShowsTheLockScreen() {
        assertTrue(AppLock.machine.isLocked)
        val failures = mutableListOf<String>()
        for (type in SECRET_SCREENS) {
            lockScreenStarts()
            val controller = launch(type)
            idleMain()
            if (contentVisible(controller.get())) failures += "${type.simpleName}: content visible while locked"
            if (lockScreenStarts() != 1) failures += "${type.simpleName}: lock screen not started"
            close(controller)
        }
        assertTrue(failures.joinToString("\n"), failures.isEmpty())
    }

    @Test
    fun everySecretScreenResumedWhileUnlockedShowsItsContent() {
        AppLock.machine.unlocked()
        val failures = mutableListOf<String>()
        for (type in SECRET_SCREENS) {
            lockScreenStarts()
            val controller = launch(type)
            idleMain()
            val activity = controller.get()
            if (!activity.isFinishing) {
                if (!contentVisible(activity)) failures += "${type.simpleName}: content hidden while unlocked"
                if (lockScreenStarts() != 0) failures += "${type.simpleName}: lock screen started while unlocked"
            }
            close(controller)
        }
        assertTrue(failures.joinToString("\n"), failures.isEmpty())
    }

    // -----------------------------------------------------------------
    // A lock while a secret screen is shown
    // -----------------------------------------------------------------

    @Test
    fun lockWhileAScreenIsInFrontHidesItsContentAtOnce() {
        AppLock.machine.unlocked()
        val activity = launch(OathActivity::class.java).get()
        idleMain()
        assertTrue(contentVisible(activity))
        lockScreenStarts()

        AppLock.machine.lock(LockReason.ACTION)

        // Hidden before the main looper runs anything posted.
        assertFalse(contentVisible(activity))
        idleMain()
        assertFalse(contentVisible(activity))
        assertEquals(1, lockScreenStarts())
    }

    @Test
    fun lockFromAnotherThreadHidesTheContentOnTheMainThread() {
        AppLock.machine.unlocked()
        val activity = launch(PasswordManagementActivity::class.java).get()
        idleMain()
        assertTrue(contentVisible(activity))

        val locker = Thread { AppLock.machine.lock(LockReason.SCREEN_OFF) }
        locker.start()
        locker.join()
        idleMain()

        assertFalse(contentVisible(activity))
        assertEquals(1, lockScreenStarts())
    }

    @Test
    fun lockWhileAScreenIsPausedButStillShownHidesItsContent() {
        // Paused, not stopped: still on screen under a translucent prompt.
        AppLock.machine.unlocked()
        val controller = launch(PasswordManagementActivity::class.java)
        idleMain()
        controller.pause()
        assertTrue(contentVisible(controller.get()))

        AppLock.machine.lock(LockReason.ACTION)
        idleMain()

        assertFalse(contentVisible(controller.get()))
    }

    @Test
    fun aScreenStoppedBeforeTheLockIsHiddenWhenItStartsAgain() {
        AppLock.machine.unlocked()
        val controller = launch(OathActivity::class.java)
        idleMain()
        controller.pause().stop()
        AppLock.machine.lock(LockReason.ACTION)
        lockScreenStarts()

        controller.restart()

        assertFalse(contentVisible(controller.get()))
        controller.resume()
        idleMain()
        assertFalse(contentVisible(controller.get()))
        assertEquals(1, lockScreenStarts())
    }

    // -----------------------------------------------------------------
    // A lock while a secret dialog is open
    //
    // A dialog is a window of its own, which hiding the content view does
    // not hide. Each case pauses the screen as the exempt translucent prompt
    // does, so the dialog would stay on screen beside the prompt.
    // -----------------------------------------------------------------

    @Test
    fun lockClosesThePasswordDetailDialogOfAPausedScreen() {
        AppLock.machine.unlocked()
        val secret = "detail-" + System.nanoTime()
        runBlocking {
            PasswordRepository(XKeyDatabase.getInstance(app).passwordDao())
                .upsert(PasswordRecord(passwordId = "pw-guard", name = "Example", password = secret))
        }
        val controller = launch(PasswordManagementActivity::class.java)
        val list = find(controller.get().window.decorView) { it is RecyclerView } as RecyclerView
        MainLooperWait.until("the password list never loaded") { list.adapter?.itemCount == 1 }
        openRow(list, 0)
        MainLooperWait.until("the password detail dialog never opened") {
            ShadowDialog.getLatestDialog()?.isShowing == true
        }
        val dialog = ShadowDialog.getLatestDialog() as AlertDialog
        val message = dialog.findViewById<TextView>(android.R.id.message)!!
        assertTrue("the detail shows the password", message.text.contains(secret))
        controller.pause()

        AppLock.machine.lock(LockReason.ACTION)
        idleMain()

        assertFalse("the password detail dialog is still showing", dialog.isShowing)
        assertFalse("the password is still in the dialog", message.text.contains(secret))
    }

    @Test
    fun lockClosesThePasswordAddDialogOfAPausedScreen() {
        AppLock.machine.unlocked()
        val controller = launch(PasswordManagementActivity::class.java)
        idleMain()
        val add = find(controller.get().window.decorView) { it is ExtendedFloatingActionButton }
        add!!.performClick()
        idleMain()
        val dialog = ShadowDialog.getLatestDialog() as AlertDialog
        assertTrue(dialog.isShowing)
        val typed = find(dialog.window!!.decorView) {
            it is EditText && it.inputType and InputType.TYPE_TEXT_VARIATION_PASSWORD != 0
        } as EditText
        typed.setText("typed-" + System.nanoTime())
        controller.pause()

        AppLock.machine.lock(LockReason.ACTION)
        idleMain()

        assertFalse("the dialog with a typed password is still showing", dialog.isShowing)
    }

    @Test
    fun lockClosesTheOathDesktopCodeDialogOfAPausedScreen() {
        AppLock.machine.unlocked()
        val controller = launch(OathActivity::class.java)
        idleMain()
        OathActivity::class.java
            .getDeclaredMethod("showDesktopCodeDialog", DesktopCodeDeadline::class.java)
            .apply { isAccessible = true }
            .invoke(controller.get(), DesktopCodeDeadline("246810", 30, MonotonicClock.SYSTEM))
        idleMain()
        val dialog = ShadowDialog.getLatestDialog() as AlertDialog
        val message = dialog.findViewById<TextView>(android.R.id.message)!!
        assertTrue("the dialog shows the code", dialog.isShowing && message.text.contains("246810"))
        controller.pause()

        AppLock.machine.lock(LockReason.ACTION)
        idleMain()

        assertFalse("the desktop code dialog is still showing", dialog.isShowing)
        assertFalse("the code is still in the dialog", message.text.contains("246810"))
    }

    @Test
    fun aCodeTickDueAtTheLockNeverWritesTheCodeBack() {
        AppLock.machine.unlocked()
        val controller = launch(OathActivity::class.java)
        idleMain()
        OathActivity::class.java
            .getDeclaredMethod("showDesktopCodeDialog", DesktopCodeDeadline::class.java)
            .apply { isAccessible = true }
            .invoke(controller.get(), DesktopCodeDeadline("975310", 30, MonotonicClock.SYSTEM))
        idleMain()
        val dialog = ShadowDialog.getLatestDialog() as AlertDialog
        val message = dialog.findViewById<TextView>(android.R.id.message)!!
        assertTrue("the dialog shows the code", dialog.isShowing && message.text.contains("975310"))
        val writes = mutableListOf<String>()
        message.addTextChangedListener(object : TextWatcher {
            override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) = Unit
            override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) = Unit
            override fun afterTextChanged(s: Editable?) {
                writes += s.toString()
            }
        })
        // The countdown's next tick falls due; the main looper has not run it yet.
        ShadowSystemClock.advanceBy(Duration.ofMillis(1_500))

        AppLock.machine.lock(LockReason.ACTION)
        idleMain()
        ShadowSystemClock.advanceBy(Duration.ofMillis(3_000))
        idleMain()

        assertFalse("the desktop code dialog is still showing", dialog.isShowing)
        assertTrue("the lock did not clear the code", writes.isNotEmpty())
        assertFalse(
            "the code was written back after the lock: $writes",
            writes.any { it.contains("975310") } || message.text.contains("975310")
        )
    }

    @Test
    fun aClosedSecretDialogLeavesNoLockDismissBehind() {
        AppLock.machine.unlocked()
        val controller = launch(OathActivity::class.java)
        idleMain()
        val before = LockWipeRegistry.registeredNames()
        OathActivity::class.java
            .getDeclaredMethod("showDesktopCodeDialog", DesktopCodeDeadline::class.java)
            .apply { isAccessible = true }
            .invoke(controller.get(), DesktopCodeDeadline("135790", 30, MonotonicClock.SYSTEM))
        idleMain()
        val dialog = ShadowDialog.getLatestDialog() as AlertDialog
        assertTrue("the dialog registers its lock dismiss", LockWipeRegistry.registeredNames().size > before.size)

        dialog.dismiss()
        idleMain()

        assertEquals(before, LockWipeRegistry.registeredNames())
    }

    // -----------------------------------------------------------------
    // Unlock
    // -----------------------------------------------------------------

    @Test
    fun resumingAfterTheUnlockShowsTheContentAgain() {
        val controller = launch(OathActivity::class.java)
        idleMain()
        assertFalse(contentVisible(controller.get()))

        // The lock screen covers it, the user unlocks, the lock screen finishes.
        controller.pause().stop()
        AppLock.machine.unlocked()
        controller.restart().resume()
        idleMain()

        assertTrue(contentVisible(controller.get()))
    }

    @Test
    fun unlockWhileAScreenIsShownShowsTheContentAgain() {
        assertGateRegistered()
        AppLock.machine.unlocked()
        val controller = launch(PasswordManagementActivity::class.java)
        idleMain()
        assertTrue("content hidden before any lock", contentVisible(controller.get()))
        lockScreenStarts()

        AppLock.machine.lock(LockReason.ACTION)
        idleMain()
        assertFalse("content visible while locked", contentVisible(controller.get()))
        assertEquals(1, lockScreenStarts())
        // The lock screen is translucent over it: paused, still shown.
        controller.pause()

        AppLock.machine.unlocked()
        idleMain()
        assertTrue("content still hidden after the unlock", contentVisible(controller.get()))

        // The lock screen finishes and the screen comes back to the front.
        controller.resume()
        idleMain()
        assertTrue("content hidden after resuming unlocked", contentVisible(controller.get()))
        assertEquals(0, lockScreenStarts())
    }

    @Test
    fun aScreenCoveredByTheLockScreenShowsItsContentWhenItResumesUnlocked() {
        assertGateRegistered()
        AppLock.machine.unlocked()
        val controller = launch(OathActivity::class.java)
        idleMain()
        assertTrue("content hidden before any lock", contentVisible(controller.get()))
        lockScreenStarts()

        AppLock.machine.lock(LockReason.ACTION)
        idleMain()
        assertFalse("content visible while locked", contentVisible(controller.get()))
        assertEquals(1, lockScreenStarts())
        // The lock screen covers it fully: stopped, so no longer shown.
        controller.pause().stop()

        AppLock.machine.unlocked()
        idleMain()
        controller.restart().resume()
        idleMain()

        assertTrue("content hidden after resuming unlocked", contentVisible(controller.get()))
        assertEquals(0, lockScreenStarts())
    }

    // -----------------------------------------------------------------
    // Exempt screens
    // -----------------------------------------------------------------

    @Test
    fun theLockScreenKeepsItsContentWhileLocked() {
        val activity = launch(AppLockActivity::class.java).get()
        idleMain()

        assertTrue(contentVisible(activity))
        assertEquals(0, lockScreenStarts())
    }

    @Test
    fun exemptScreensAreNeverHidden() {
        for (type in listOf(TransparentBiometricActivity::class.java, CryptoSigningActivity::class.java)) {
            val activity = Robolectric.buildActivity(type).get()
            assertFalse("${type.simpleName} is gated", AppLockGate.isGated(activity))
        }
    }

    // -----------------------------------------------------------------
    // Helpers
    // -----------------------------------------------------------------

    private fun <A : Activity> launch(type: Class<A>): ActivityController<A> =
        Robolectric.buildActivity(type).setup().also { controllers += it }

    /**
     * Lets the screen finish its startup writes, then takes it down to
     * destroyed one step at a time, so a step that throws on a screen that
     * finished early does not leave it alive.
     */
    private fun close(controller: ActivityController<out Activity>) {
        controllers -= controller
        if (controller.get().isDestroyed) return
        settle(controller.get())
        runCatching { controller.pause() }
        runCatching { controller.stop() }
        runCatching { controller.destroy() }
        idleMain()
    }

    /**
     * Waits until the PIN screen has read its lockout state. That read writes
     * the state back to the process-wide PIN store, and the store runs the
     * write's change on the main thread: a test that ended with that change
     * still queued would leave the store held, and every later read of it in
     * this process would never return.
     */
    private fun settle(activity: Activity) {
        if (activity !is PinManagementActivity || activity.isFinishing) return
        val shown = PinManagementActivity::class.java.getDeclaredField("lockoutDisplay")
            .apply { isAccessible = true }
        val pinState = PinManager::class.java.getDeclaredField("pinStateMutex")
            .apply { isAccessible = true }
            .get(null) as Mutex
        MainLooperWait.until("the PIN screen never read its lockout state") {
            shown.get(activity) != null && !pinState.isLocked
        }
    }

    private fun idleMain() = shadowOf(Looper.getMainLooper()).idle()

    /** The gate under test is the one the application calls back, as in the app. */
    private fun assertGateRegistered() {
        val callbacks = Application::class.java.getDeclaredField("mActivityLifecycleCallbacks")
            .apply { isAccessible = true }
            .get(app) as List<*>
        assertTrue("AppLockGate is not registered with the application", AppLockGate in callbacks)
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

    /** Lays [list] out at a phone size and taps its row [position]. */
    private fun openRow(list: RecyclerView, position: Int) {
        list.measure(
            View.MeasureSpec.makeMeasureSpec(1080, View.MeasureSpec.EXACTLY),
            View.MeasureSpec.makeMeasureSpec(1920, View.MeasureSpec.EXACTLY)
        )
        list.layout(0, 0, 1080, 1920)
        val row = list.findViewHolderForAdapterPosition(position)
        assertNotNull("row $position laid out", row)
        row!!.itemView.performClick()
        idleMain()
    }

    private fun contentVisible(activity: Activity): Boolean =
        activity.findViewById<View>(android.R.id.content).visibility == View.VISIBLE

    /** Every lock-screen start recorded since the last call, draining the rest. */
    private fun lockScreenStarts(): Int {
        var count = 0
        val shadow = shadowOf(app)
        while (true) {
            val intent: Intent = shadow.nextStartedActivity ?: return count
            if (intent.component?.className == AppLockActivity::class.java.name) count++
        }
    }

    private companion object {
        /** The secret screens, and the main screen that opens them. */
        val SECRET_SCREENS: List<Class<out Activity>> = listOf(
            MainActivity::class.java,
            OathActivity::class.java,
            OathCredentialDetailActivity::class.java,
            KeyManagementActivity::class.java,
            KeyDetailActivity::class.java,
            DesktopKeysActivity::class.java,
            ContactManagementActivity::class.java,
            PasskeysActivity::class.java,
            PasskeyDetailActivity::class.java,
            PivActivity::class.java,
            PivSlotDetailActivity::class.java,
            PasswordManagementActivity::class.java,
            PinManagementActivity::class.java,
        )
    }
}
