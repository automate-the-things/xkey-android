/*
 * Copyright (c) 2026 Jeremy Hahn
 * Copyright (c) 2026 Automate The Things, LLC
 *
 * This file is part of xkey-android.
 *
 * xkey-android is dual-licensed:
 *
 * 1. GNU Affero General Public License v3.0 (AGPL-3.0)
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
import android.view.View
import androidx.room.Room
import com.automatethethings.xkey.lock.AppLock
import com.automatethethings.xkey.lock.AppLockGate
import com.automatethethings.xkey.lock.LockReason
import com.automatethethings.xkey.pin.PinManager
import com.automatethethings.xkey.storage.XKeyDatabase
import com.automatethethings.xkey.testing.MainLooperWait
import com.automatethethings.xkey.ui.AppLockActivity
import com.automatethethings.xkey.ui.ContactManagementActivity
import com.automatethethings.xkey.ui.CryptoSigningActivity
import com.automatethethings.xkey.ui.DesktopKeysActivity
import com.automatethethings.xkey.ui.FakeAndroidKeyStore
import com.automatethethings.xkey.ui.KeyDetailActivity
import com.automatethethings.xkey.ui.KeyManagementActivity
import com.automatethethings.xkey.ui.MainActivity
import com.automatethethings.xkey.ui.OathActivity
import com.automatethethings.xkey.ui.OathCredentialDetailActivity
import com.automatethethings.xkey.ui.PasskeyDetailActivity
import com.automatethethings.xkey.ui.PasskeysActivity
import com.automatethethings.xkey.ui.PasswordManagementActivity
import com.automatethethings.xkey.ui.PinManagementActivity
import com.automatethethings.xkey.ui.PivActivity
import com.automatethethings.xkey.ui.PivSlotDetailActivity
import com.automatethethings.xkey.ui.TransparentBiometricActivity
import kotlinx.coroutines.sync.Mutex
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
@Config(sdk = [34], application = Application::class)
class LockedActivityGuardTest {

    private lateinit var app: Application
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
        AppLock.resetForTest()
        app.registerActivityLifecycleCallbacks(AppLockGate)
    }

    @After
    fun tearDown() {
        controllers.toList().forEach(::close)
        idleMain()
        app.unregisterActivityLifecycleCallbacks(AppLockGate)
        AppLock.resetForTest()
        XKeyDatabase.closeAndClear()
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
        AppLock.machine.unlocked()
        val controller = launch(PasswordManagementActivity::class.java)
        idleMain()
        controller.pause()
        AppLock.machine.lock(LockReason.ACTION)
        idleMain()
        assertFalse(contentVisible(controller.get()))

        AppLock.machine.unlocked()
        idleMain()

        assertTrue(contentVisible(controller.get()))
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
