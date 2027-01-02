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

package com.automatethethings.xkey.lock

import android.app.Activity
import android.app.Application
import android.app.KeyguardManager
import android.content.Intent
import android.os.Looper
import android.os.SystemClock
import android.view.KeyEvent
import android.view.MotionEvent
import android.view.View
import android.widget.Button
import androidx.lifecycle.Lifecycle
import androidx.room.Room
import com.automatethethings.xkey.credential.ui.CredentialSelectorActivity
import com.automatethethings.xkey.crypto.UserCancelledException
import com.automatethethings.xkey.storage.XKeyDatabase
import com.automatethethings.xkey.ui.AppLockActivity
import com.automatethethings.xkey.ui.CryptoSigningActivity
import com.automatethethings.xkey.ui.FakeAndroidKeyStore
import com.automatethethings.xkey.ui.MainActivity
import com.automatethethings.xkey.ui.TransparentBiometricActivity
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
import java.time.Duration
import java.util.concurrent.atomic.AtomicReference

/**
 * The app opens locked and every screen but the prompt hosts routes to the
 * lock screen. The gate never finishes or blocks the screen it covers, and
 * never touches a prompt host, so a desktop's key prompt and a passkey prompt
 * keep working while the app is locked.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36], application = Application::class)
class AppLockGateTest {

    private lateinit var app: Application
    private val controllers = mutableListOf<ActivityController<out Activity>>()
    private var now = 0L

    @Before
    fun setUp() {
        app = RuntimeEnvironment.getApplication()
        // MainActivity opens encrypted preferences and the database.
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
        controllers.forEach { runCatching { it.pause().stop().destroy() } }
        app.unregisterActivityLifecycleCallbacks(AppLockGate)
        AppLockGate.unregisterScreenOffReceiver(app)
        AppLock.resetForTest()
        AppSeal.resetForTest()
        XKeyDatabase.closeAndClear()
        FakeAndroidKeyStore.clear()
    }

    private fun <A : Activity> launch(type: Class<A>): ActivityController<A> =
        Robolectric.buildActivity(type).setup().also { controllers += it }

    /** Every lock-screen start recorded since the last call, draining the rest. */
    private fun lockScreenStarts(): Int {
        var count = 0
        val shadow = shadowOf(app)
        while (true) {
            val intent: Intent = shadow.nextStartedActivity ?: return count
            if (intent.component?.className == AppLockActivity::class.java.name) count++
        }
    }

    /** Runs the gate's callbacks for [type] without the activity's own onCreate. */
    private fun resumeThroughGate(type: Class<out Activity>) {
        val activity = Robolectric.buildActivity(type).get()
        AppLockGate.onActivityCreated(activity, null)
        AppLockGate.onActivityStarted(activity)
        AppLockGate.onActivityResumed(activity)
        shadowOf(Looper.getMainLooper()).idle()
        AppLockGate.onActivityPaused(activity)
    }

    private fun minutes(m: Int): Long = m * 60_000L

    // -----------------------------------------------------------------
    // Gated screens
    // -----------------------------------------------------------------

    @Test
    fun resumingMainActivityWhileLockedStartsLockScreen() {
        assertEquals(AppLockState.LOCKED, AppLock.machine.state.value)

        launch(MainActivity::class.java)

        assertEquals(1, lockScreenStarts())
    }

    @Test
    fun resumingWhileUnlockedStartsNothing() {
        AppLock.machine.unlocked()

        launch(MainActivity::class.java)
        shadowOf(Looper.getMainLooper()).idle()

        assertEquals(0, lockScreenStarts())
    }

    @Test
    fun startAfterIdleTimeoutLocksAndGates() {
        AppLock.resetForTest { now }
        AppLock.machine.unlocked()
        val controller = launch(MainActivity::class.java)
        assertEquals(0, lockScreenStarts())

        controller.pause().stop()
        now = minutes(5)
        controller.restart().resume()

        assertEquals(AppLockState.LOCKED, AppLock.machine.state.value)
        assertEquals(LockReason.IDLE, AppLock.machine.lockReason)
        assertEquals(1, lockScreenStarts())
    }

    @Test
    fun lockWhileGatedActivityResumedStartsLockScreen() {
        AppLock.machine.unlocked()
        launch(MainActivity::class.java)
        assertEquals(0, lockScreenStarts())

        AppLock.machine.lock(LockReason.ACTION)
        shadowOf(Looper.getMainLooper()).idle()

        assertEquals(1, lockScreenStarts())
    }

    @Test
    fun foregroundTimerLocksAtIdleDeadline() {
        // The default clock is SystemClock, which the paused looper advances.
        AppLock.machine.unlocked()
        launch(MainActivity::class.java)
        assertEquals(0, lockScreenStarts())

        shadowOf(Looper.getMainLooper()).idleFor(Duration.ofMinutes(4))
        assertEquals(AppLockState.UNLOCKED, AppLock.machine.state.value)
        assertEquals(0, lockScreenStarts())

        shadowOf(Looper.getMainLooper()).idleFor(Duration.ofMinutes(1))
        assertEquals(AppLockState.LOCKED, AppLock.machine.state.value)
        assertEquals(LockReason.IDLE, AppLock.machine.lockReason)
        assertEquals(1, lockScreenStarts())
    }

    @Test
    fun timerStopsWhenGatedActivityPauses() {
        AppLock.machine.unlocked()
        val controller = launch(MainActivity::class.java)
        controller.pause()
        lockScreenStarts()

        AppLock.machine.lock(LockReason.ACTION)
        shadowOf(Looper.getMainLooper()).idleFor(Duration.ofMinutes(10))

        assertEquals(0, lockScreenStarts())
    }

    @Test
    fun userInteractionTouchesMachine() {
        AppLock.resetForTest { now }
        AppLock.machine.unlocked()
        val activity = launch(MainActivity::class.java).get()

        now = minutes(4)
        val down = MotionEvent.obtain(SystemClock.uptimeMillis(), SystemClock.uptimeMillis(), MotionEvent.ACTION_DOWN, 1f, 1f, 0)
        activity.window.callback.dispatchTouchEvent(down)
        down.recycle()

        now = minutes(5)
        AppLock.machine.checkIdle()
        assertEquals(AppLockState.UNLOCKED, AppLock.machine.state.value)

        now = minutes(9)
        AppLock.machine.checkIdle()
        assertEquals(AppLockState.LOCKED, AppLock.machine.state.value)
    }

    /** The timer that locks in front can be late; the touch or key comes first. */
    @Test
    fun aTouchOrKeyFromTheIdleDeadlineOnLocksAndStartsNoTimer() {
        for ((use, arrives) in listOf(::touch to listOf(MotionEvent.ACTION_CANCEL), ::key to emptyList())) {
            for (late in listOf(minutes(5), minutes(6))) {
                val activity = recordingActivity()

                now += late
                use(activity)

                assertEquals(AppLockState.LOCKED, AppLock.machine.state.value)
                assertEquals(LockReason.IDLE, AppLock.machine.lockReason)
                assertEquals("a touch arrives as a cancel only", arrives, activity.touchActions)
                assertEquals("a key does not arrive", arrives.size, activity.events)
                assertTrue("the seal timer runs on", AppSeal.state.checkTimeout(late))
            }
        }
    }

    /** A button that took the touch in time does not click when the finger lifts too late. */
    @Test
    fun aTouchHeldPastTheIdleDeadlineLocksAndDoesNotClick() = assertOnlyATimelyLiftClicks(paused = false)

    /** Paused but on screen, no lock screen starts over it, which would drop a click under way. */
    @Test
    fun aTouchHeldPastTheIdleDeadlineDoesNotClickInAPausedActivity() = assertOnlyATimelyLiftClicks(paused = true)

    private fun assertOnlyATimelyLiftClicks(paused: Boolean) {
        for ((held, clicks) in listOf(minutes(5) - 1 to 1, minutes(5) to 0, minutes(6) to 0)) {
            val activity = recordingActivity()
            if (paused) controllers.last().pause()
            var clicked = 0
            val button = Button(activity).apply { setOnClickListener { clicked++ } }
            activity.setContentView(button)
            shadowOf(Looper.getMainLooper()).idle()
            assertTrue("the button is laid out", button.width > 0 && button.height > 0)
            val at = IntArray(2).also(button::getLocationInWindow)
            val x = at[0] + button.width / 2f
            val y = at[1] + button.height / 2f

            touchAt(activity, MotionEvent.ACTION_DOWN, x, y)
            assertTrue("the button took the touch", button.isPressed)
            now += held
            touchAt(activity, MotionEvent.ACTION_UP, x, y)
            shadowOf(Looper.getMainLooper()).idleFor(Duration.ofSeconds(1))

            assertEquals("clicks after $held ms", clicks, clicked)
            assertFalse("the button is no longer pressed", button.isPressed)
            assertEquals("locked after $held ms", clicks == 0, AppLock.machine.isLocked)
            val end = if (clicks == 0) MotionEvent.ACTION_CANCEL else MotionEvent.ACTION_UP
            assertEquals("what arrives", listOf(MotionEvent.ACTION_DOWN, end), activity.touchActions)
            if (paused) controllers.last().resume()
        }
    }

    @Test
    fun aTouchOrKeyBeforeTheIdleDeadlineStartsBothTimers() {
        for (use in listOf(::touch, ::key)) {
            val activity = recordingActivity()

            now += minutes(5) - 1
            use(activity)

            assertEquals(now + minutes(5), AppLock.machine.idleDeadline())
            assertEquals("the event arrives", 1, activity.events)
            now += minutes(5) - 1
            assertFalse("the seal timer started again", AppSeal.state.checkTimeout(minutes(5)))
        }
    }

    /** Counts the touches and keys that reach it, and keeps the action of each touch. */
    class RecordingActivity : Activity() {
        var events = 0
        val touchActions = mutableListOf<Int>()

        override fun dispatchTouchEvent(ev: MotionEvent): Boolean {
            events++
            touchActions += ev.actionMasked
            return super.dispatchTouchEvent(ev)
        }

        override fun dispatchKeyEvent(event: KeyEvent): Boolean {
            events++
            return super.dispatchKeyEvent(event)
        }
    }

    /** In front, with the lock and the seal both open and timed from [now]. */
    private fun recordingActivity(): RecordingActivity {
        AppLock.resetForTest { now }
        AppLock.machine.unlocked()
        AppSeal.start(AppSealState(clock = { now }, bootCount = { 0 }))
        AppSeal.state.markUnsealed()
        return launch(RecordingActivity::class.java).get()
    }

    private fun touch(activity: Activity) = touchAt(activity, MotionEvent.ACTION_DOWN, 1f, 1f)

    private fun touchAt(activity: Activity, action: Int, x: Float, y: Float) {
        val at = SystemClock.uptimeMillis()
        val event = MotionEvent.obtain(at, at, action, x, y, 0)
        activity.window.callback.dispatchTouchEvent(event)
        assertEquals("the caller's event is unchanged", action, event.action)
        event.recycle()
    }

    private fun key(activity: Activity) {
        activity.window.callback.dispatchKeyEvent(KeyEvent(KeyEvent.ACTION_DOWN, KeyEvent.KEYCODE_TAB))
    }

    @Test
    fun gateDoesNotFinishOrBlockGatedActivity() {
        val controller = launch(MainActivity::class.java)
        val activity = controller.get()

        assertEquals(1, lockScreenStarts())
        assertFalse(activity.isFinishing)
        assertEquals(Lifecycle.State.RESUMED, activity.lifecycle.currentState)

        // A USB accessory intent still reaches the screen under the lock screen.
        controller.newIntent(Intent("android.hardware.usb.action.USB_ACCESSORY_ATTACHED"))
        assertFalse(activity.isFinishing)
    }

    // -----------------------------------------------------------------
    // Exempt prompt hosts
    // -----------------------------------------------------------------

    @Test
    fun exemptSetIsExactlyTheFive() {
        assertEquals(
            setOf(
                TransparentBiometricActivity::class,
                CryptoSigningActivity::class,
                CredentialSelectorActivity::class,
                AppLockActivity::class,
                UnsealActivity::class,
            ),
            AppLockGate.EXEMPT
        )
    }

    @Test
    fun transparentBiometricActivityWhileLockedStartsNothing() {
        resumeThroughGate(TransparentBiometricActivity::class.java)
        assertEquals(0, lockScreenStarts())
    }

    @Test
    fun cryptoSigningActivityWhileLockedStartsNothing() {
        resumeThroughGate(CryptoSigningActivity::class.java)
        assertEquals(0, lockScreenStarts())
    }

    @Test
    fun credentialSelectorActivityWhileLockedStartsNothing() {
        resumeThroughGate(CredentialSelectorActivity::class.java)
        assertEquals(0, lockScreenStarts())
    }

    @Test
    fun appLockActivityWhileLockedStartsNothing() {
        resumeThroughGate(AppLockActivity::class.java)
        assertEquals(0, lockScreenStarts())
    }

    @Test
    fun mainActivityThroughGateWhileLockedStartsLockScreen() {
        resumeThroughGate(MainActivity::class.java)
        assertEquals(1, lockScreenStarts())
    }

    // -----------------------------------------------------------------
    // Lock screen
    // -----------------------------------------------------------------

    private fun deviceSecure(secure: Boolean) {
        shadowOf(app.getSystemService(KeyguardManager::class.java)).setIsDeviceSecure(secure)
    }

    @Test
    fun lockScreenUnlockSuccessUnlocksAndFinishes() {
        deviceSecure(true)
        var asked = 0
        val controller = Robolectric.buildActivity(AppLockActivity::class.java).create()
        controllers += controller
        controller.get().authenticator = { asked++ }

        controller.start().resume()
        shadowOf(Looper.getMainLooper()).idle()

        assertEquals(1, asked)
        assertEquals(AppLockState.UNLOCKED, AppLock.machine.state.value)
        assertTrue(controller.get().isFinishing)
    }

    @Test
    fun lockScreenCancelStaysLocked() {
        deviceSecure(true)
        var asked = 0
        val controller = Robolectric.buildActivity(AppLockActivity::class.java).create()
        controllers += controller
        val activity = controller.get()
        activity.authenticator = { asked++; throw UserCancelledException() }

        controller.start().resume()
        shadowOf(Looper.getMainLooper()).idle()

        assertEquals(1, asked)
        assertEquals(AppLockState.LOCKED, AppLock.machine.state.value)
        assertFalse(activity.isFinishing)

        // The Unlock button asks again.
        activity.unlockButton.performClick()
        shadowOf(Looper.getMainLooper()).idle()
        assertEquals(2, asked)
        assertEquals(AppLockState.LOCKED, AppLock.machine.state.value)
    }

    @Test
    fun lockScreenWithoutScreenLockShowsMessageAndStaysLocked() {
        deviceSecure(false)
        var asked = 0
        val controller = Robolectric.buildActivity(AppLockActivity::class.java).create()
        controllers += controller
        val activity = controller.get()
        activity.authenticator = { asked++ }

        controller.start().resume()
        shadowOf(Looper.getMainLooper()).idle()

        assertEquals(0, asked)
        assertEquals(View.VISIBLE, activity.messageView.visibility)
        assertEquals(AppLockState.LOCKED, AppLock.machine.state.value)
        assertFalse(activity.isFinishing)
    }

    @Test
    fun lockScreenBackMovesTaskToBackAndStaysLocked() {
        deviceSecure(true)
        val controller = Robolectric.buildActivity(AppLockActivity::class.java).create()
        controllers += controller
        val activity = controller.get()
        activity.authenticator = { throw UserCancelledException() }
        controller.start().resume()
        shadowOf(Looper.getMainLooper()).idle()

        activity.onBackPressedDispatcher.onBackPressed()

        assertFalse(activity.isFinishing)
        assertEquals(AppLockState.LOCKED, AppLock.machine.state.value)
    }

    // -----------------------------------------------------------------
    // Screen off
    // -----------------------------------------------------------------

    private fun screenOff() {
        app.sendBroadcast(Intent(Intent.ACTION_SCREEN_OFF))
        shadowOf(Looper.getMainLooper()).idle()
    }

    @Test
    fun screenOffBroadcastLocksWhenEnabled() {
        AppLockGate.registerScreenOffReceiver(app)
        AppLock.machine.unlocked()
        AppLock.machine.lockOnScreenOff = true

        screenOff()

        assertEquals(AppLockState.LOCKED, AppLock.machine.state.value)
        assertEquals(LockReason.SCREEN_OFF, AppLock.machine.lockReason)
    }

    @Test
    fun screenOffBroadcastIgnoredWhenDisabled() {
        AppLockGate.registerScreenOffReceiver(app)
        AppLock.machine.unlocked()
        AppLock.machine.lockOnScreenOff = false

        screenOff()

        assertEquals(AppLockState.UNLOCKED, AppLock.machine.state.value)
    }

    @Test
    fun screenOffWhileGatedActivityResumedStartsLockScreen() {
        AppLockGate.registerScreenOffReceiver(app)
        AppLock.machine.unlocked()
        launch(MainActivity::class.java)
        lockScreenStarts()

        screenOff()

        assertEquals(1, lockScreenStarts())
    }

    // -----------------------------------------------------------------
    // Lock action
    // -----------------------------------------------------------------

    @Test
    fun lockActionLocks() {
        AppLock.machine.unlocked()
        val controller = launch(MainActivity::class.java)
        val activity = controller.get()
        lockScreenStarts()
        val menu = org.robolectric.fakes.RoboMenu(activity)
        assertTrue(activity.onCreateOptionsMenu(menu))
        val item = menu.findItem(com.automatethethings.xkey.R.id.action_lock)

        assertTrue(activity.onOptionsItemSelected(item))
        shadowOf(Looper.getMainLooper()).idle()

        assertEquals(AppLockState.LOCKED, AppLock.machine.state.value)
        assertEquals(LockReason.ACTION, AppLock.machine.lockReason)
        assertEquals(1, lockScreenStarts())
    }
}
