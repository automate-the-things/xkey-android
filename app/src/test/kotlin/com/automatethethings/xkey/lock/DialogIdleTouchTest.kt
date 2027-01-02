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
import android.app.Dialog
import android.content.DialogInterface
import android.os.Bundle
import android.os.Looper
import android.os.SystemClock
import android.view.KeyEvent
import android.view.MotionEvent
import android.view.View
import android.view.Window
import android.view.WindowManager
import android.widget.TextView
import androidx.appcompat.app.AppCompatActivity
import androidx.fragment.app.DialogFragment
import com.automatethethings.xkey.R
import com.automatethethings.xkey.applock.LockWipeRegistry
import com.automatethethings.xkey.ui.AppLockActivity
import com.automatethethings.xkey.ui.CountedDialogs
import com.automatethethings.xkey.ui.SecureScreens
import com.automatethethings.xkey.ui.TransparentBiometricActivity
import com.automatethethings.xkey.ui.awaitHostedAnswer
import com.automatethethings.xkey.ui.showCounted
import com.google.android.material.bottomsheet.BottomSheetDialog
import com.google.android.material.bottomsheet.BottomSheetDialogFragment
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertSame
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
import java.time.Duration

/**
 * A dialog or bottom sheet has a window of its own. A touch or key in it is
 * use of the app: it restarts the idle timers of the app lock and the app
 * seal, whichever way the dialog was shown. A dialog over a prompt host does
 * not count, and an open dialog nobody touches still locks on time.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36], application = Application::class)
class DialogIdleTouchTest {

    class HostActivity : AppCompatActivity() {
        override fun onCreate(savedInstanceState: Bundle?) {
            setTheme(R.style.Theme_xKey)
            super.onCreate(savedInstanceState)
            setContentView(View(this))
        }
    }

    class PlainFragment : DialogFragment()

    class SheetFragment : BottomSheetDialogFragment()

    private lateinit var app: Application
    private val controllers = mutableListOf<ActivityController<out Activity>>()
    private var now = 0L

    @Before
    fun setUp() {
        app = RuntimeEnvironment.getApplication()
        LockWipeRegistry.clear()
        AppLock.resetForTest { now }
        AppLock.machine.unlocked()
        AppSeal.start(AppSealState(clock = { now }, bootCount = { 0 }))
        AppSeal.state.markUnsealed()
        app.registerActivityLifecycleCallbacks(AppLockGate)
    }

    @After
    fun tearDown() {
        controllers.forEach { runCatching { it.pause().stop().destroy() } }
        idle()
        app.unregisterActivityLifecycleCallbacks(AppLockGate)
        AppLock.resetForTest()
        AppSeal.resetForTest()
        LockWipeRegistry.clear()
    }

    // -----------------------------------------------------------------
    // Every way a dialog is shown
    // -----------------------------------------------------------------

    @Test
    fun aSecureScreensDialogCounts() {
        val dialog = SecureScreens.show(builder(host()).create())
        idle()

        assertTouchAndKeyCount(dialog)
    }

    @Test
    fun anOrdinaryDialogCounts() {
        val dialog = builder(host()).showCounted()
        idle()

        assertTouchAndKeyCount(dialog)
    }

    @Test
    fun aBottomSheetDialogCounts() {
        val dialog = CountedDialogs.show(sheet(host()))
        idle()

        assertTouchAndKeyCount(dialog)
    }

    @Test
    fun aHostedAnswerDialogCounts() {
        val host = host()
        val scope = CoroutineScope(Dispatchers.Main)
        scope.launch { awaitHostedAnswer(host) { builder, _ -> builder.setMessage("Allow?") } }
        idle()

        assertTouchAndKeyCount(ShadowDialog.getLatestDialog())
        scope.cancel()
    }

    @Test
    fun aDialogFragmentCounts() {
        val fragment = PlainFragment()
        fragment.show(host().supportFragmentManager, "plain")
        idle()

        assertTouchAndKeyCount(fragment.requireDialog())
    }

    @Test
    fun aBottomSheetFragmentInsideAFragmentCounts() {
        val parent = PlainFragment()
        parent.show(host().supportFragmentManager, "parent")
        idle()
        val child = SheetFragment()
        child.show(parent.childFragmentManager, "child")
        idle()

        assertTouchAndKeyCount(child.requireDialog())
    }

    // -----------------------------------------------------------------
    // What must not count
    // -----------------------------------------------------------------

    @Test
    fun aDialogOverAPromptHostDoesNotCount() {
        val host = Robolectric.buildActivity(TransparentBiometricActivity::class.java).get()
        host.setTheme(R.style.Theme_xKey)

        val dialogs = listOf(
            SecureScreens.show(builder(host).create()),
            builder(host).showCounted(),
            CountedDialogs.show(sheet(host))
        )
        idle()

        dialogs.forEach { assertTouchAndKeyDoNotCount(it) }
        dialogs.forEach { it.dismiss() }
    }

    @Test
    fun aDialogFragmentOverAPromptHostDoesNotCount() {
        // Created while locked: the lock screen closes itself once unlocked.
        AppLock.resetForTest { now }
        val controller = Robolectric.buildActivity(AppLockActivity::class.java).create().start()
        controllers += controller
        val fragment = PlainFragment()
        fragment.show(controller.get().supportFragmentManager, "plain")
        idle()
        assertTrue(fragment.requireDialog().isShowing)

        assertTouchAndKeyDoNotCount(fragment.requireDialog())
    }

    @Test
    fun anOpenDialogNobodyTouchesLocksAtTheTimeout() {
        // SystemClock, which the paused looper advances with the gate's timer.
        AppLock.resetForTest()
        AppLock.machine.unlocked()
        val dialog = builder(host()).showCounted()

        idleFor(4)
        touch(dialog, inside = true)
        idleFor(4)
        assertEquals(AppLockState.UNLOCKED, AppLock.machine.state.value)
        idleFor(1)

        assertEquals(AppLockState.LOCKED, AppLock.machine.state.value)
        assertEquals(LockReason.IDLE, AppLock.machine.lockReason)

        AppLock.machine.unlocked()
        AppSeal.state.markUnsealed()
        now += minutes(TIMEOUT)
        assertTrue(dialog.isShowing)
        assertTrue("the seal times out", AppSeal.state.checkTimeout(minutes(TIMEOUT)))
    }

    // -----------------------------------------------------------------
    // The dialog behaves as before
    // -----------------------------------------------------------------

    @Test
    fun aDialogShownAgainIsWrappedOnce() {
        val dialog = builder(host()).showCounted()
        val callback = dialog.window!!.callback
        idle()

        dialog.dismiss()
        idle()
        CountedDialogs.show(dialog)
        idle()

        assertSame(callback, dialog.window!!.callback)
        assertTouchAndKeyCount(dialog)
    }

    @Test
    fun aDialogFragmentStartedAgainIsWrappedOnce() {
        host()
        val controller = controllers.single()
        val fragment = PlainFragment()
        fragment.show((controller.get() as HostActivity).supportFragmentManager, "plain")
        idle()
        val callback = fragment.requireDialog().window!!.callback

        controller.pause().stop()
        controller.restart().resume()
        idle()

        assertSame(callback, fragment.requireDialog().window!!.callback)
        assertTouchAndKeyCount(fragment.requireDialog())
    }

    @Test
    fun backStillClosesTheDialog() {
        val host = host()
        for (dialog in listOf(builder(host).create(), sheet(host))) {
            var cancelled = 0
            dialog.setOnCancelListener { cancelled++ }
            CountedDialogs.show(dialog)
            idle()

            assertCounted { key(dialog, KeyEvent.KEYCODE_BACK) }

            assertEquals("${dialog::class.simpleName} cancelled", 1, cancelled)
            assertFalse(dialog.isShowing)
        }
    }

    @Test
    fun aTouchOutsideStillClosesTheDialog() {
        val host = host()
        for (dialog in listOf(builder(host).create(), sheet(host))) {
            var cancelled = 0
            dialog.setOnCancelListener { cancelled++ }
            CountedDialogs.show(dialog)
            idle()

            assertCounted { touch(dialog, inside = false) }

            assertEquals("${dialog::class.simpleName} cancelled", 1, cancelled)
            assertFalse(dialog.isShowing)
        }
    }

    @Test
    fun theButtonsStillAnswer() {
        val clicked = mutableListOf<Int>()
        for (which in listOf(DialogInterface.BUTTON_POSITIVE, DialogInterface.BUTTON_NEGATIVE)) {
            val dialog = MaterialAlertDialogBuilder(host())
                .setMessage("Delete?")
                .setPositiveButton("Yes") { _, button -> clicked += button }
                .setNegativeButton("No") { _, button -> clicked += button }
                .showCounted()
            idle()
            val button = dialog.getButton(which)
            val at = IntArray(2).also(button::getLocationInWindow)
            assertTrue("the button is laid out", button.width > 0 && button.height > 0)

            assertCounted { tap(dialog, at[0] + button.width / 2f, at[1] + button.height / 2f) }

            assertEquals(which, clicked.last())
            assertFalse(dialog.isShowing)
        }
        assertEquals(2, clicked.size)
    }

    // -----------------------------------------------------------------
    // A use that comes too late
    // -----------------------------------------------------------------

    /** The timer that locks in front can be late; the touch or key comes first. */
    @Test
    fun aTapOrKeyOnAButtonFromTheIdleDeadlineOnLocksAndDoesNotClick() {
        val tap = { dialog: Dialog, button: View ->
            val at = IntArray(2).also(button::getLocationInWindow)
            tap(dialog, at[0] + button.width / 2f, at[1] + button.height / 2f)
        }
        val key = { dialog: Dialog, button: View ->
            button.isFocusableInTouchMode = true
            assertTrue("the button has the focus", button.requestFocus())
            key(dialog, KeyEvent.KEYCODE_DPAD_CENTER)
        }
        for (use in listOf(tap, key)) {
            assertEquals("a timely use clicks", 1, clicksAfter(minutes(TIMEOUT) - 1, use))
            assertEquals(AppLockState.UNLOCKED, AppLock.machine.state.value)

            for (late in listOf(minutes(TIMEOUT), minutes(TIMEOUT + 1))) {
                assertEquals("a late use does not click", 0, clicksAfter(late, use))
                assertEquals(AppLockState.LOCKED, AppLock.machine.state.value)
                assertEquals(LockReason.IDLE, AppLock.machine.lockReason)
                assertTrue("the seal timer runs on", AppSeal.state.checkTimeout(late))
            }
        }
    }

    /** The clicks on a new dialog's button when [use] comes [idle] ms into the idle period. */
    private fun clicksAfter(idle: Long, use: (Dialog, View) -> Unit): Int {
        AppLock.machine.unlocked()
        AppSeal.state.markUnsealed()
        var clicks = 0
        val dialog = MaterialAlertDialogBuilder(host())
            .setMessage("Delete?")
            .setPositiveButton("Yes") { _, _ -> clicks++ }
            .showCounted()
        idle()
        val button = dialog.getButton(DialogInterface.BUTTON_POSITIVE)
        assertTrue("the button is laid out", button.width > 0 && button.height > 0)

        now += idle
        use(dialog, button)

        assertEquals("only a click closes the dialog", clicks == 0, dialog.isShowing)
        dialog.dismiss()
        return clicks
    }

    /**
     * An ordinary dialog stays open on a lock. A button in it that took a key
     * in time does not wait on for its long press when the key comes up late.
     */
    @Test
    fun aKeyHeldPastTheIdleDeadlineLeavesNoButtonPressed() {
        val timely = minutes(TIMEOUT) - 1
        for (paused in listOf(false, true)) {
            assertEquals("a key held in time", listOf("long click"), answersToAKey(paused, timely, longPress = true))
            assertEquals("a key released in time", listOf("click"), answersToAKey(paused, timely))
            assertEquals(AppLockState.UNLOCKED, AppLock.machine.state.value)

            for (late in listOf(minutes(TIMEOUT), minutes(TIMEOUT + 1))) {
                assertEquals("a key released late", emptyList<String>(), answersToAKey(paused, late))
                assertEquals(AppLockState.LOCKED, AppLock.machine.state.value)
                assertEquals(LockReason.IDLE, AppLock.machine.lockReason)
            }
        }
    }

    /**
     * What the button of a new dialog answers to a key that goes down now and
     * comes up [held] ms later on the clock of the lock. The long press runs
     * on the looper, which only runs in between for a [longPress].
     */
    private fun answersToAKey(paused: Boolean, held: Long, longPress: Boolean = false): List<String> {
        AppLock.machine.unlocked()
        AppSeal.state.markUnsealed()
        val answers = mutableListOf<String>()
        val controller = hostController()
        val dialog = builder(controller.get()).setPositiveButton("Yes", null).showCounted()
        idle()
        if (paused) controller.pause()
        val button = dialog.getButton(DialogInterface.BUTTON_POSITIVE)
        button.setOnClickListener { answers += "click" }
        button.setOnLongClickListener { answers.add("long click") }
        button.isFocusableInTouchMode = true
        assertTrue("the button has the focus", button.requestFocus())

        callback(dialog).dispatchKeyEvent(KeyEvent(KeyEvent.ACTION_DOWN, KeyEvent.KEYCODE_DPAD_CENTER))
        assertTrue("the button took the key", button.isPressed)
        if (longPress) idleForASecond()
        now += held
        callback(dialog).dispatchKeyEvent(KeyEvent(KeyEvent.ACTION_UP, KeyEvent.KEYCODE_DPAD_CENTER))
        assertFalse("the button is no longer pressed", button.isPressed)
        idleForASecond()

        assertFalse("the button stays released", button.isPressed)
        assertTrue("the dialog stays open", dialog.isShowing)
        dialog.dismiss()
        if (paused) controller.resume()
        return answers
    }

    // -----------------------------------------------------------------
    // FLAG_SECURE and the dismiss on lock stay where they were
    // -----------------------------------------------------------------

    @Test
    fun onlySecureScreensDialogsAreSecureAndCloseOnLock() {
        val host = host()
        val ordinary = builder(host).showCounted()
        val fragment = PlainFragment()
        fragment.show(host.supportFragmentManager, "plain")
        idle()
        val secret = SecureScreens.show(builder(host).create())
        idle()

        assertFalse(secure(ordinary))
        assertFalse(secure(fragment.requireDialog()))
        assertTrue(secure(secret))

        LockWipeRegistry.wipeAll()
        idle()

        assertTrue(ordinary.isShowing)
        assertTrue(fragment.requireDialog().isShowing)
        assertFalse(secret.isShowing)
    }

    // -----------------------------------------------------------------

    private fun host(): HostActivity = hostController().get()

    /** A new host on the screen; the tear-down destroys it. */
    private fun hostController(): ActivityController<HostActivity> =
        Robolectric.buildActivity(HostActivity::class.java).setup().also { controllers += it }

    private fun builder(host: Activity): MaterialAlertDialogBuilder =
        MaterialAlertDialogBuilder(host).setTitle("Title").setMessage("Message")

    private fun sheet(host: Activity): BottomSheetDialog =
        BottomSheetDialog(host).apply { setContentView(TextView(host).apply { text = "Sheet" }) }

    private fun assertTouchAndKeyCount(dialog: Dialog) {
        assertCounted { touch(dialog, inside = true) }
        assertCounted { key(dialog, KeyEvent.KEYCODE_A) }
        assertTrue("a touch inside leaves the dialog open", dialog.isShowing)
    }

    private fun assertTouchAndKeyDoNotCount(dialog: Dialog) {
        assertNotCounted { touch(dialog, inside = true) }
        assertNotCounted { key(dialog, KeyEvent.KEYCODE_A) }
    }

    /** [use], four minutes into the idle period, starts both idle periods again. */
    private fun assertCounted(use: () -> Unit) {
        val used = useAfterFourMinutes(use)
        now = used + minutes(TIMEOUT) - 1
        assertFalse("the app lock did not count the use", AppLock.machine.checkIdle())
        assertFalse("the app seal did not count the use",AppSeal.state.checkTimeout(minutes(TIMEOUT)))
        now = used + minutes(TIMEOUT)
        assertTrue("the app lock still times out", AppLock.machine.checkIdle())
        assertTrue("the app seal still times out", AppSeal.state.checkTimeout(minutes(TIMEOUT)))
    }

    /** [use], four minutes into the idle period, changes neither timer. */
    private fun assertNotCounted(use: () -> Unit) {
        val used = useAfterFourMinutes(use)
        now = used + minutes(1)
        assertTrue("the app lock times out", AppLock.machine.checkIdle())
        assertTrue("the app seal times out", AppSeal.state.checkTimeout(minutes(TIMEOUT)))
    }

    private fun useAfterFourMinutes(use: () -> Unit): Long {
        AppLock.machine.unlocked()
        AppSeal.state.markUnsealed()
        now += minutes(4)
        use()
        return now
    }

    private fun touch(dialog: Dialog, inside: Boolean) {
        val decor = dialog.window!!.decorView
        // A bottom sheet's window fills the screen: outside is above the sheet.
        when {
            inside && dialog is BottomSheetDialog -> tap(dialog, decor.width / 2f, decor.height - 1f)
            // The middle: a Material dialog's edge is an inset that counts as outside.
            inside -> tap(dialog, decor.width / 2f, decor.height / 2f)
            dialog is BottomSheetDialog -> tap(dialog, decor.width / 2f, 1f)
            else -> tap(dialog, -500f, -500f)
        }
    }

    private fun tap(dialog: Dialog, x: Float, y: Float) {
        val callback = callback(dialog)
        val start = SystemClock.uptimeMillis()
        for (action in listOf(MotionEvent.ACTION_DOWN, MotionEvent.ACTION_UP)) {
            val event = MotionEvent.obtain(start, start, action, x, y, 0)
            callback.dispatchTouchEvent(event)
            event.recycle()
        }
        idle()
    }

    private fun key(dialog: Dialog, code: Int) {
        val callback = callback(dialog)
        callback.dispatchKeyEvent(KeyEvent(KeyEvent.ACTION_DOWN, code))
        callback.dispatchKeyEvent(KeyEvent(KeyEvent.ACTION_UP, code))
        idle()
    }

    /** The callback the system hands a window's touches and keys to. */
    private fun callback(dialog: Dialog): Window.Callback {
        assertNotNull(dialog.window?.callback)
        return dialog.window!!.callback
    }

    private fun secure(dialog: Dialog): Boolean =
        dialog.window!!.attributes.flags and WindowManager.LayoutParams.FLAG_SECURE != 0

    private fun idle() = shadowOf(Looper.getMainLooper()).idle()

    /** Longer than a long press takes. */
    private fun idleForASecond() = shadowOf(Looper.getMainLooper()).idleFor(Duration.ofSeconds(1))

    private fun idleFor(minutes: Long) =
        shadowOf(Looper.getMainLooper()).idleFor(Duration.ofMinutes(minutes))

    private fun minutes(m: Int): Long = m * 60_000L

    private companion object {
        const val TIMEOUT = AppLockMachine.DEFAULT_IDLE_TIMEOUT_MINUTES
    }
}
