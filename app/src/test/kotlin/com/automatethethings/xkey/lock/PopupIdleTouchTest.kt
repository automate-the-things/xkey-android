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
import android.content.Context
import android.os.Bundle
import android.os.Looper
import android.os.SystemClock
import android.view.ContextThemeWrapper
import android.view.Gravity
import android.view.KeyEvent
import android.view.Menu
import android.view.MotionEvent
import android.view.View
import android.view.ViewConfiguration
import android.view.ViewGroup
import android.widget.AdapterView
import android.widget.ArrayAdapter
import android.widget.AutoCompleteTextView
import android.widget.FrameLayout
import android.widget.ListView
import android.widget.PopupMenu
import android.widget.PopupWindow
import android.widget.Spinner
import androidx.appcompat.app.AppCompatActivity
import com.automatethethings.xkey.R
import com.automatethethings.xkey.applock.LockWipeRegistry
import com.automatethethings.xkey.ui.CountedDropDownField
import com.automatethethings.xkey.ui.CountedPopups
import com.automatethethings.xkey.ui.CountedSpinner
import com.automatethethings.xkey.ui.TransparentBiometricActivity
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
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
import org.robolectric.util.ReflectionHelpers
import org.robolectric.util.ReflectionHelpers.ClassParameter
import java.time.Duration

/**
 * A popup menu and an open drop-down list have windows of their own. Using one
 * is use of the app: it restarts the idle timers of the app lock and the app
 * seal. What code does to them is not, and an open one nobody touches still
 * locks on time.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36], application = Application::class)
class PopupIdleTouchTest {

    class HostActivity : AppCompatActivity() {
        override fun onCreate(savedInstanceState: Bundle?) {
            setTheme(R.style.Theme_xKey)
            super.onCreate(savedInstanceState)
            setContentView(FrameLayout(this))
        }
    }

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
    // Popup menu
    // -----------------------------------------------------------------

    @Test
    fun choosingAMenuItemCounts() {
        val chosen = mutableListOf<Int>()
        val popup = open(menu(host()) { chosen += it })

        assertCounted { tapRow(popup, 1) }

        assertEquals(listOf(1), chosen)
        assertFalse(popup.isShowing)
    }

    @Test
    fun dismissingAMenuCounts() {
        for (dismiss in listOf(::tapOutside, ::back)) {
            val chosen = mutableListOf<Int>()
            val popup = open(menu(host()) { chosen += it })

            assertCounted { dismiss(popup) }

            assertFalse(popup.isShowing)
            assertEquals(emptyList<Int>(), chosen)
        }
    }

    /** A list that refreshes under an open menu may take the anchor's row away. */
    @Test
    fun aMenuOutlivesItsAnchorAndStillCounts() {
        val host = host()
        val anchor = anchor(host)
        val chosen = mutableListOf<Int>()
        val popup = open(menu(host, anchor) { chosen += it })

        assertNotCounted {
            (anchor.parent as ViewGroup).removeView(anchor)
            idle()
        }
        assertTrue(popup.isShowing)

        assertCounted { tapRow(popup, 1) }
        assertEquals(listOf(1), chosen)
    }

    @Test
    fun aMenuClosedByTheAppDoesNotCount() {
        val menu = menu(host()) {}
        val popup = open(menu)

        assertNotCounted {
            menu.dismiss()
            idle()
        }
        assertFalse(popup.isShowing)

        // Shown again, the person's closing counts again.
        val again = open(menu)
        assertCounted { back(again) }
        assertFalse(again.isShowing)
    }

    @Test
    fun theLockWipeClosesEveryOpenMenu() {
        val host = host()
        val closed = mutableListOf<String>()
        val popups = listOf("first", "second").map { name ->
            open(menu(host) {}.apply { setOnDismissListener { closed += name } })
        }

        assertNotCounted {
            assertEquals(emptyList<LockWipeRegistry.Failure>(), LockWipeRegistry.wipeAll())
            idle()
        }

        assertEquals(listOf(false, false), popups.map { it.isShowing })
        assertEquals(setOf("first", "second"), closed.toSet())
        assertEquals("each closed once", 2, closed.size)
    }

    @Test
    fun theLockWipeLeavesAMenuThatIsClosedAlone() {
        val host = host()
        val closed = mutableListOf<String>()
        fun named(name: String) = menu(host) {}.apply { setOnDismissListener { closed += name } }
        back(open(named("closed")))
        assertEquals("no wipe without an open menu", emptySet<String>(), LockWipeRegistry.registeredNames())
        val popup = open(named("open"))

        LockWipeRegistry.wipeAll()
        idle()

        assertFalse(popup.isShowing)
        assertEquals(listOf("closed", "open"), closed)
        assertEquals(emptySet<String>(), LockWipeRegistry.registeredNames())
    }

    @Test
    fun aDismissListenerRunsAndTheClosingStillCounts() {
        val heard = mutableListOf<PopupMenu>()
        val menu = menu(host()) {}.apply { setOnDismissListener { heard += it } }
        val popup = open(menu)

        assertCounted { back(popup) }

        assertEquals(listOf(menu), heard)
    }

    // -----------------------------------------------------------------
    // Drop-down list of a Spinner
    // -----------------------------------------------------------------

    @Test
    fun touchesAndKeysInASpinnerListCount() {
        val popup = open(spinner(host()))

        assertCounted { send(popup, MotionEvent.ACTION_DOWN, 20f, 20f) }
        assertCounted { send(popup, MotionEvent.ACTION_MOVE, 20f, 10f) }
        assertCounted { send(popup, MotionEvent.ACTION_CANCEL, 20f, 10f) }
        assertCounted { key(popup, KeyEvent.KEYCODE_DPAD_DOWN) }

        assertTrue(popup.isShowing)
    }

    @Test
    fun choosingASpinnerEntryCounts() {
        val spinner = spinner(host())
        val popup = open(spinner)

        assertCounted { tapRow(popup, 2) }

        assertEquals(2, spinner.selectedItemPosition)
        assertFalse(popup.isShowing)
    }

    @Test
    fun dismissingASpinnerListCounts() {
        for (dismiss in listOf(::tapOutside, ::back)) {
            val spinner = spinner(host())
            val popup = open(spinner)

            assertCounted { dismiss(popup) }

            assertFalse(popup.isShowing)
            assertEquals(0, spinner.selectedItemPosition)
        }
    }

    // -----------------------------------------------------------------
    // Drop-down list of a text field
    // -----------------------------------------------------------------

    @Test
    fun touchesInAFieldListCount() {
        val popup = open(field(host()))

        assertCounted { send(popup, MotionEvent.ACTION_DOWN, 20f, 20f) }
        assertCounted { send(popup, MotionEvent.ACTION_MOVE, 20f, 10f) }
        assertCounted { send(popup, MotionEvent.ACTION_CANCEL, 20f, 10f) }

        assertTrue(popup.isShowing)
    }

    @Test
    fun choosingAFieldEntryCounts() {
        val field = field(host())
        val popup = open(field)

        assertCounted { tapRow(popup, 2) }

        assertEquals("Entry 2", field.text.toString())
        assertFalse(popup.isShowing)
    }

    @Test
    fun goingBackFromAFieldListCounts() {
        val field = field(host())
        val popup = open(field)

        // The field takes this key before its window's callback sees it.
        assertCounted {
            field.dispatchKeyEventPreIme(KeyEvent(KeyEvent.ACTION_DOWN, KeyEvent.KEYCODE_BACK))
            field.dispatchKeyEventPreIme(KeyEvent(KeyEvent.ACTION_UP, KeyEvent.KEYCODE_BACK))
            idle()
        }

        assertFalse(popup.isShowing)
    }

    // -----------------------------------------------------------------
    // What must not count
    // -----------------------------------------------------------------

    @Test
    fun whatCodeSelectsDoesNotCount() {
        val host = host()

        assertNotCounted {
            val selected = mutableListOf<Int>()
            val spinner = spinner(host)
            spinner.onItemSelectedListener = object : AdapterView.OnItemSelectedListener {
                override fun onItemSelected(parent: AdapterView<*>?, view: View?, position: Int, id: Long) {
                    selected += position
                }

                override fun onNothingSelected(parent: AdapterView<*>?) = Unit
            }
            idle()
            spinner.setSelection(3)
            idle()
            assertEquals(3, selected.last())
            spinner.adapter = entries(host)
            field(host).setText("Entry 1", false)
            idle()
        }
    }

    @Test
    fun openingAPopupDoesNotCountByItself() {
        val host = host()
        assertNotCounted { open(menu(host) {}) }
        assertNotCounted { open(spinner(host)) }
        assertNotCounted { open(field(host)) }
    }

    @Test
    fun aPopupClosedByTheLockDoesNotCount() {
        val host = host()
        val spinner = spinner(host)
        val list = open(spinner)
        // The gate hides the content; the next layout pass closes the list.
        assertClosingWhileLockedDoesNotCount(list) { spinner.viewTreeObserver.dispatchOnGlobalLayout() }

        AppLock.machine.unlocked()
        val menu = menu(host) {}
        assertClosingWhileLockedDoesNotCount(open(menu)) { menu.dismiss() }
    }

    /** Only the seal's timer shows it: an unlock starts the lock's again. */
    private fun assertClosingWhileLockedDoesNotCount(popup: PopupWindow, close: () -> Unit) {
        AppSeal.state.markUnsealed()
        now += minutes(4)

        AppLock.machine.lock(LockReason.IDLE)
        close()
        idle()

        assertFalse("the popup is closed", popup.isShowing)
        now += minutes(1)
        assertTrue("the app seal times out", AppSeal.state.checkTimeout(minutes(TIMEOUT)))
        AppSeal.state.markUnsealed()
    }

    @Test
    fun aListClosedWithItsViewDoesNotCount() {
        val host = host()
        for (view in listOf(spinner(host), field(host))) {
            val popup = if (view is Spinner) open(view) else open(view as AutoCompleteTextView)

            assertNotCounted {
                (view.parent as ViewGroup).removeView(view)
                idle()
            }

            assertFalse(popup.isShowing)
        }
    }

    @Test
    fun aListClosedByHidingItsSpinnerDoesNotCount() {
        val spinner = spinner(host())
        val popup = open(spinner)

        assertNotCounted {
            spinner.visibility = View.GONE
            idle()
        }

        assertFalse(popup.isShowing)
    }

    @Test
    fun aFieldListClosedByAnotherWindowDoesNotCount() {
        val popup = open(field(host()))

        assertNotCounted {
            controllers.single().windowFocusChanged(false)
            idle()
        }

        assertFalse(popup.isShowing)
    }

    @Test
    fun aPopupOverAPromptHostDoesNotCount() {
        val prompt = Robolectric.buildActivity(TransparentBiometricActivity::class.java).get()
        val host = host()

        assertNotCounted { AppLockGate.countPopupUse(prompt) }
        assertCounted { AppLockGate.countPopupUse(ContextThemeWrapper(host, 0)) }
    }

    /** The timer that locks in front can be late; the use of the popup comes first. */
    @Test
    fun aUseFromTheIdleDeadlineOnLocksAndStartsNoTimer() {
        val host = host()
        val uses = listOf<() -> () -> Unit>(
            { open(menu(host) {}).let { { back(it) } } },
            { open(spinner(host)).let { { send(it, MotionEvent.ACTION_DOWN, 20f, 20f) } } },
            { open(field(host)).let { { send(it, MotionEvent.ACTION_DOWN, 20f, 20f) } } },
        )
        for (late in listOf(minutes(TIMEOUT), minutes(TIMEOUT + 1))) {
            for (openPopup in uses) {
                AppLock.machine.unlocked()
                AppSeal.state.markUnsealed()
                val use = openPopup()

                now += late
                use()

                assertEquals(AppLockState.LOCKED, AppLock.machine.state.value)
                assertEquals(LockReason.IDLE, AppLock.machine.lockReason)
                assertTrue("the seal timer runs on", AppSeal.state.checkTimeout(late))
            }
        }
    }

    @Test
    fun choosingAMenuItemFromTheIdleDeadlineOnLocksAndDoesNotRunItsAction() {
        val host = host()
        for (late in listOf(minutes(TIMEOUT), minutes(TIMEOUT + 1))) {
            AppLock.machine.unlocked()
            AppSeal.state.markUnsealed()
            val chosen = mutableListOf<Int>()
            val popup = open(menu(host) { chosen += it })

            now += late
            tapRow(popup, 1)

            assertEquals(emptyList<Int>(), chosen)
            assertFalse("the menu is closed", popup.isShowing)
            assertEquals(AppLockState.LOCKED, AppLock.machine.state.value)
            assertEquals(LockReason.IDLE, AppLock.machine.lockReason)
            assertTrue("the seal timer runs on", AppSeal.state.checkTimeout(late))
        }
    }

    @Test
    fun aMenuItemListenerCanBeCleared() {
        val chosen = mutableListOf<Int>()
        val popup = open(menu(host()) { chosen += it }.apply { setOnMenuItemClickListener(null) })

        assertCounted { tapRow(popup, 1) }

        assertEquals(emptyList<Int>(), chosen)
        assertFalse(popup.isShowing)
    }

    @Test
    fun aTapInASpinnerListFromTheIdleDeadlineOnLocksAndChoosesNothing() {
        val host = host()
        assertOnlyATimelyTapChooses(0, 2) {
            val spinner = spinner(host)
            open(spinner) to { spinner.selectedItemPosition }
        }
    }

    @Test
    fun aTapInAFieldListFromTheIdleDeadlineOnLocksAndChoosesNothing() {
        val host = host()
        assertOnlyATimelyTapChooses("", "Entry 2") {
            val field = field(host)
            open(field) to { field.text.toString() }
        }
    }

    @Test
    fun aKeyInASpinnerListFromTheIdleDeadlineOnLocksAndChoosesNothing() {
        val host = host()
        for ((idle, choice) in listOf(minutes(TIMEOUT) - 1 to 1, minutes(TIMEOUT) to 0, minutes(TIMEOUT + 1) to 0)) {
            AppLock.machine.unlocked()
            AppSeal.state.markUnsealed()
            val spinner = spinner(host)
            val popup = open(spinner)
            key(popup, KeyEvent.KEYCODE_DPAD_DOWN)
            assertEquals("the second row is selected", 1, list(popup.contentView.rootView)!!.selectedItemPosition)

            now += idle
            key(popup, KeyEvent.KEYCODE_DPAD_CENTER)

            assertEquals("the choice after $idle ms", choice, spinner.selectedItemPosition)
            assertEquals("locked after $idle ms", choice == 0, AppLock.machine.isLocked)
        }
    }

    /**
     * A tap on the third row of the list [open] opens turns its choice from
     * [before] to [after] only before the deadline. From the deadline on it
     * locks the app instead, also when only the finger's lifting is late.
     */
    private fun <T> assertOnlyATimelyTapChooses(before: T, after: T, open: () -> Pair<PopupWindow, () -> T>) {
        for (idle in listOf(minutes(TIMEOUT) - 1, minutes(TIMEOUT), minutes(TIMEOUT + 1))) {
            for (held in listOf(false, true)) {
                AppLock.machine.unlocked()
                AppSeal.state.markUnsealed()
                val (popup, choice) = open()
                val root = popup.contentView.rootView
                val (x, y) = rowCentre(popup, 2)
                assertEquals(before, choice())

                if (held) dispatch(root, MotionEvent.ACTION_DOWN, x, y)
                now += idle
                if (!held) dispatch(root, MotionEvent.ACTION_DOWN, x, y)
                dispatch(root, MotionEvent.ACTION_UP, x, y)
                idle()

                val late = idle >= minutes(TIMEOUT)
                assertEquals("the choice after $idle ms, held $held", if (late) before else after, choice())
                assertEquals("locked after $idle ms, held $held", late, AppLock.machine.isLocked)
                if (late) assertEquals(LockReason.IDLE, AppLock.machine.lockReason)
            }
        }
    }

    @Test
    fun aTouchHeldInAListPastTheIdleDeadlineArrivesAsACancel() {
        val host = host()
        val lists = listOf<(Activity) -> PopupWindow>({ open(spinner(it)) }, { open(field(it)) })
        for ((kind, open) in lists.withIndex()) {
            for (held in listOf(minutes(TIMEOUT) - 1, minutes(TIMEOUT), minutes(TIMEOUT + 1))) {
                AppLock.machine.unlocked()
                AppSeal.state.markUnsealed()
                val popup = open(host)
                val watching = list(popup.contentView.rootView)!!.adapter
                popup.dismiss()
                idle()
                val list = attach(host, RecordingList(host).apply { adapter = watching })
                val late = held >= minutes(TIMEOUT)
                val case = "list $kind after $held ms"

                touchFirstRow(list, MotionEvent.ACTION_DOWN)
                shadowOf(Looper.getMainLooper())
                    .idleFor(Duration.ofMillis(ViewConfiguration.getTapTimeout() + 20L))
                assertTrue("$case: the list is pressed", list.isPressed)
                assertTrue("$case: the row is pressed", list.getChildAt(0).isPressed)
                now += held
                touchFirstRow(list, MotionEvent.ACTION_UP)

                val end = if (late) MotionEvent.ACTION_CANCEL else MotionEvent.ACTION_UP
                assertEquals("$case: what arrives", listOf(MotionEvent.ACTION_DOWN, end), list.actions)
                if (!late) idle()
                assertFalse("$case: the list is no longer pressed", list.isPressed)
                assertFalse("$case: the row is no longer pressed", list.getChildAt(0).isPressed)
                assertEquals("$case: locked", late, AppLock.machine.isLocked)
                (list.parent as ViewGroup).removeView(list)
            }
        }
    }

    /**
     * A list that keeps what its [onTouchEvent] gets. With the adapter of an
     * open list it is watched as that list is, and a lock does not take it
     * out of its window.
     */
    private class RecordingList(context: Context) : ListView(context) {
        val actions = mutableListOf<Int>()

        override fun onTouchEvent(ev: MotionEvent): Boolean {
            actions += ev.actionMasked
            return super.onTouchEvent(ev)
        }
    }

    /** Hands [list] a touch on its first row, which it takes and does not change. */
    private fun touchFirstRow(list: ListView, action: Int) {
        val row = list.getChildAt(0)
        val at = SystemClock.uptimeMillis()
        val event = MotionEvent.obtain(at, at, action, row.left + row.width / 2f, row.top + row.height / 2f, 0)
        assertTrue("the list takes the touch", list.dispatchTouchEvent(event))
        assertEquals("the event is unchanged", action, event.action)
        event.recycle()
    }

    @Test
    fun anOpenPopupNobodyTouchesLocksAtTheTimeout() {
        // SystemClock, which the paused looper advances with the gate's timer.
        AppLock.resetForTest()
        AppLock.machine.unlocked()
        val host = host()
        for (popup in listOf<() -> PopupWindow>({ open(menu(host) {}) }, { open(field(host)) }, { open(spinner(host)) })) {
            AppLock.machine.unlocked()
            popup()

            idleFor(4)
            assertEquals(AppLockState.UNLOCKED, AppLock.machine.state.value)
            idleFor(1)

            assertEquals(AppLockState.LOCKED, AppLock.machine.state.value)
            assertEquals(LockReason.IDLE, AppLock.machine.lockReason)
            // Back in front, as after the lock screen.
            AppLock.machine.unlocked()
            controllers.single().pause().resume()
        }
    }

    // -----------------------------------------------------------------
    // The list behaves as before
    // -----------------------------------------------------------------

    @Test
    fun anEntryTheAdapterDisablesStaysDisabled() {
        val host = host()
        val spinner = attach(host, CountedSpinner(host))
        spinner.adapter = object : ArrayAdapter<String>(
            host, android.R.layout.simple_spinner_dropdown_item, List(3) { "Entry $it" }
        ) {
            override fun areAllItemsEnabled() = false
            override fun isEnabled(position: Int) = position != 1
        }
        idle()
        val popup = open(spinner)

        tapRow(popup, 1)
        assertTrue(popup.isShowing)
        assertEquals(0, spinner.selectedItemPosition)

        tapRow(popup, 2)
        assertEquals(2, spinner.selectedItemPosition)
    }

    @Test
    fun aSpinnerReturnsTheAdapterItWasGiven() {
        val host = host()
        val spinner = attach(host, CountedSpinner(host))
        assertNull(spinner.adapter)

        for (given in listOf(entries(host), entries(host))) {
            spinner.adapter = given
            idle()
            assertSame(given, spinner.adapter)
        }

        spinner.adapter = null
        idle()
        assertNull(spinner.adapter)
    }

    @Test
    fun aFieldReturnsTheAdapterItWasGiven() {
        val host = host()
        val field = attach(host, CountedDropDownField(host))
        assertNull(field.adapter)

        for (given in listOf(entries(host), entries(host))) {
            field.setAdapter(given)
            assertSame(given, field.adapter)
        }

        field.setAdapter(null as ArrayAdapter<String>?)
        assertNull(field.adapter)
    }

    // -----------------------------------------------------------------

    private fun menu(host: Activity, anchor: View = anchor(host), chosen: (Int) -> Unit): PopupMenu =
        CountedPopups.menu(host, anchor, Gravity.END).apply {
            repeat(3) { menu.add(Menu.NONE, it, it, "Item $it") }
            setOnMenuItemClickListener { item ->
                chosen(item.itemId)
                true
            }
        }

    private fun spinner(host: Activity): Spinner = attach(host, CountedSpinner(host).apply { adapter = entries(host) })

    private fun field(host: Activity): AutoCompleteTextView =
        attach(host, CountedDropDownField(host).apply { setAdapter(entries(host)) })

    private fun entries(host: Activity) =
        ArrayAdapter(host, android.R.layout.simple_spinner_dropdown_item, List(30) { "Entry $it" })

    private fun anchor(host: Activity): View = attach(host, View(host))

    private fun <V : View> attach(host: Activity, view: V): V {
        host.findViewById<ViewGroup>(android.R.id.content).addView(view, FrameLayout.LayoutParams(300, 60))
        idle()
        return view
    }

    private fun open(menu: PopupMenu): PopupWindow = opened { menu.show() }

    private fun open(spinner: Spinner): PopupWindow = opened { spinner.performClick() }

    private fun open(field: AutoCompleteTextView): PopupWindow = opened { field.showDropDown() }

    private fun opened(open: () -> Unit): PopupWindow {
        open()
        idle()
        return shadowOf(app).latestPopupWindow.also { assertTrue("the popup is open", it.isShowing) }
    }

    /**
     * An activity in front, with the window focus. Robolectric does not tell a
     * window that its app is visible, which a spinner asks before it keeps its
     * list open, so this does.
     */
    private fun host(): HostActivity {
        val host = Robolectric.buildActivity(HostActivity::class.java).setup().also { controllers += it }
        val decor = host.get().window.decorView
        ReflectionHelpers.callInstanceMethod<Unit>(
            decor.parent, "dispatchAppVisibility", ClassParameter.from(Boolean::class.javaPrimitiveType, true)
        )
        host.windowFocusChanged(true)
        idle()
        assertEquals(View.VISIBLE, decor.windowVisibility)
        return host.get()
    }

    /** [use], four minutes into the idle period, starts both idle periods again. */
    private fun assertCounted(use: () -> Unit) {
        val used = useAfterFourMinutes(use)
        now = used + minutes(TIMEOUT) - 1
        assertFalse("the app lock did not count the use", AppLock.machine.checkIdle())
        assertFalse("the app seal did not count the use", AppSeal.state.checkTimeout(minutes(TIMEOUT)))
        now = used + minutes(TIMEOUT)
        assertTrue("the app seal still times out", AppSeal.state.checkTimeout(minutes(TIMEOUT)))
        AppSeal.state.markUnsealed()
    }

    /** [use], four minutes into the idle period, changes neither timer. */
    private fun assertNotCounted(use: () -> Unit) {
        val used = useAfterFourMinutes(use)
        now = used + minutes(1)
        assertTrue("the app seal times out", AppSeal.state.checkTimeout(minutes(TIMEOUT)))
        AppSeal.state.markUnsealed()
        // Reads the deadline: a lock here would close the popups under test.
        assertEquals("the app lock times out", now, AppLock.machine.idleDeadline())
    }

    private fun useAfterFourMinutes(use: () -> Unit): Long {
        AppLock.machine.unlocked()
        AppSeal.state.markUnsealed()
        now += minutes(4)
        use()
        return now
    }

    private fun tapRow(popup: PopupWindow, row: Int) {
        val (x, y) = rowCentre(popup, row)
        tap(popup, x, y)
    }

    private fun rowCentre(popup: PopupWindow, row: Int): Pair<Float, Float> {
        val view = list(popup.contentView.rootView)!!.getChildAt(row)
        val at = IntArray(2).also(view::getLocationInWindow)
        assertTrue("the row is laid out", view.width > 0 && view.height > 0)
        return at[0] + view.width / 2f to at[1] + view.height / 2f
    }

    private fun tapOutside(popup: PopupWindow) = tap(popup, -500f, -500f)

    private fun back(popup: PopupWindow) = key(popup, KeyEvent.KEYCODE_BACK)

    private fun tap(popup: PopupWindow, x: Float, y: Float) {
        send(popup, MotionEvent.ACTION_DOWN, x, y)
        send(popup, MotionEvent.ACTION_UP, x, y)
    }

    private fun send(popup: PopupWindow, action: Int, x: Float, y: Float) {
        dispatch(popup.contentView.rootView, action, x, y)
        idle()
    }

    /** Hands a touch to [root], a popup's window, as the system does. */
    private fun dispatch(root: View, action: Int, x: Float, y: Float) {
        val at = SystemClock.uptimeMillis()
        val event = MotionEvent.obtain(at, at, action, x, y, 0)
        root.dispatchTouchEvent(event)
        event.recycle()
    }

    private fun key(popup: PopupWindow, code: Int) {
        val root = popup.contentView.rootView
        root.dispatchKeyEvent(KeyEvent(KeyEvent.ACTION_DOWN, code))
        root.dispatchKeyEvent(KeyEvent(KeyEvent.ACTION_UP, code))
        idle()
    }

    private fun list(view: View): ListView? = when (view) {
        is ListView -> view
        is ViewGroup -> (0 until view.childCount).firstNotNullOfOrNull { list(view.getChildAt(it)) }
        else -> null
    }

    /** Long enough for a tapped row's click and for a closing list to fade out. */
    private fun idle() = shadowOf(Looper.getMainLooper()).idleFor(Duration.ofSeconds(1))

    private fun idleFor(minutes: Long) =
        shadowOf(Looper.getMainLooper()).idleFor(Duration.ofMinutes(minutes))

    private fun minutes(m: Int): Long = m * 60_000L

    private companion object {
        const val TIMEOUT = AppLockMachine.DEFAULT_IDLE_TIMEOUT_MINUTES
    }
}
