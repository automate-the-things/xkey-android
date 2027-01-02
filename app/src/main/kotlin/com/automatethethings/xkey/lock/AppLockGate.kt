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
import android.content.BroadcastReceiver
import android.content.Context
import android.content.ContextWrapper
import android.content.Intent
import android.content.IntentFilter
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.view.KeyEvent
import android.view.KeyboardShortcutGroup
import android.view.Menu
import android.view.MotionEvent
import android.view.View
import android.view.Window
import androidx.core.content.ContextCompat
import androidx.fragment.app.DialogFragment
import androidx.fragment.app.Fragment
import androidx.fragment.app.FragmentActivity
import androidx.fragment.app.FragmentManager
import com.automatethethings.xkey.credential.ui.CredentialSelectorActivity
import com.automatethethings.xkey.media.MediaSigningService
import com.automatethethings.xkey.ui.AppLockActivity
import com.automatethethings.xkey.ui.CryptoSigningActivity
import com.automatethethings.xkey.ui.TransparentBiometricActivity
import com.automatethethings.xkey.ui.UnsealActivity
import java.lang.ref.WeakReference
import java.util.Collections
import java.util.WeakHashMap
import kotlin.reflect.KClass

/**
 * The one gate that decides what a locked app shows.
 * [com.automatethethings.xkey.XKeyApplication] registers it for every
 * activity.
 *
 * - A gated activity ([isGated]) resumed while [AppLock.machine] is locked
 *   starts [AppLockActivity] over itself. The gated activity is not finished
 *   or blocked: it stays created under the lock screen, so intents it handles
 *   (a USB accessory attach on MainActivity) still run.
 * - While the app is locked, a gated activity that is started (on screen, or
 *   about to be) has its content view hidden: when it starts or resumes
 *   locked, and at the moment of a lock while it is shown, including when it
 *   is paused under a translucent prompt. A lock made on the main thread
 *   hides it at once; a lock from another thread hides it by the next
 *   main-thread turn. So no key, code, entry or contact is drawn before or
 *   behind the lock screen. The content comes back when it resumes unlocked
 *   or the app unlocks.
 * - Only the content view is hidden here, which closes an open drop-down list
 *   with it. A dialog and a popup menu are windows of their own, which the
 *   lock closes through [com.automatethethings.xkey.applock.LockWipeRegistry]:
 *   every dialog a secret screen opens, shown by
 *   [com.automatethethings.xkey.ui.SecureScreens.show], and every menu of
 *   [com.automatethethings.xkey.ui.CountedPopups].
 * - A touch event or key event counts as user activity
 *   ([AppLockMachine.touch], [AppSeal.touch]) on a gated activity's window and
 *   on the window of every dialog and bottom sheet over it
 *   ([countUserActivity]). The gate wraps the activity's window when it is
 *   created and a DialogFragment's when it starts;
 *   [com.automatethethings.xkey.ui.SecureScreens.show] and
 *   [com.automatethethings.xkey.ui.CountedDialogs.show] wrap the dialogs they
 *   show. Popup menus and drop-down lists, which have no such window, report
 *   their use ([countPopupUse], [com.automatethethings.xkey.ui.CountedPopups]).
 *   The check for a timeout that has passed ([countUse]) covers the touch
 *   events and key events of these windows, the choice of a menu item, and
 *   the touch events and key events in a drop-down list. One of these that
 *   comes after a timeout seals or locks the app, reaches no view but as the
 *   cancel of a touch, and starts no timer.
 * - Every activity start runs [AppLockMachine.checkIdle], so a timeout that
 *   passed in the background locks on return; while a gated activity is in
 *   front, a main-looper timer checks again at the idle deadline, and a lock
 *   from anywhere starts the lock screen over it.
 * - The [EXEMPT] activities host the per-use key prompts of paired desktops
 *   and the credential provider, which keep working while the app is locked,
 *   and the lock screen itself. The gate never touches them, so a lock never
 *   cancels a running prompt.
 * - The screen turning off locks the app when the stored setting asks for it
 *   ([registerScreenOffReceiver], [AppLockMachine.screenOff]).
 * - A gated activity resumed unlocked is where the app is in the foreground
 *   and unlocked, so paused media auto-signing resumes from here
 *   ([MediaSigningService.resumeIfPaused]).
 */
object AppLockGate : Application.ActivityLifecycleCallbacks {

    /**
     * The only exemption list: the activities shown while locked. Change it
     * here, or extend [isGated], never with a second list. The gate only
     * compares classes against it; it never starts these activities.
     */
    val EXEMPT: Set<KClass<out Activity>> = setOf(
        // Key prompts of paired desktops.
        TransparentBiometricActivity::class,
        // PER_OPERATION signing for paired desktops.
        CryptoSigningActivity::class,
        // Passkeys through the credential provider.
        CredentialSelectorActivity::class,
        // The lock screen.
        AppLockActivity::class,
        // The unseal screen.
        UnsealActivity::class,
    )

    /**
     * Whether [activity] routes to the lock screen while the app is locked, or
     * to the unseal screen while it is sealed.
     */
    fun isGated(activity: Activity): Boolean = activity::class !in EXEMPT

    private val handler by lazy { Handler(Looper.getMainLooper()) }

    /** The gated activity in front, while it is resumed. */
    private var front: WeakReference<Activity>? = null

    /** The machine [onLockTransition] is registered on. */
    private var watched: AppLockMachine? = null

    private val idleCheck = Runnable { checkIdleInFront() }

    /** Locks on [Intent.ACTION_SCREEN_OFF] when the machine's switch is on. */
    private val screenOffReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) {
            if (intent.action == Intent.ACTION_SCREEN_OFF) AppLock.machine.screenOff()
        }
    }

    private var screenOffRegistered = false

    /**
     * Listens for the screen turning off. The action cannot be declared in the
     * manifest, so the application registers this at start; a second call is
     * a no-op.
     */
    @Synchronized
    fun registerScreenOffReceiver(context: Context) {
        if (screenOffRegistered) return
        ContextCompat.registerReceiver(
            context.applicationContext,
            screenOffReceiver,
            IntentFilter(Intent.ACTION_SCREEN_OFF),
            ContextCompat.RECEIVER_NOT_EXPORTED
        )
        screenOffRegistered = true
    }

    /** Stops listening for the screen turning off; tests only need this. */
    @Synchronized
    fun unregisterScreenOffReceiver(context: Context) {
        if (!screenOffRegistered) return
        runCatching { context.applicationContext.unregisterReceiver(screenOffReceiver) }
        screenOffRegistered = false
    }

    /**
     * The gated activities between start and stop, which may be on screen.
     * Read and written on the main thread only.
     */
    private val shown = mutableListOf<WeakReference<Activity>>()

    /** The content views this gate hid; only these are shown again on unlock. */
    private val hidden: MutableSet<View> = Collections.newSetFromMap(WeakHashMap())

    private val onLockTransition: (LockTransition) -> Unit = { transition ->
        // Hide at once when the lock is made on the main thread; a lock from
        // another thread hides by the next main-thread turn, so content may
        // still be drawn until then.
        if (Looper.myLooper() == Looper.getMainLooper()) {
            syncShownContent()
        } else {
            handler.post { syncShownContent() }
        }
        if (transition.state == AppLockState.LOCKED) handler.post { gateFront() }
    }

    private val onSeal = AppSeal.Listener { sealed, _ ->
        if (sealed) handler.post { gateFront() }
    }

    override fun onActivityCreated(activity: Activity, savedInstanceState: Bundle?) {
        if (!isGated(activity)) return
        countUserActivity(activity.window)
        (activity as? FragmentActivity)?.supportFragmentManager
            ?.registerFragmentLifecycleCallbacks(dialogFragments, true)
    }

    /** Counts the dialog of every DialogFragment, which is shown by its start. */
    private val dialogFragments = object : FragmentManager.FragmentLifecycleCallbacks() {
        override fun onFragmentStarted(fm: FragmentManager, f: Fragment) {
            countUserActivity((f as? DialogFragment)?.dialog?.window)
        }
    }

    /**
     * Counts every touch and key on [window], an activity's or a dialog's, as
     * user activity from now on. A window is wrapped once, however often this
     * is called. Does nothing for a window over no activity or over an
     * [EXEMPT] one. Call it for a dialog once it is shown: AppCompat sets a
     * callback of its own before that.
     */
    internal fun countUserActivity(window: Window?) {
        val callback = window?.callback ?: return
        if (callback is TouchForwardingCallback) return
        val activity = activityUnder(window.context) ?: return
        if (isGated(activity)) window.callback = TouchForwardingCallback(window, callback)
    }

    /**
     * Counts one use of a popup menu or drop-down list shown from [context] as
     * user activity. Such a popup has no [Window] for [countUserActivity].
     * Does nothing over no activity or an [EXEMPT] one, nor while the app is
     * locked or sealed: a lock closes an open list, which is not a use of it.
     *
     * @return whether the use may go on: false if the app is locked or sealed,
     *   also by this use coming too late; always true over no activity or an
     *   [EXEMPT] one
     */
    internal fun countPopupUse(context: Context): Boolean {
        val activity = activityUnder(context) ?: return true
        return !isGated(activity) || countUse()
    }

    /**
     * Counts one use of the app: starts the idle timers of the lock and the
     * seal again. The timer that locks in front can run late, for example
     * after the phone slept, so a timeout that has passed is applied first; a
     * use of an app that is then sealed or locked starts neither timer.
     *
     * @return whether the app is open, neither locked nor sealed; if not, the
     *   caller stops the use
     */
    private fun countUse(): Boolean {
        AppSeal.checkTimeout()
        AppLock.machine.checkIdle()
        if (AppLock.machine.isLocked || AppSeal.isSealed) return false
        AppLock.machine.touch()
        AppSeal.touch()
        return true
    }

    /**
     * Hands [use] a copy of [event] that is a cancel, for a touch that may not
     * go on. The copy is recycled after [use]; [event] is not changed.
     */
    internal fun withCancelOf(event: MotionEvent, use: (MotionEvent) -> Unit) {
        val cancel = MotionEvent.obtain(event)
        try {
            cancel.action = MotionEvent.ACTION_CANCEL
            use(cancel)
        } finally {
            cancel.recycle()
        }
    }

    /** The activity under [context]'s wrappers. */
    private fun activityUnder(context: Context): Activity? {
        var at: Context? = context
        while (at != null) {
            if (at is Activity) return at
            at = (at as? ContextWrapper)?.baseContext
        }
        return null
    }

    override fun onActivityStarted(activity: Activity) {
        AppSeal.checkTimeout()
        AppLock.machine.checkIdle()
        if (!isGated(activity)) return
        if (shown.none { it.get() === activity }) shown += WeakReference(activity)
        watch(AppLock.machine)
        syncContent(activity)
    }

    override fun onActivityResumed(activity: Activity) {
        if (!isGated(activity)) return
        front = WeakReference(activity)
        watch(AppLock.machine)
        syncContent(activity)
        AppSeal.addListener(onSeal)
        if (AppSeal.isSealed || AppLock.machine.isLocked) {
            showLockScreen(activity)
        } else {
            scheduleIdleCheck()
            MediaSigningService.resumeIfPaused(activity)
        }
    }

    override fun onActivityPaused(activity: Activity) {
        if (front?.get() !== activity) return
        front = null
        handler.removeCallbacks(idleCheck)
    }

    override fun onActivityStopped(activity: Activity) = forget(activity)

    override fun onActivitySaveInstanceState(activity: Activity, outState: Bundle) = Unit

    override fun onActivityDestroyed(activity: Activity) = forget(activity)

    /** Drops [activity]; stops listening once no gated activity is started. */
    private fun forget(activity: Activity) {
        shown.removeAll { it.get().let { other -> other == null || other === activity } }
        if (front?.get() === activity) {
            front = null
            handler.removeCallbacks(idleCheck)
        }
        if (shown.isEmpty() && front == null) watch(null)
    }

    private fun syncShownContent() {
        shown.toList().forEach { it.get()?.let(::syncContent) }
    }

    /**
     * Hides [activity]'s content view while the app is locked, and shows it
     * again once unlocked if this gate hid it. The window and its decor stay,
     * so the activity keeps running under the lock screen; only what it draws
     * is not shown.
     */
    private fun syncContent(activity: Activity) {
        val content = activity.window?.decorView?.findViewById<View>(android.R.id.content) ?: return
        if (AppLock.machine.isLocked) {
            if (content.visibility == View.VISIBLE) {
                content.visibility = View.INVISIBLE
                hidden += content
            }
        } else if (hidden.remove(content)) {
            content.visibility = View.VISIBLE
        }
    }

    private fun watch(machine: AppLockMachine?) {
        if (watched === machine) return
        watched?.removeTransitionListener(onLockTransition)
        machine?.addTransitionListener(onLockTransition)
        watched = machine
    }

    private fun checkIdleInFront() {
        if (front?.get() == null) return
        // A lock here reaches gateFront through the listener.
        if (!AppLock.machine.checkIdle()) scheduleIdleCheck()
    }

    private fun scheduleIdleCheck() {
        handler.removeCallbacks(idleCheck)
        val delay = AppLock.machine.millisUntilIdle() ?: return
        handler.postDelayed(idleCheck, delay.coerceAtLeast(0L))
    }

    private fun gateFront() {
        val activity = front?.get() ?: return
        if (activity.isFinishing || activity.isDestroyed) return
        if (AppSeal.isSealed || AppLock.machine.isLocked) showLockScreen(activity)
    }

    /** Starts the unseal screen while sealed, else the lock screen. */
    private fun showLockScreen(activity: Activity) {
        handler.removeCallbacks(idleCheck)
        val screen = if (AppSeal.isSealed) UnsealActivity::class.java else AppLockActivity::class.java
        activity.startActivity(
            Intent(activity, screen)
                .addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP)
        )
    }

    /**
     * The callback of [window], an activity's or a dialog's. It counts a touch
     * event or key event as user activity ([countUse]) and forwards it to
     * [delegate], the window's own callback; all other events are forwarded as
     * they are. A touch event or key event that finds the app locked or
     * sealed, also by coming too late itself, is consumed:
     *
     * - A touch arrives only as a cancel, which ends a gesture that began in
     *   time.
     * - A key does not arrive, because some views act on a key up even when it
     *   is marked as cancelled. The view with the focus is released instead: it
     *   is no longer pressed and no longer waits for a long press, which a key
     *   down in time may have started.
     */
    private class TouchForwardingCallback(
        private val window: Window,
        private val delegate: Window.Callback
    ) : Window.Callback by delegate {
        override fun dispatchTouchEvent(event: MotionEvent): Boolean {
            if (countUse()) return delegate.dispatchTouchEvent(event)
            withCancelOf(event) { delegate.dispatchTouchEvent(it) }
            return true
        }

        override fun dispatchKeyEvent(event: KeyEvent): Boolean {
            if (countUse()) return delegate.dispatchKeyEvent(event)
            window.currentFocus?.run {
                cancelLongPress()
                isPressed = false
            }
            return true
        }

        // Default methods of Window.Callback, which delegation does not forward.
        override fun onProvideKeyboardShortcuts(
            data: MutableList<KeyboardShortcutGroup>?,
            menu: Menu?,
            deviceId: Int
        ) = delegate.onProvideKeyboardShortcuts(data, menu, deviceId)

        override fun onPointerCaptureChanged(hasCapture: Boolean) =
            delegate.onPointerCaptureChanged(hasCapture)
    }
}
