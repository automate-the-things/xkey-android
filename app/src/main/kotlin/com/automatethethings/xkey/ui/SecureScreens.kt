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

import android.app.Dialog
import android.content.Context
import android.content.ContextWrapper
import android.view.View
import android.view.Window
import android.view.WindowManager
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.LifecycleOwner
import com.automatethethings.xkey.applock.LockWipeRegistry
import com.automatethethings.xkey.lock.AppLockGate
import java.lang.ref.WeakReference
import java.util.concurrent.atomic.AtomicLong

/**
 * Keeps a screen that shows or takes a secret (a password, a PIN, a code, a
 * key) out of screenshots, screen recordings, casting and the recents
 * thumbnail, and closes its dialogs when the app locks.
 *
 * A dialog is a window of its own: it does not inherit its activity's
 * FLAG_SECURE, and hiding the activity's content on a lock does not hide it.
 * So every dialog such a screen opens goes through [show], which protects
 * the dialog's window and dismisses the dialog on the next app lock.
 */
internal object SecureScreens {

    private val shownCount = AtomicLong()

    /**
     * The release of each dialog's lock dismiss, by registration name. A
     * dialog dismissed before its window was first attached never reports a
     * detach, so each [show] also releases those whose dialog is gone.
     */
    private val releases = mutableMapOf<String, Pair<WeakReference<out Dialog>, () -> Unit>>()

    /** Mark [window] FLAG_SECURE. */
    fun protect(window: Window?) {
        window?.setFlags(
            WindowManager.LayoutParams.FLAG_SECURE,
            WindowManager.LayoutParams.FLAG_SECURE
        )
    }

    /**
     * Mark [dialog]'s window FLAG_SECURE, show it, and dismiss it on the next
     * app lock ([LockWipeRegistry]). On that lock [onLock] runs first, to
     * clear what the dialog shows; the caller's dismiss listener then runs as
     * on any dismiss. The lock's dismiss is dropped once the dialog's window
     * goes away or its activity is destroyed, or, for a dialog closed before
     * its window was first attached, at the next [show]. A touch or key in the
     * dialog counts as user activity ([AppLockGate.countUserActivity]). Call
     * on the main thread.
     */
    fun <D : Dialog> show(dialog: D, onLock: (D) -> Unit = {}): D {
        protect(dialog.window)
        dialog.show()
        AppLockGate.countUserActivity(dialog.window)
        closeOnLock(dialog, onLock)
        return dialog
    }

    private fun <D : Dialog> closeOnLock(dialog: D, onLock: (D) -> Unit) {
        val name = "SecureScreens.dialog#${shownCount.incrementAndGet()}"
        // Weak: a registration whose release never ran keeps no screen alive.
        val shown = WeakReference(dialog)
        val decor = dialog.window?.decorView
        val owner = lifecycleOwnerOf(dialog.context)
        lateinit var detach: View.OnAttachStateChangeListener
        lateinit var destroy: LifecycleEventObserver

        fun release() {
            LockWipeRegistry.unregister(name)
            decor?.removeOnAttachStateChangeListener(detach)
            owner?.lifecycle?.removeObserver(destroy)
            synchronized(releases) { releases.remove(name) }
        }

        detach = object : View.OnAttachStateChangeListener {
            override fun onViewAttachedToWindow(v: View) = Unit
            override fun onViewDetachedFromWindow(v: View) = release()
        }
        destroy = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_DESTROY) release()
        }

        LockWipeRegistry.register(name) {
            LockWipeRegistry.unregister(name)
            shown.get()?.let { open ->
                try {
                    onLock(open)
                } finally {
                    open.dismiss()
                }
            }
        }
        decor?.addOnAttachStateChangeListener(detach)
        owner?.lifecycle?.addObserver(destroy)
        val closed = synchronized(releases) {
            releases.values.filter { (open, _) -> open.get()?.isShowing != true }.map { it.second }
                .also { releases[name] = shown to ::release }
        }
        closed.forEach { it() }
    }

    /** The activity (or other lifecycle owner) under [context]'s wrappers. */
    private fun lifecycleOwnerOf(context: Context): LifecycleOwner? {
        var at: Context? = context
        while (at != null) {
            if (at is LifecycleOwner) return at
            at = (at as? ContextWrapper)?.baseContext
        }
        return null
    }
}
