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
package com.automatethethings.xkey.password

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.os.Handler
import android.os.Looper
import androidx.core.content.ContextCompat

/**
 * Closes the phone's password vault when the device locks.
 *
 * Android tells apps that the screen went off, not that the device locked, and
 * the lock may come later: the screen lock's own delay, or a trust agent. So
 * with the screen off and the vault open, the device is asked again after each
 * [delayMillis], until it is locked, the vault is closed or the screen is on.
 *
 * This only shortens the time the vault's key stays in memory. A sleeping
 * device runs no planned check until it wakes. The firm guard is
 * [PhoneVaultKeyring.dataKey], which asks on each use.
 *
 * @param deviceLocked whether the device is locked now.
 * @param isOpen whether the vault is open.
 * @param close closes the vault. It runs on the main thread and must not wait.
 * @param delayMillis the time between two checks.
 */
internal class DeviceLockFollower(
    context: Context,
    private val deviceLocked: () -> Boolean,
    private val isOpen: () -> Boolean,
    private val close: () -> Unit,
    private val delayMillis: Long
) {
    private val context = context.applicationContext
    private val handler = Handler(Looper.getMainLooper())

    private var registered = false

    private val laterCheck = Runnable { check(screenOff = true) }

    private val screenReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) {
            when (intent.action) {
                Intent.ACTION_SCREEN_OFF -> check(screenOff = true)
                Intent.ACTION_SCREEN_ON -> check(screenOff = false)
            }
        }
    }

    /** Begins to follow the screen. Does nothing if it has begun. */
    @Synchronized
    fun start() {
        if (registered) return
        ContextCompat.registerReceiver(
            context,
            screenReceiver,
            IntentFilter(Intent.ACTION_SCREEN_OFF).apply { addAction(Intent.ACTION_SCREEN_ON) },
            ContextCompat.RECEIVER_NOT_EXPORTED
        )
        registered = true
    }

    /** Ends it, with any check that is planned. The vault stays as it is. */
    @Synchronized
    fun stop() {
        if (!registered) return
        registered = false
        handler.removeCallbacks(laterCheck)
        context.unregisterReceiver(screenReceiver)
    }

    @Synchronized
    private fun check(screenOff: Boolean) {
        // A broadcast or a check may be on its way while stop() runs.
        if (!registered) return
        handler.removeCallbacks(laterCheck)
        when {
            deviceLocked() -> close()
            screenOff && isOpen() -> handler.postDelayed(laterCheck, delayMillis)
        }
    }
}
