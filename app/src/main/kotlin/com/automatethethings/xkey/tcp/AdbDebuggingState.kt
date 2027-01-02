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
package com.automatethethings.xkey.tcp

import android.content.Context
import android.database.ContentObserver
import android.provider.Settings
import kotlinx.coroutines.channels.awaitClose
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.callbackFlow
import kotlinx.coroutines.flow.distinctUntilChanged

/**
 * Whether USB debugging (`Settings.Global.ADB_ENABLED`) is on. The loopback
 * TCP pairing server is reachable only through `adb forward`, so it runs only
 * while this reads on.
 */
interface AdbDebuggingState {
    /** The current value first, then each change; equal values are not repeated. */
    val enabled: Flow<Boolean>

    /** The value now. */
    fun isEnabled(): Boolean
}

/**
 * [AdbDebuggingState] from the system settings. A missing value or a read
 * error is off, so the TCP pairing server fails closed.
 */
class SystemAdbDebuggingState(private val context: Context) : AdbDebuggingState {

    override fun isEnabled(): Boolean = runCatching {
        Settings.Global.getInt(context.contentResolver, Settings.Global.ADB_ENABLED, 0) == 1
    }.getOrDefault(false)

    override val enabled: Flow<Boolean> = callbackFlow {
        val observer = object : ContentObserver(null) {
            override fun onChange(selfChange: Boolean) {
                trySend(isEnabled())
            }
        }
        // Register before the first read, so a change between the two is not lost.
        val resolver = runCatching {
            context.contentResolver.also {
                it.registerContentObserver(
                    Settings.Global.getUriFor(Settings.Global.ADB_ENABLED), false, observer
                )
            }
        }.getOrNull()
        trySend(isEnabled())
        awaitClose {
            resolver?.let { runCatching { it.unregisterContentObserver(observer) } }
        }
    }.distinctUntilChanged()
}
