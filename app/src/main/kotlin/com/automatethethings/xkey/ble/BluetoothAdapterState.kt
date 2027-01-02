// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Copyright (c) 2026 Jeremy Hahn
 * Copyright (c) 2026 Automate The Things, LLC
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
package com.automatethethings.xkey.ble

import android.bluetooth.BluetoothAdapter
import android.bluetooth.BluetoothManager
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import androidx.core.content.ContextCompat
import kotlinx.coroutines.channels.awaitClose
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.callbackFlow
import kotlinx.coroutines.flow.distinctUntilChanged

/**
 * Whether the phone's Bluetooth adapter is on. Turning it off ends every GATT
 * server and advertisement of the app, and turning it on brings none back, so
 * [XKeyGattService] follows this to do both.
 */
interface BluetoothAdapterState {
    /**
     * The current value first, then each change in order; equal values are not
     * repeated. An adapter that is turning on or off counts as off.
     */
    val enabled: Flow<Boolean>
}

/**
 * [BluetoothAdapterState] from the system's broadcast. A missing adapter or a
 * read error is off.
 */
class SystemBluetoothAdapterState(private val context: Context) : BluetoothAdapterState {

    private fun isEnabled(): Boolean = runCatching {
        context.getSystemService(BluetoothManager::class.java)?.adapter?.isEnabled == true
    }.getOrDefault(false)

    override val enabled: Flow<Boolean> = callbackFlow {
        val lock = Any()
        var reported = false
        val receiver = object : BroadcastReceiver() {
            override fun onReceive(context: Context, intent: Intent) {
                if (intent.action != BluetoothAdapter.ACTION_STATE_CHANGED) return
                // The state the broadcast carries, not the adapter's own: a
                // fast off and on would otherwise read as on twice.
                val state = intent.getIntExtra(BluetoothAdapter.EXTRA_STATE, BluetoothAdapter.ERROR)
                synchronized(lock) {
                    reported = true
                    trySend(state == BluetoothAdapter.STATE_ON)
                }
            }
        }
        // Exported, because the system's Bluetooth app sends this under its own
        // uid, which a receiver that is not exported does not hear. Only the
        // system can send this action.
        val registered = runCatching {
            ContextCompat.registerReceiver(
                context,
                receiver,
                IntentFilter(BluetoothAdapter.ACTION_STATE_CHANGED),
                ContextCompat.RECEIVER_EXPORTED
            )
        }.isSuccess
        // Read after registering, so a change between the two is not lost; a
        // broadcast that came first is newer than this read.
        val now = isEnabled()
        synchronized(lock) { if (!reported) trySend(now) }
        awaitClose {
            if (registered) runCatching { context.unregisterReceiver(receiver) }
        }
    }.distinctUntilChanged()
}
