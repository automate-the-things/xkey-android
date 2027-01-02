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

package com.automatethethings.xkey.lock

import android.os.Handler
import android.os.Looper
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService

/**
 * The quick-settings tile that locks xKey. A tap locks with
 * [LockReason.TILE]; the tile shows inactive while the app is locked and
 * never unlocks it (unlocking takes the lock screen's prompt).
 */
class AppLockTileService : TileService() {

    private val handler by lazy { Handler(Looper.getMainLooper()) }

    /** The machine [onTransition] is registered on while listening. */
    private var watched: AppLockMachine? = null

    private val onTransition: (LockTransition) -> Unit = { handler.post { refresh() } }

    override fun onStartListening() {
        super.onStartListening()
        unwatch()
        watched = AppLock.machine.also { it.addTransitionListener(onTransition) }
        refresh()
    }

    override fun onStopListening() {
        unwatch()
        handler.removeCallbacksAndMessages(null)
        super.onStopListening()
    }

    override fun onClick() {
        super.onClick()
        AppLock.machine.lock(LockReason.TILE)
        refresh()
    }

    override fun onDestroy() {
        unwatch()
        handler.removeCallbacksAndMessages(null)
        super.onDestroy()
    }

    private fun unwatch() {
        watched?.removeTransitionListener(onTransition)
        watched = null
    }

    /** Shows the tile active while unlocked (a tap locks) and inactive while locked. */
    private fun refresh() {
        val tile = qsTile ?: return
        tile.state = if (AppLock.machine.isLocked) Tile.STATE_INACTIVE else Tile.STATE_ACTIVE
        tile.updateTile()
    }
}
