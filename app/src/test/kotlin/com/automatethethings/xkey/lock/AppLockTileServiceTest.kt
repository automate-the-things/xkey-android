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

import android.app.Application
import android.os.Looper
import android.service.quicksettings.Tile
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.android.controller.ServiceController
import org.robolectric.annotation.Config

/**
 * The quick-settings tile locks the app and never unlocks it; its state
 * follows the lock machine.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36], application = Application::class)
class AppLockTileServiceTest {

    private lateinit var controller: ServiceController<AppLockTileService>
    private lateinit var service: AppLockTileService

    @Before
    fun setUp() {
        AppLock.resetForTest()
        controller = Robolectric.buildService(AppLockTileService::class.java).create()
        service = controller.get()
    }

    @After
    fun tearDown() {
        // Not controller.destroy(): Robolectric's TileService shadow cannot
        // run Service.onDestroy. Stopping listening drops the machine listener.
        service.onStopListening()
        AppLock.resetForTest()
    }

    @Test
    fun clickLocksWithTile() {
        AppLock.machine.unlocked()
        service.onStartListening()

        service.onClick()

        assertEquals(AppLockState.LOCKED, AppLock.machine.state.value)
        assertEquals(LockReason.TILE, AppLock.machine.lockReason)
        assertEquals(Tile.STATE_INACTIVE, service.qsTile.state)
    }

    @Test
    fun clickWhileLockedStaysLocked() {
        service.onStartListening()

        service.onClick()

        assertEquals(AppLockState.LOCKED, AppLock.machine.state.value)
        assertEquals(LockReason.START, AppLock.machine.lockReason)
        assertEquals(Tile.STATE_INACTIVE, service.qsTile.state)
    }

    @Test
    fun tileIsInactiveWhileLockedAndActiveWhileUnlocked() {
        service.onStartListening()
        assertEquals(Tile.STATE_INACTIVE, service.qsTile.state)
        service.onStopListening()

        AppLock.machine.unlocked()
        service.onStartListening()
        assertEquals(Tile.STATE_ACTIVE, service.qsTile.state)
    }

    @Test
    fun tileFollowsALockWhileListening() {
        AppLock.machine.unlocked()
        service.onStartListening()
        assertEquals(Tile.STATE_ACTIVE, service.qsTile.state)

        AppLock.machine.lock(LockReason.IDLE)
        shadowOf(Looper.getMainLooper()).idle()

        assertEquals(Tile.STATE_INACTIVE, service.qsTile.state)
    }

    @Test
    fun tileStopsFollowingAfterStopListening() {
        AppLock.machine.unlocked()
        service.onStartListening()
        service.onStopListening()

        AppLock.machine.lock(LockReason.IDLE)
        shadowOf(Looper.getMainLooper()).idle()

        assertEquals(Tile.STATE_ACTIVE, service.qsTile.state)
    }
}
