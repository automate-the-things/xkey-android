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
package com.automatethethings.xkey.applock

import com.automatethethings.xkey.lock.AppLock
import com.automatethethings.xkey.lock.AppLockState as MachineState
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.emitAll
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.flow.map

/**
 * A read-only view of the app lock ([AppLock.machine]) as a boolean.
 * Everything that reacts to the app lock (the wipe of in-memory secrets,
 * the refusal of stored-secret reads from a paired desktop, the OATH list)
 * reads it here. Nothing here can set it: only the app lock locks and
 * unlocks.
 *
 * The app lock starts locked, so the refusals hold until the first unlock.
 */
object AppLockState {

    /**
     * True while the app is locked. Reads the machine when collected, so a
     * collector follows the machine current at that time.
     */
    val locked: Flow<Boolean>
        get() = flow { emitAll(AppLock.machine.state) }
            .map { it == MachineState.LOCKED }
            .distinctUntilChanged()

    /** Whether the app is locked now. */
    val isLocked: Boolean get() = AppLock.machine.isLocked

    /**
     * Whether a paired desktop's stored-secret reads go through while the app
     * is locked, as the security officer policy allows; false with no policy.
     * The app sets it from the settings in force. A sealed app refuses every
     * read whatever this says.
     */
    @Volatile
    var requestsAllowedWhileLocked: Boolean = false
}
