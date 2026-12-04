/*
 * Copyright (c) 2025 Jeremy Hahn
 * Copyright (c) 2025 Automate The Things, LLC
 *
 * This file is part of xKey.
 *
 * xKey is dual-licensed:
 *
 * 1. GNU Affero General Public License v3.0 (AGPL-3.0)
 *    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
 *
 * 2. Commercial License
 *    Contact licensing@automatethethings.com for commercial licensing options.
 */
package com.automatethethings.xkey.applock

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

/**
 * Whether the app is locked, process-wide. Everything that reacts to the
 * app lock (the wipe of in-memory secrets, the refusal of stored-secret
 * reads from a paired desktop) reads [locked] and nothing else, so the app
 * lock itself sets this one place.
 *
 * Starts unlocked. Until the app lock is built nothing but tests sets it.
 */
object AppLockState {

    private val state = MutableStateFlow(false)

    /** True while the app is locked. */
    val locked: StateFlow<Boolean> = state.asStateFlow()

    /** Whether the app is locked now. */
    val isLocked: Boolean get() = state.value

    /** Locks ([value] true) or unlocks the app. */
    internal fun setLocked(value: Boolean) {
        state.value = value
    }
}
