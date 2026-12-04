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
package com.automatethethings.xkey.lock

import android.os.SystemClock

/**
 * The app seal's state: [State.SEALED] or [State.UNSEALED].
 *
 * The seal is separate from the app lock ([AppLock]): a locked app keeps its
 * data keys and asks for the user again, a sealed app has dropped them and
 * opens nothing until the device credential unseals it. A new state starts
 * sealed ([SealReason.FIRST_START]); only [markUnsealed], called once the data
 * key is held again, leaves it.
 *
 * It goes back to sealed on the Seal action ([seal]), after [checkTimeout]
 * finds no user activity for the seal timeout, and at process start after a
 * reboot when seal on reboot is on ([onProcessStart]).
 *
 * @param clock milliseconds since boot; a reading below the last activity seals,
 *   so a clock that moves backwards never extends an unsealed session.
 * @param bootCount the device's boot count, compared with the one recorded
 *   when the app was last unsealed.
 */
class AppSealState(
    private val clock: () -> Long = SystemClock::elapsedRealtime,
    private val bootCount: () -> Int,
) {

    /** The two seal states. */
    enum class State { SEALED, UNSEALED }

    /** The current state. */
    @Volatile
    var state: State = State.SEALED
        private set

    /** Why the app is sealed, or null while unsealed. */
    @Volatile
    var reason: SealReason? = SealReason.FIRST_START
        private set

    /** True while sealed. */
    val isSealed: Boolean get() = state == State.SEALED

    private var lastActivity: Long = clock()

    /** Seal for [reason]. A sealed state keeps the reason it was first sealed for. */
    @Synchronized
    fun seal(reason: SealReason) {
        if (state == State.SEALED && this.reason != SealReason.FIRST_START) return
        state = State.SEALED
        this.reason = reason
    }

    /** The data key is held again: unsealed, with the idle clock restarted. */
    @Synchronized
    fun markUnsealed() {
        lastActivity = clock()
        reason = null
        state = State.UNSEALED
    }

    /** The user did something: the idle clock restarts. */
    @Synchronized
    fun onUserActivity() {
        lastActivity = clock()
    }

    /**
     * Seal when the app has been idle for [sealTimeoutMs] or longer, or when the
     * clock reads below the last activity. A null timeout never seals on idle.
     *
     * @return true when this call sealed the app.
     */
    @Synchronized
    fun checkTimeout(sealTimeoutMs: Long?): Boolean {
        if (state == State.SEALED || sealTimeoutMs == null) return false
        val now = clock()
        if (now >= lastActivity && now - lastActivity < sealTimeoutMs) return false
        seal(SealReason.TIMEOUT)
        return true
    }

    /**
     * At process start: may the app resume unsealed from the copy it kept when
     * last unsealed? Not when there is no record ([recordedBootCount] null),
     * and not after a reboot (a different boot count) with [sealOnReboot] on,
     * which seals for [SealReason.REBOOT]. The state stays sealed either way;
     * [markUnsealed] follows a successful resume.
     *
     * @return true when the resume is allowed.
     */
    @Synchronized
    fun onProcessStart(sealOnReboot: Boolean, recordedBootCount: Int?): Boolean {
        if (recordedBootCount == null) return false
        if (sealOnReboot && recordedBootCount != bootCount()) {
            state = State.SEALED
            reason = SealReason.REBOOT
            return false
        }
        return true
    }
}
