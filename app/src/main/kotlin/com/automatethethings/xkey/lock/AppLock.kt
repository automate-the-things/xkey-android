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

import android.os.SystemClock
import androidx.annotation.VisibleForTesting
import com.automatethethings.xkey.audit.AuditLogger
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import java.util.concurrent.CopyOnWriteArrayList

/** Whether the app shows its screens or only the lock screen. */
enum class AppLockState { LOCKED, UNLOCKED }

/** What locked the app. */
enum class LockReason {
    /** The process started: the app opens locked. */
    START,

    /** The idle timeout passed with no touch. */
    IDLE,

    /** The screen turned off. */
    SCREEN_OFF,

    /** The Lock action in the app bar. */
    ACTION,

    /** The quick-settings tile. */
    TILE,
}

/**
 * One real change of [AppLockState]: [state] is the new state and [reason]
 * what locked the app, or null for an unlock.
 */
data class LockTransition(val state: AppLockState, val reason: LockReason?)

/**
 * The app's one lock state. It starts [AppLockState.LOCKED]; [unlocked] opens
 * it after the user authenticated, and it locks again on [lock] or when
 * [checkIdle] finds no [touch] for [idleTimeoutMinutes].
 *
 * The lock is UI protection only: keys keep their own per-use authentication
 * whatever this state is.
 *
 * No Android type is used here; time comes from [clock], in milliseconds of
 * a monotonic clock.
 *
 * Later features attach here rather than keep a lock state of their own:
 * they read or collect [state], or register on [addTransitionListener].
 */
class AppLockMachine(private val clock: () -> Long) {

    private val mutableState = MutableStateFlow(AppLockState.LOCKED)

    /** The current state; the only lock state of the app. */
    val state: StateFlow<AppLockState> = mutableState.asStateFlow()

    /** What locked the app, or null while it is unlocked. */
    @Volatile
    var lockReason: LockReason? = LockReason.START
        private set

    @Volatile
    private var lastActivity: Long = clock()

    /** Minutes without a touch before the app locks, kept within 1 to 60. */
    @Volatile
    var idleTimeoutMinutes: Int = DEFAULT_IDLE_TIMEOUT_MINUTES
        set(value) {
            field = coerceIdleTimeout(value)
        }

    /** Whether the screen turning off locks the app ([screenOff]; the stored setting, see AppLockSettings). */
    @Volatile
    var lockOnScreenOff: Boolean = true

    private val listeners = CopyOnWriteArrayList<(LockTransition) -> Unit>()

    /** True while [state] is [AppLockState.LOCKED]. */
    val isLocked: Boolean get() = state.value == AppLockState.LOCKED

    /**
     * Locks the app for [reason]. Returns false, and tells no listener, when it
     * was already locked.
     */
    fun lock(reason: LockReason): Boolean = synchronized(this) {
        if (mutableState.value == AppLockState.LOCKED) return false
        lockReason = reason
        mutableState.value = AppLockState.LOCKED
        notify(LockTransition(AppLockState.LOCKED, reason))
        true
    }

    /**
     * Unlocks the app after the user authenticated, and starts a new idle
     * period. Returns false, and tells no listener, when it was already
     * unlocked.
     */
    fun unlocked(): Boolean = synchronized(this) {
        lastActivity = clock()
        if (mutableState.value == AppLockState.UNLOCKED) return false
        lockReason = null
        mutableState.value = AppLockState.UNLOCKED
        notify(LockTransition(AppLockState.UNLOCKED, null))
        true
    }

    /**
     * The screen turned off: locks with [LockReason.SCREEN_OFF] when
     * [lockOnScreenOff] is set. Returns true when it locked.
     */
    fun screenOff(): Boolean = lockOnScreenOff && lock(LockReason.SCREEN_OFF)

    /** Records user activity: the idle period starts again from now. */
    fun touch() {
        lastActivity = clock()
    }

    /**
     * The [clock] time at which the idle timeout passes, or null while
     * locked.
     */
    fun idleDeadline(): Long? = synchronized(this) {
        if (mutableState.value != AppLockState.UNLOCKED) return null
        lastActivity + idleTimeoutMinutes * MILLIS_PER_MINUTE
    }

    /** Milliseconds until the idle timeout passes (0 or less: passed), or null while locked. */
    fun millisUntilIdle(): Long? = synchronized(this) {
        val deadline = idleDeadline() ?: return null
        deadline - clock()
    }

    /**
     * Locks with [LockReason.IDLE] when the idle timeout has passed since the
     * last touch or unlock. Returns true when it locked.
     */
    fun checkIdle(): Boolean = synchronized(this) {
        val deadline = idleDeadline() ?: return false
        if (clock() < deadline) return false
        lock(LockReason.IDLE)
    }

    /**
     * Calls [listener] on each real transition, synchronously on the thread
     * that made it and while the machine is held: keep it short and never
     * wait on another thread from it.
     */
    fun addTransitionListener(listener: (LockTransition) -> Unit) {
        listeners += listener
    }

    /** Stops calling [listener]. */
    fun removeTransitionListener(listener: (LockTransition) -> Unit) {
        listeners -= listener
    }

    private fun notify(transition: LockTransition) {
        listeners.forEach { it(transition) }
    }

    companion object {
        /** The idle timeout until the user sets one. */
        const val DEFAULT_IDLE_TIMEOUT_MINUTES = 5

        const val MIN_IDLE_TIMEOUT_MINUTES = 1
        const val MAX_IDLE_TIMEOUT_MINUTES = 60

        private const val MILLIS_PER_MINUTE = 60_000L

        /** [minutes] kept within 1 to 60. */
        fun coerceIdleTimeout(minutes: Int): Int =
            minutes.coerceIn(MIN_IDLE_TIMEOUT_MINUTES, MAX_IDLE_TIMEOUT_MINUTES)
    }
}

/**
 * The process-wide holder of the app's one [AppLockMachine]. Its clock is
 * [SystemClock.elapsedRealtime], which keeps counting in deep sleep, so an
 * idle timeout that passed while the phone slept still locks.
 *
 * Each real transition of the machine goes to the audit log: APP_LOCKED with
 * the reason, or APP_UNLOCKED. The machine tells listeners nothing for a
 * lock while locked or an unlock while unlocked, so those write nothing.
 */
object AppLock {

    @Volatile
    var machine: AppLockMachine = audited(AppLockMachine(SystemClock::elapsedRealtime))
        private set

    /** A new, locked machine on [clock]; tests only. */
    @VisibleForTesting
    internal fun resetForTest(clock: () -> Long = SystemClock::elapsedRealtime) {
        machine = audited(AppLockMachine(clock))
    }

    private fun audited(machine: AppLockMachine): AppLockMachine = machine.apply {
        addTransitionListener(::audit)
    }

    /** Writes [transition] to the audit log; the write itself runs off this thread. */
    private fun audit(transition: LockTransition) {
        when (transition.state) {
            AppLockState.LOCKED -> AuditLogger.logAppLocked(transition.reason?.name ?: "UNKNOWN")
            AppLockState.UNLOCKED -> AuditLogger.logAppUnlocked()
        }
    }
}
