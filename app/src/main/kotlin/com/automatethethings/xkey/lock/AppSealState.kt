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

import android.os.SystemClock
import com.automatethethings.xkey.audit.AuditLogger
import com.automatethethings.xkey.crypto.AppSealKeyring

/**
 * The app seal's state: [State.SEALED] or [State.UNSEALED].
 *
 * The seal is separate from the app lock ([AppLock]): a locked app keeps its
 * data keys and asks for the user again, a sealed app has dropped them and
 * opens nothing until the device credential unseals it. A new state starts
 * sealed ([SealReason.FIRST_START]); only [markUnsealed], called once the data
 * key is held again, leaves it.
 *
 * It goes back to sealed on the Seal action ([seal]) and after [checkTimeout]
 * finds no user activity for the seal timeout. Every process start begins with
 * a new, sealed state: [onProcessStart] gives it the reason [SealReason.REBOOT]
 * when the device has rebooted and seal on reboot is on, and
 * [AppSealKeyring.resumeAtStart] decides whether the app resumes unsealed.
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
     * At process start: sets the reason [SealReason.REBOOT] when
     * [recordedBootCount] differs from the boot count and [sealOnReboot] is on.
     * The state stays sealed either way. This does not decide whether the app
     * resumes unsealed: [AppSealKeyring.resumeAtStart] does, and with
     * [sealOnReboot] on it does not resume in the same boot either, unless the
     * credential copy cannot be opened and no new one can be made.
     * [markUnsealed] follows a successful resume.
     *
     * @return false when there is no record ([recordedBootCount] null) or the
     *   app is sealed for the reboot.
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

/**
 * Whether the app is sealed: a keyring is installed and holds no data key.
 * The one check every request path asks before it serves anything. An elapsed
 * seal timeout seals first ([AppSeal.sealedForRequest]), so every request, on
 * every transport, meets the timeout here and not only at the next screen
 * start or service tick. With no keyring installed nothing can be sealed, and
 * the seal state is not touched.
 */
internal fun appSealed(): Boolean = AppSealKeyring.installed() != null && AppSeal.sealedForRequest()

/**
 * The process-wide app seal: the installed [AppSealKeyring], its [AppSealState]
 * and the two seal settings.
 *
 * The app counts as sealed while a keyring is installed and holds no data key.
 * With no keyring (no screen lock when the app first started) there is nothing
 * to seal and [isSealed] stays false.
 */
object AppSeal {

    /** A seal or unseal happened. */
    fun interface Listener {
        fun onSealChanged(sealed: Boolean, reason: SealReason?)
    }

    @Volatile
    var state: AppSealState = AppSealState(bootCount = { 0 })
        private set

    /** Seal after this long without user activity; null never seals on idle. */
    @Volatile
    var sealTimeoutMs: Long? = null

    /** Start sealed at every process start, after a reboot or not. */
    @Volatile
    var sealOnReboot: Boolean = false

    private val listeners = java.util.concurrent.CopyOnWriteArrayList<Listener>()

    /** The installed keyring, or null when the app has none. */
    val keyring: AppSealKeyring? get() = AppSealKeyring.installed()

    /** True while a keyring is installed without its data key. */
    val isSealed: Boolean get() = keyring?.let { it.dataKey == null } ?: false

    /** True when there is a held data key to drop. */
    val canSeal: Boolean get() = keyring?.dataKey != null

    /** Use [newState] for this process (startup sets the real boot count). */
    fun start(newState: AppSealState) {
        state = newState
    }

    fun addListener(listener: Listener) {
        listeners.addIfAbsent(listener)
    }

    fun removeListener(listener: Listener) {
        listeners.remove(listener)
    }

    /**
     * Drop the data key for [reason]. Also locks the app, for the matching
     * [LockReason] (a timeout for [LockReason.IDLE], a reboot for
     * [LockReason.START]).
     *
     * The keyring refuses while the credential copy cannot be opened and no
     * screen lock is set to rewrap it (the lock was removed while unsealed):
     * then the app stays unsealed and the seal timeout starts again, so it is
     * tried again later.
     *
     * @return true when this call sealed an unsealed app.
     */
    fun seal(reason: SealReason): Boolean {
        val ring = keyring ?: return false
        val wasHeld = ring.dataKey != null
        if (!ring.seal() && wasHeld) {
            state.markUnsealed()
            return false
        }
        state.seal(reason)
        AppLock.machine.lock(lockReasonFor(reason))
        if (!wasHeld) return false
        AuditLogger.logAppSealed(reason.name)
        listeners.forEach { it.onSealChanged(true, reason) }
        return true
    }

    /** The app lock's reason for a seal for [reason]. */
    private fun lockReasonFor(reason: SealReason): LockReason = when (reason) {
        SealReason.ACTION -> LockReason.ACTION
        SealReason.TIMEOUT -> LockReason.IDLE
        SealReason.REBOOT, SealReason.FIRST_START -> LockReason.START
    }

    /**
     * Unseal with the [cipher] the device credential opened, then mark the app
     * lock unlocked: the credential just proved the user.
     */
    fun unsealWith(cipher: javax.crypto.Cipher) {
        val ring = checkNotNull(keyring) { "No app seal keyring" }
        val wasSealed = ring.dataKey == null
        ring.unsealWith(cipher)
        state.markUnsealed()
        if (wasSealed) AuditLogger.logAppUnsealed()
        AppLock.machine.unlocked()
        listeners.forEach { it.onSealChanged(false, null) }
    }

    /**
     * Process start with [keyring] on disk: installs it before any store is
     * read (its v2 records need it), then resumes unsealed from the copy kept
     * when last unsealed, unless there is none or [sealOnReboot] is on. After a
     * reboot with [sealOnReboot] on the reason is [SealReason.REBOOT]. While
     * the credential copy cannot be opened and no new one can be made, the app
     * resumes with either setting. Runs on the main thread in
     * `Application.onCreate`.
     *
     * @return false when there is no keyring on disk: nothing is installed and
     *   the stores read their v1 records as before.
     */
    fun resumeAtLaunch(keyring: AppSealKeyring, bootCount: Int, sealOnReboot: Boolean): Boolean {
        start(AppSealState(bootCount = { bootCount }))
        this.sealOnReboot = sealOnReboot
        if (!keyring.exists()) return false
        val ring = AppSealKeyring.install(keyring)
        state.onProcessStart(sealOnReboot, ring.recordedBootCount())
        val key = runCatching { ring.resumeAtStart(bootCount, sealOnReboot) }.getOrNull() ?: ring.dataKey
        if (key != null) {
            state.markUnsealed()
            listeners.forEach { it.onSealChanged(false, null) }
        } else if (state.reason == SealReason.REBOOT) {
            AuditLogger.logAppSealed(SealReason.REBOOT.name)
            listeners.forEach { it.onSealChanged(true, SealReason.REBOOT) }
        }
        return true
    }

    /**
     * Process start with no keyring on disk and a screen lock set: creates the
     * data key, installs the keyring and marks the app unsealed. Slow (it makes
     * Keystore keys), so the application runs it off the main thread.
     *
     * @return true when this call created and installed it.
     */
    fun createAtLaunch(keyring: AppSealKeyring): Boolean {
        if (keyring.exists()) return false
        keyring.create()
        if (AppSealKeyring.install(keyring) !== keyring) return false
        state.markUnsealed()
        listeners.forEach { it.onSealChanged(false, null) }
        return true
    }

    /** The user did something: the seal timeout restarts. */
    fun touch() {
        state.onUserActivity()
    }

    /**
     * Seal when the seal timeout has passed with no user activity.
     *
     * @return true when this call sealed the app.
     */
    fun checkTimeout(): Boolean {
        if (!canSeal) return false
        if (!state.checkTimeout(sealTimeoutMs)) return false
        return seal(SealReason.TIMEOUT)
    }

    /**
     * The request gate's check: applies an elapsed seal timeout first, so a
     * request that arrives after it is refused even when no screen start or
     * service tick has sealed the app yet. A request is not user activity: it
     * never restarts the timeout.
     *
     * @return true when the app is sealed.
     */
    fun sealedForRequest(): Boolean {
        checkTimeout()
        return isSealed
    }

    @androidx.annotation.VisibleForTesting
    internal fun resetForTest() {
        state = AppSealState(bootCount = { 0 })
        sealTimeoutMs = null
        sealOnReboot = false
        listeners.clear()
    }
}
