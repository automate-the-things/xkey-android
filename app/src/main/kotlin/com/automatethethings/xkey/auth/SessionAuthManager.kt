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
package com.automatethethings.xkey.auth

import android.os.SystemClock
import com.automatethethings.xkey.settings.BiometricAuthMode
import com.automatethethings.xkey.settings.BiometricSettingsData
import com.automatethethings.xkey.settings.UserVerificationPolicy
import java.util.concurrent.atomic.AtomicReference

/**
 * Manages authentication state across different biometric modes.
 *
 * This class provides thread-safe tracking of authentication state to support
 * various user verification policies:
 * - **DISABLED**: No biometric required, only user presence
 * - **PER_OPERATION**: Biometric required for every operation
 * - **TIME_WINDOW**: Biometric valid for a configurable duration after authentication
 * - **PER_SESSION**: Biometric required once per connection; each live
 *   connection (USB, BLE, TCP) keeps its own approval, until the user's
 *   session length has passed or the desktop disconnects, whichever is first
 *
 * Clock:
 * - The TIME_WINDOW window and the session length are measured on [clock], by default
 *   `SystemClock.elapsedRealtime()`: milliseconds since boot, monotonic, and
 *   unaffected by the user or the network setting the wall clock
 * - A reading below the recorded authentication counts as expired
 *
 * Thread Safety:
 * - [lastAuthTime] uses [AtomicReference] for lock-free timestamp updates
 * - [authenticatedSessions] is guarded by its own monitor
 *
 * Usage:
 * ```kotlin
 * val authManager = SessionAuthManager()
 *
 * // Check if biometric is required before an operation
 * if (authManager.isBiometricRequired(settings, sessionId)) {
 *     // Prompt for biometric
 *     biometricHelper.authenticate(...)
 *     authManager.recordAuthentication(sessionId)
 * }
 *
 * // Clear state on BLE disconnect
 * authManager.clearSession()
 * ```
 *
 * @param clock Monotonic milliseconds; tests pass a fake one.
 * @see BiometricSettingsData
 * @see BiometricAuthMode
 */
class SessionAuthManager(
    private val clock: () -> Long = SystemClock::elapsedRealtime
) {

    /**
     * [clock] reading (in milliseconds) at the last successful biometric authentication.
     *
     * Used by [BiometricAuthMode.TIME_WINDOW] to determine if the authentication
     * window has expired. Null means never authenticated, or invalidated.
     */
    private val lastAuthTime: AtomicReference<Long?> = AtomicReference(null)

    /**
     * The connection ids approved for [BiometricAuthMode.PER_SESSION], oldest
     * first, each with the [clock] reading of its approval. A request on one
     * connection never changes another's approval, so a BLE request between
     * two USB requests leaves USB approved. Bounded by [MAX_SESSIONS]: past it
     * the oldest approval is dropped, which only costs that connection a
     * prompt. A null id is a session of its own.
     */
    private val authenticatedSessions = LinkedHashMap<String, Long>()

    /**
     * Determines whether biometric authentication is required for the current operation.
     *
     * The decision is based on the [BiometricSettingsData.uvPolicy] and
     * [BiometricSettingsData.authMode] settings:
     *
     * - **UV DISABLED**: Always returns `false` - only user presence required
     * - **PER_OPERATION**: Always returns `true` - every operation requires biometric
     * - **TIME_WINDOW**: Returns `true` if elapsed time since last auth >= [BiometricSettingsData.timeWindowSeconds]
     * - **PER_SESSION**: Returns `true` until [sessionId] has been approved, and again once
     *   elapsed time since that approval >= [BiometricSettingsData.effectiveSessionLengthSeconds]
     *   (never, when no length is set)
     *
     * A PER_SESSION approval found to have run out is dropped, so a longer
     * length set later does not make it valid again. The check never changes
     * another connection's approval.
     *
     * @param settings The current biometric settings containing UV policy and auth mode.
     * @param sessionId The id of the connection the request arrived on, or null.
     * @return `true` if biometric authentication should be prompted, `false` otherwise.
     */
    fun isBiometricRequired(settings: BiometricSettingsData, sessionId: String?): Boolean {
        // UV disabled means no biometric required - only user presence
        if (settings.uvPolicy == UserVerificationPolicy.DISABLED) {
            return false
        }

        // UV is required - determine based on auth mode
        return when (settings.authMode) {
            BiometricAuthMode.PER_OPERATION -> {
                // Always require biometric for every operation
                true
            }

            BiometricAuthMode.TIME_WINDOW -> {
                val authTime = lastAuthTime.get() ?: return true
                hasExpired(authTime, settings.effectiveTimeWindowSeconds)
            }

            BiometricAuthMode.PER_SESSION -> {
                // Require biometric until this connection has been approved,
                // and again once the approval is as old as the length set.
                // One monitor for the reading and the drop: a new approval
                // recorded in between is never the one dropped.
                synchronized(authenticatedSessions) {
                    val id = key(sessionId)
                    val approvedAt = authenticatedSessions[id] ?: return true
                    val length = settings.effectiveSessionLengthSeconds ?: return false
                    hasExpired(approvedAt, length).also { ended -> if (ended) authenticatedSessions.remove(id) }
                }
            }
        }
    }

    /**
     * Drops every PER_SESSION approval that is not valid under [settings].
     *
     * Called with the settings in force until now, just before others replace
     * them. The rule: a length set later counts for the approvals that are
     * still valid at the change, measured from the same verification, and
     * never for one that has run out, whether or not a request asked in
     * between. While another mode is in force, or verification is off, no
     * session approval is valid, so none lasts through such a time.
     *
     * @param settings The settings in force until now.
     */
    fun dropEndedSessions(settings: BiometricSettingsData) {
        val inSession = settings.uvPolicy == UserVerificationPolicy.REQUIRED &&
            settings.authMode == BiometricAuthMode.PER_SESSION
        if (!inSession) {
            synchronized(authenticatedSessions) { authenticatedSessions.clear() }
            return
        }
        val length = settings.effectiveSessionLengthSeconds ?: return
        synchronized(authenticatedSessions) {
            authenticatedSessions.values.removeAll { approvedAt -> hasExpired(approvedAt, length) }
        }
    }

    /**
     * Whether [seconds] have passed since the [clock] read [since]. A clock
     * below that reading cannot vouch for the time in between, so they have.
     */
    private fun hasExpired(since: Long, seconds: Int): Boolean {
        val now = clock()
        return now < since || now - since >= seconds * MILLIS_PER_SECOND
    }

    /**
     * Records a successful biometric authentication.
     *
     * This method should be called after the user successfully completes
     * biometric verification. It updates:
     * - [lastAuthTime] to the current [clock] reading (for TIME_WINDOW mode)
     * - [authenticatedSessions] to hold [sessionId] with the same reading (for
     *   PER_SESSION mode), so a session's length starts again
     *
     * @param sessionId The id of the connection the user approved, or null.
     */
    fun recordAuthentication(sessionId: String?) {
        val now = clock()
        lastAuthTime.set(now)
        approve(sessionId, now)
    }

    /**
     * Approves [sessionId] for PER_SESSION mode and nothing else.
     *
     * For a verification that counts for its connection only, as the one of a
     * key generation does: [lastAuthTime] stays as it is, so no other
     * connection gains a TIME_WINDOW grace period from it.
     *
     * @param sessionId The id of the connection the user approved, or null.
     */
    fun approveSession(sessionId: String?) = approve(sessionId, clock())

    /**
     * Records a verification that approves no session: only [lastAuthTime]
     * moves. For a prompt that was not shown under the PER_SESSION rules in
     * force when it is recorded.
     */
    fun recordVerification() = lastAuthTime.set(clock())

    /** Holds [sessionId] as approved at the [clock] reading [at], in the newest place. */
    private fun approve(sessionId: String?, at: Long) {
        synchronized(authenticatedSessions) {
            val id = key(sessionId)
            // Removed first, so that the connection moves to the newest place.
            authenticatedSessions.remove(id)
            authenticatedSessions[id] = at
            if (authenticatedSessions.size > MAX_SESSIONS) {
                authenticatedSessions.remove(authenticatedSessions.keys.first())
            }
        }
    }

    /**
     * Clears the session state.
     *
     * This method should be called when a BLE connection is disconnected.
     * It drops every connection's PER_SESSION approval ([authenticatedSessions]),
     * whatever is left of its session length.
     *
     * Note: [lastAuthTime] is intentionally NOT cleared, allowing
     * [BiometricAuthMode.TIME_WINDOW] to maintain its window across sessions.
     * This means if a user authenticates, disconnects, and reconnects within
     * the time window, they won't need to re-authenticate.
     */
    fun clearSession() {
        synchronized(authenticatedSessions) { authenticatedSessions.clear() }
    }

    /**
     * Invalidates all authentication state, forcing re-authentication.
     *
     * This method clears:
     * - [lastAuthTime] to null (invalidating any TIME_WINDOW grace period)
     * - [authenticatedSessions] (requiring PER_SESSION re-auth on every connection)
     *
     * Use cases:
     * - User explicitly requests re-authentication
     * - Security-sensitive operations require fresh authentication
     * - Administrative action to force re-verification
     */
    fun invalidateAuth() {
        lastAuthTime.set(null)
        synchronized(authenticatedSessions) { authenticatedSessions.clear() }
    }

    /** The map key for [sessionId]; null maps to a key no connection id uses. */
    private fun key(sessionId: String?): String = sessionId?.let { "id:$it" } ?: NULL_SESSION

    private companion object {
        /** Conversion factor from seconds to milliseconds. */
        const val MILLIS_PER_SECOND = 1000L

        /** Most connections approved at once before the oldest is dropped. */
        const val MAX_SESSIONS = 64

        /** The key of the null session id. */
        const val NULL_SESSION = "null"
    }
}
