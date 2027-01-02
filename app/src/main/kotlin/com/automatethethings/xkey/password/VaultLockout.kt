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
package com.automatethethings.xkey.password

import com.automatethethings.xkey.pin.LockoutClock
import com.automatethethings.xkey.pin.LockoutState
import com.automatethethings.xkey.pin.PinLockout
import java.io.IOException
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.withContext

/**
 * Holds the checks of a vault's credentials to the PIN's lockout rule
 * ([PinLockout]): the desktop vaults' unlocks and recoveries, and the recovery
 * of the phone's vault. The counters are in [attempts], one per subject.
 *
 * Calls for one subject are the caller's to serialise.
 */
internal class VaultLockout(
    private val attempts: VaultAttempts,
    private val limits: suspend () -> VaultUnlockLimits,
    private val clock: LockoutClock
) {
    /**
     * Holds [evaluate] to the lockout of [subject]: refuses without running it
     * while the vault is locked out, and takes a null for a wrong credential.
     * The data key it returns goes to [accepted], with the call that clears the
     * counter, and is zeroed afterwards.
     *
     * The attempt is on disk as a failed one before [evaluate] runs, so that no
     * credential is tried that is not counted. A wrong one leaves it so. When
     * anything else ends the attempt before the counter is cleared, a
     * cancellation included, the counter from before the call is written back;
     * if it cannot be, the failed attempt stands. It stands also when the
     * process dies in between: that costs the user one attempt.
     *
     * @throws VaultUnlockLockedOutException if the lockout has not ended.
     * @throws VaultCredentialRejectedException if [evaluate] returns null.
     * @throws PasswordVaultFactorsUnreadableException if the counter cannot be read.
     * @throws IOException if the attempt cannot be counted. It is not run then.
     */
    suspend fun <T> attempt(
        subject: String,
        evaluate: suspend () -> ByteArray?,
        accepted: suspend (dek: ByteArray, clear: suspend () -> Unit) -> T
    ): T {
        val counter = attempts.read(subject)
        val limits = limits()
        val policy = PinLockout.Policy(
            maxAttempts = limits.maxAttempts,
            lockoutDurationSeconds = limits.lockoutDurationSeconds,
            backoff = limits.backoffEnabled,
            // A permanent block would lose the vault's contents for good:
            // no other credential can reset it.
            permanentBlock = false
        )
        val state = PinLockout.fromStored(
            failedAttempts = counter.failedAttempts,
            remainingMs = counter.remainingMs,
            anchorElapsedMs = counter.anchorElapsedMs,
            anchorBootId = counter.anchorBootId,
            legacyLockedUntil = counter.lockedUntil,
            wallNow = clock.currentTimeMillis()
        )
        if (PinLockout.isLocked(state, policy, clock)) {
            val reanchored = PinLockout.reanchor(state, clock)
            if (reanchored != state) attempts.write(subject, counterOf(reanchored, policy))
            throw VaultUnlockLockedOutException()
        }
        var opened: ByteArray? = null
        var settled = false
        try {
            attempts.write(subject, counterOf(PinLockout.recordFailure(state, policy, clock), policy))
            opened = evaluate()
            if (opened == null) {
                settled = true
                throw VaultCredentialRejectedException()
            }
            return accepted(opened) {
                attempts.write(subject, VaultUnlockAttempts())
                settled = true
            }
        } finally {
            opened?.fill(0)
            if (!settled) putBack(subject, counter)
        }
    }

    /** Writes [counter] again. If that fails, the attempt stays counted, and the caller's own failure is the one to throw. */
    private suspend fun putBack(subject: String, counter: VaultUnlockAttempts) = withContext(NonCancellable) {
        try {
            attempts.write(subject, counter)
        } catch (e: IOException) {
            Unit
        }
    }

    /** The persisted counter of [state], with its informational wall-clock deadline. */
    private fun counterOf(state: LockoutState, policy: PinLockout.Policy) = VaultUnlockAttempts(
        failedAttempts = state.failedAttempts,
        lockedUntil = PinLockout.displayDeadline(state, policy, clock),
        remainingMs = state.remainingMs,
        anchorElapsedMs = state.anchorElapsedMs,
        anchorBootId = state.anchorBootId
    )
}
