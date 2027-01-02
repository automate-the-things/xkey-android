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
package com.automatethethings.xkey.protocol

import com.automatethethings.xkey.protocol.AttestationHelper.AttestationResult
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.async
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive

/**
 * The checks of desktops that run now, at most one for each desktop key, so
 * that whoever needs one meanwhile waits for it instead of asking the desktop
 * again. Only a running check is shared: its entry goes when it ends, so what
 * came of it is never handed to a later caller.
 *
 * @param scope runs the checks, apart from every caller: none of them ends one
 *   that another still waits for
 */
internal class RunningDesktopChecks(private val scope: CoroutineScope) {

    /** One check, the pairing it answers for, and how many wait for it. */
    private class Running(val pairing: Long, val result: Deferred<AttestationResult>) {
        /** Guarded by [running]. */
        var waiters = 0

        val canBeJoined: Boolean get() = !result.isCompleted && !result.isCancelled
    }

    /** The check that can be joined for each desktop key. Also the lock, never held while a check runs. */
    private val running = HashMap<String, Running>()

    /** Test seam: how many callers wait for the check of [publicKeyHex] that runs now. */
    internal fun waitersForTest(publicKeyHex: String): Int =
        synchronized(running) { running[publicKeyHex.lowercase()]?.waiters ?: 0 }

    /**
     * What the check of [publicKeyHex] that runs now comes to, or, with none
     * running, what [check] comes to.
     *
     * A caller that is cancelled leaves, and the last one to leave cancels the
     * check. A check that is itself cancelled, or that throws, is an
     * [AttestationResult.Failure] for everyone who waits for it.
     *
     * @param pairing the desktop's current pairing. A check answers for the
     *   pairing it was started in, so one started in another is not joined.
     */
    suspend fun joinOrRun(
        publicKeyHex: String,
        pairing: Long,
        check: suspend () -> AttestationResult
    ): AttestationResult {
        val key = publicKeyHex.lowercase()
        val joined = synchronized(running) {
            val current = running[key]?.takeIf { it.pairing == pairing && it.canBeJoined }
                // Started by the first wait below, outside the lock.
                ?: Running(pairing, scope.async(start = CoroutineStart.LAZY) { outcomeOf(check) }).also { running[key] = it }
            current.waiters++
            current
        }
        try {
            return joined.result.await()
        } catch (_: CancellationException) {
            // This caller's own cancellation is passed on; the check's is not.
            currentCoroutineContext().ensureActive()
            return AttestationResult.Failure("The check was cancelled")
        } finally {
            leave(key, joined)
        }
    }

    /** What [check] comes to, a throw included, so that no check fails [scope]. */
    private suspend fun outcomeOf(check: suspend () -> AttestationResult): AttestationResult = try {
        check()
    } catch (e: CancellationException) {
        throw e
    } catch (e: Exception) {
        AttestationResult.Failure(e.message ?: "Unknown error")
    }

    /**
     * Ends one wait. A check that has ended has its entry removed by the first
     * who leaves; until then [Running.canBeJoined] keeps later callers out.
     */
    private fun leave(key: String, left: Running) {
        val last = synchronized(running) {
            left.waiters--
            val last = left.waiters == 0
            if ((last || !left.canBeJoined) && running[key] === left) running.remove(key)
            last
        }
        if (last) left.result.cancel()
    }
}
