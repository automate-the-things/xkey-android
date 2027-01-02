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
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.async
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** Who shares a running check of a desktop, and what ends it, on the test scheduler. */
@OptIn(ExperimentalCoroutinesApi::class)
class RunningDesktopChecksTest {

    /** A check that ends when the test completes [outcome], and tells how it went meanwhile. */
    private class HeldCheck {
        val outcome = CompletableDeferred<AttestationResult>()
        var runs = 0
        var cancelled = false

        suspend fun run(): AttestationResult {
            runs++
            try {
                return outcome.await()
            } catch (e: CancellationException) {
                cancelled = true
                throw e
            }
        }
    }

    private fun TestScope.checks() = RunningDesktopChecks(backgroundScope)

    @Test
    fun `those who wait together get the result of one check`() = runTest {
        val checks = checks()
        val check = HeldCheck()
        val waiting = List(3) { async { checks.joinOrRun(DESKTOP, PAIRING, check::run) } }
        // The key is one desktop's whatever the case its digits are written in.
        val upperCase = async { checks.joinOrRun(DESKTOP.uppercase(), PAIRING, check::run) }
        runCurrent()
        assertEquals(4, checks.waitersForTest(DESKTOP))

        check.outcome.complete(VERIFIED)

        (waiting + upperCase).forEach { assertEquals(VERIFIED, it.await()) }
        assertEquals(1, check.runs)
    }

    @Test
    fun `one who leaves does not end the check for the others`() = runTest {
        val checks = checks()
        val check = HeldCheck()
        val starter = launch { checks.joinOrRun(DESKTOP, PAIRING, check::run) }
        runCurrent()
        val other = async { checks.joinOrRun(DESKTOP, PAIRING, check::run) }
        runCurrent()

        starter.cancelAndJoin()
        runCurrent()
        assertFalse(check.cancelled)
        assertEquals(1, checks.waitersForTest(DESKTOP))

        check.outcome.complete(VERIFIED)
        assertEquals(VERIFIED, other.await())
        assertEquals(1, check.runs)
    }

    @Test
    fun `the last one who leaves ends the check`() = runTest {
        val checks = checks()
        val check = HeldCheck()
        val waiting = List(2) { launch { checks.joinOrRun(DESKTOP, PAIRING, check::run) } }
        runCurrent()

        waiting.forEach { it.cancelAndJoin() }
        runCurrent()

        assertTrue(check.cancelled)
        assertEquals(0, checks.waitersForTest(DESKTOP))
        assertRunsItsOwn(checks)
    }

    @Test
    fun `a check that is cancelled or throws refuses those who wait and cancels none of them`() = runTest {
        val ends = mapOf(
            CancellationException("the connection ended") to "The check was cancelled",
            IllegalStateException("no sender") to "no sender"
        )
        ends.forEach { (end, reason) ->
            val checks = checks()
            val check = HeldCheck()
            val waiting = List(2) { async { checks.joinOrRun(DESKTOP, PAIRING, check::run) } }
            runCurrent()

            check.outcome.completeExceptionally(end)

            waiting.forEach { assertEquals(AttestationResult.Failure(reason), it.await()) }
            assertRunsItsOwn(checks)
        }
    }

    @Test
    fun `a check that has ended is not used again`() = runTest {
        val checks = checks()
        assertEquals(VERIFIED, checks.joinOrRun(DESKTOP, PAIRING) { VERIFIED })
        assertRunsItsOwn(checks)
    }

    @Test
    fun `a check of another desktop or for another pairing is not joined`() = runTest {
        val checks = checks()
        val running = HeldCheck()
        val waiting = async { checks.joinOrRun(DESKTOP, PAIRING, running::run) }
        runCurrent()

        assertEquals(REFUSED, checks.joinOrRun(OTHER_DESKTOP, PAIRING) { REFUSED })
        assertEquals(REFUSED, checks.joinOrRun(DESKTOP, PAIRING + 1) { REFUSED })

        assertFalse(running.cancelled)
        running.outcome.complete(VERIFIED)
        assertEquals(VERIFIED, waiting.await())
    }

    /** A caller that comes now finds no check to join. */
    private suspend fun assertRunsItsOwn(checks: RunningDesktopChecks) {
        var runs = 0
        assertEquals(
            REFUSED,
            checks.joinOrRun(DESKTOP, PAIRING) {
                runs++
                REFUSED
            }
        )
        assertEquals(1, runs)
        assertEquals(0, checks.waitersForTest(DESKTOP))
    }

    private companion object {
        const val DESKTOP = "0a1b2c"
        const val OTHER_DESKTOP = "0a1b2d"
        const val PAIRING = 7L
        val VERIFIED = AttestationResult.Verified(1L)
        val REFUSED = AttestationResult.NotVerified(1)
    }
}
