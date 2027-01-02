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

import com.automatethethings.xkey.settings.AuthTimeWindow
import com.automatethethings.xkey.settings.BiometricAuthMode
import com.automatethethings.xkey.settings.BiometricSettingsData
import com.automatethethings.xkey.settings.SessionLength
import com.automatethethings.xkey.settings.UserVerificationPolicy
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

/**
 * Unit tests for [SessionAuthManager].
 *
 * The manager decides whether a biometric prompt is owed before a cryptographic
 * operation, so a false negative silently weakens user verification. These
 * tests cover each [BiometricAuthMode] independently, the UV-disabled
 * short-circuit, the session-change side effect, the deliberate asymmetry
 * between [SessionAuthManager.clearSession] (keeps the time window) and
 * [SessionAuthManager.invalidateAuth] (drops it), and the zero/negative window
 * boundaries.
 *
 * The class is pure JVM state (atomics + a volatile flag). Its default clock is
 * android.jar's `SystemClock.elapsedRealtime`, which throws in plain JVM
 * tests, so every test drives a fake monotonic clock through [now].
 */
class SessionAuthManagerTest {

    private lateinit var manager: SessionAuthManager

    /** The fake clock's reading, in milliseconds. */
    @Volatile
    private var now: Long = BOOT_PLUS_AN_HOUR_MS

    @Before
    fun setUp() {
        now = BOOT_PLUS_AN_HOUR_MS
        manager = SessionAuthManager(clock = { now })
    }

    private fun settings(
        mode: BiometricAuthMode,
        uv: UserVerificationPolicy = UserVerificationPolicy.REQUIRED,
        windowSeconds: Int = AuthTimeWindow.MINUTES_10.seconds
    ) = BiometricSettingsData(uvPolicy = uv, authMode = mode, timeWindowSeconds = windowSeconds)

    /** PER_SESSION with a length of [seconds], or none. */
    private fun session(seconds: Int?) =
        settings(BiometricAuthMode.PER_SESSION).copy(sessionLengthSeconds = seconds)

    // -------------------------------------------------------------------------
    // UV disabled
    // -------------------------------------------------------------------------

    @Test
    fun `uv disabled never requires biometric regardless of mode`() {
        for (mode in BiometricAuthMode.entries) {
            val disabled = settings(mode, uv = UserVerificationPolicy.DISABLED)
            assertFalse(
                "UV DISABLED must short-circuit for $mode",
                manager.isBiometricRequired(disabled, "device-a")
            )
        }
    }

    // -------------------------------------------------------------------------
    // PER_OPERATION
    // -------------------------------------------------------------------------

    @Test
    fun `per operation always requires biometric`() {
        val perOperation = settings(BiometricAuthMode.PER_OPERATION)

        assertTrue(manager.isBiometricRequired(perOperation, "device-a"))

        manager.recordAuthentication("device-a")
        assertTrue(
            "a successful auth must not grant a second free operation",
            manager.isBiometricRequired(perOperation, "device-a")
        )
        assertTrue(manager.isBiometricRequired(perOperation, null))
    }

    // -------------------------------------------------------------------------
    // TIME_WINDOW
    // -------------------------------------------------------------------------

    @Test
    fun `time window requires biometric before any authentication`() {
        assertTrue(manager.isBiometricRequired(settings(BiometricAuthMode.TIME_WINDOW), "device-a"))
    }

    @Test
    fun `time window ignores the session id`() {
        val timeWindow = settings(BiometricAuthMode.TIME_WINDOW)
        manager.recordAuthentication("device-a")

        assertFalse(
            "the window is device-independent by design",
            manager.isBiometricRequired(timeWindow, "device-b")
        )
        assertFalse(manager.isBiometricRequired(timeWindow, null))
    }

    @Test
    fun `a zero second window acts as the 30 second floor`() {
        val zeroWindow = settings(BiometricAuthMode.TIME_WINDOW, windowSeconds = 0)
        manager.recordAuthentication("device-a")

        assertFalse(
            "a zero window is clamped to 30 s, so it does not degrade to per-operation",
            manager.isBiometricRequired(zeroWindow, "device-a")
        )
    }

    @Test
    fun `a stored window outside the offered range is clamped to 30-600 seconds`() {
        val cases = listOf(0 to 30, -5 to 30, 10 to 30, 1000 to 600, Int.MAX_VALUE to 600)
        for ((stored, effective) in cases) {
            setUp()
            val window = settings(BiometricAuthMode.TIME_WINDOW, windowSeconds = stored)
            manager.recordAuthentication("device-a")
            val start = now

            now = start + effective * 1000L - 1
            assertFalse(
                "stored $stored s must still be open 1 ms before $effective s",
                manager.isBiometricRequired(window, "device-a")
            )

            now = start + effective * 1000L
            assertTrue(
                "stored $stored s must close at $effective s",
                manager.isBiometricRequired(window, "device-a")
            )
        }
    }

    @Test
    fun `time window survives a session clear`() {
        // Documented behaviour: disconnecting and reconnecting inside the window
        // must not re-prompt.
        val timeWindow = settings(BiometricAuthMode.TIME_WINDOW)
        manager.recordAuthentication("device-a")

        manager.clearSession()

        assertFalse(manager.isBiometricRequired(timeWindow, "device-a"))
    }

    @Test
    fun `invalidateAuth drops the time window`() {
        val timeWindow = settings(BiometricAuthMode.TIME_WINDOW)
        manager.recordAuthentication("device-a")

        manager.invalidateAuth()

        assertTrue(manager.isBiometricRequired(timeWindow, "device-a"))
    }

    @Test
    fun `time window stays open until one millisecond before it ends`() {
        val timeWindow = settings(BiometricAuthMode.TIME_WINDOW)
        manager.recordAuthentication("device-a")

        now += WINDOW_MS - 1

        assertFalse(manager.isBiometricRequired(timeWindow, "device-a"))
    }

    @Test
    fun `time window requires biometric at and after its end`() {
        val timeWindow = settings(BiometricAuthMode.TIME_WINDOW)
        manager.recordAuthentication("device-a")

        now += WINDOW_MS
        assertTrue("the window is half-open", manager.isBiometricRequired(timeWindow, "device-a"))

        now += 1
        assertTrue(manager.isBiometricRequired(timeWindow, "device-a"))
    }

    @Test
    fun `a clock reading below the recorded authentication counts as expired`() {
        val timeWindow = settings(BiometricAuthMode.TIME_WINDOW)
        manager.recordAuthentication("device-a")

        now -= 1

        assertTrue(
            "a clock that went backwards must not keep the window open",
            manager.isBiometricRequired(timeWindow, "device-a")
        )
    }

    @Test
    fun `time window requires biometric just after boot before any authentication`() {
        now = 1_000L

        assertTrue(
            "never authenticated is not a timestamp at zero",
            manager.isBiometricRequired(settings(BiometricAuthMode.TIME_WINDOW), "device-a")
        )
    }

    @Test
    fun `time window requires biometric just after boot after invalidateAuth`() {
        val timeWindow = settings(BiometricAuthMode.TIME_WINDOW)
        now = 1_000L
        manager.recordAuthentication("device-a")

        manager.invalidateAuth()

        assertTrue(manager.isBiometricRequired(timeWindow, "device-a"))
    }

    @Test
    fun `recordAuthentication after invalidateAuth opens a fresh window`() {
        val timeWindow = settings(BiometricAuthMode.TIME_WINDOW)
        manager.recordAuthentication("device-a")
        manager.invalidateAuth()
        now += WINDOW_MS

        manager.recordAuthentication("device-a")

        now += WINDOW_MS - 1
        assertFalse(manager.isBiometricRequired(timeWindow, "device-a"))
        now += 1
        assertTrue(manager.isBiometricRequired(timeWindow, "device-a"))
    }

    // -------------------------------------------------------------------------
    // PER_SESSION
    // -------------------------------------------------------------------------

    @Test
    fun `per session requires biometric for a fresh session`() {
        assertTrue(manager.isBiometricRequired(settings(BiometricAuthMode.PER_SESSION), "device-a"))
    }

    @Test
    fun `per session prompts on a different connection and keeps the first one's approval`() {
        val perSession = settings(BiometricAuthMode.PER_SESSION)
        manager.recordAuthentication("device-a")

        assertTrue(manager.isBiometricRequired(perSession, "device-b"))
        // device-b stays unauthenticated until it verifies.
        assertTrue(manager.isBiometricRequired(perSession, "device-b"))
        // A request on device-b, still live, does not discard device-a's approval.
        assertFalse(manager.isBiometricRequired(perSession, "device-a"))
    }

    @Test
    fun `per session treats a null session id as its own session`() {
        val perSession = settings(BiometricAuthMode.PER_SESSION)
        manager.recordAuthentication(null)

        assertFalse("null == null is the same session", manager.isBiometricRequired(perSession, null))
        assertTrue(manager.isBiometricRequired(perSession, "device-a"))
    }

    @Test
    fun `per session requires biometric again after clearSession`() {
        val perSession = settings(BiometricAuthMode.PER_SESSION)
        manager.recordAuthentication("device-a")
        assertFalse(manager.isBiometricRequired(perSession, "device-a"))

        manager.clearSession()

        assertTrue(manager.isBiometricRequired(perSession, "device-a"))
    }

    @Test
    fun `per session requires biometric again after invalidateAuth`() {
        val perSession = settings(BiometricAuthMode.PER_SESSION)
        manager.recordAuthentication("device-a")

        manager.invalidateAuth()

        assertTrue(manager.isBiometricRequired(perSession, "device-a"))
    }

    @Test
    fun `re-authenticating after a session change restores the skip`() {
        val perSession = settings(BiometricAuthMode.PER_SESSION)
        manager.recordAuthentication("device-a")
        manager.isBiometricRequired(perSession, "device-b")

        manager.recordAuthentication("device-b")

        assertFalse(manager.isBiometricRequired(perSession, "device-b"))
        assertFalse(manager.isBiometricRequired(perSession, "device-a"))
    }

    // -------------------------------------------------------------------------
    // PER_SESSION with a length
    // -------------------------------------------------------------------------

    @Test
    fun `a session stays approved until one millisecond before its length and ends at it`() {
        for (length in SessionLength.entries) {
            setUp()
            manager.recordAuthentication("device-a")
            val start = now

            now = start + length.seconds * 1000L - 1
            assertFalse("$length is still open", manager.isBiometricRequired(session(length.seconds), "device-a"))

            now = start + length.seconds * 1000L
            assertTrue("$length is half-open", manager.isBiometricRequired(session(length.seconds), "device-a"))
        }
    }

    @Test
    fun `a disconnect ends a session before its length has passed`() {
        manager.recordAuthentication("device-a")
        now += 1
        assertFalse(manager.isBiometricRequired(session(HOUR_S), "device-a"))

        manager.clearSession()

        assertTrue(manager.isBiometricRequired(session(HOUR_S), "device-a"))
    }

    @Test
    fun `each connection's length runs from its own verification`() {
        val hour = session(HOUR_S)
        manager.recordAuthentication("device-a")
        now += HOUR_S * 1000L / 2
        manager.recordAuthentication("device-b")

        now += HOUR_S * 1000L / 2
        assertTrue("device-a's hour is over", manager.isBiometricRequired(hour, "device-a"))
        assertFalse("device-b has half of its hour left", manager.isBiometricRequired(hour, "device-b"))

        now += HOUR_S * 1000L / 2
        assertTrue(manager.isBiometricRequired(hour, "device-b"))
    }

    @Test
    fun `asking does not extend a session, verifying again does`() {
        val hour = session(HOUR_S)
        manager.recordAuthentication("device-a")
        now += HOUR_S * 1000L - 1
        assertFalse(manager.isBiometricRequired(hour, "device-a"))
        now += 1
        assertTrue(manager.isBiometricRequired(hour, "device-a"))

        manager.recordAuthentication("device-a")

        now += HOUR_S * 1000L - 1
        assertFalse(manager.isBiometricRequired(hour, "device-a"))
    }

    @Test
    fun `a clock reading below the recorded one ends a session that has a length`() {
        manager.recordAuthentication("device-a")

        now -= 1

        assertTrue(manager.isBiometricRequired(session(HOUR_S), "device-a"))
    }

    @Test
    fun `a session with no length has no end in time`() {
        manager.recordAuthentication("device-a")

        now += 30L * 24 * HOUR_S * 1000

        assertFalse(manager.isBiometricRequired(session(null), "device-a"))
    }

    @Test
    fun `a shorter length applies to an approval already given`() {
        manager.recordAuthentication("device-a")
        now += SessionLength.MINUTES_15.seconds * 1000L
        assertFalse(manager.isBiometricRequired(session(null), "device-a"))
        assertFalse(manager.isBiometricRequired(session(HOUR_S), "device-a"))

        assertTrue(manager.isBiometricRequired(session(SessionLength.MINUTES_15.seconds), "device-a"))
    }

    @Test
    fun `an approval that ran out stays run out under a longer length or none`() {
        for (later in listOf(SessionLength.HOURS_8.seconds, null)) {
            setUp()
            manager.recordAuthentication("device-a")
            now += HOUR_S * 1000L
            assertTrue(manager.isBiometricRequired(session(HOUR_S), "device-a"))

            assertTrue("$later", manager.isBiometricRequired(session(later), "device-a"))

            manager.recordAuthentication("device-a")
            assertFalse("a new approval counts", manager.isBiometricRequired(session(later), "device-a"))
        }
    }

    @Test
    fun `a change of the length drops the approvals that ran out with no request in between`() {
        for (later in listOf(SessionLength.HOURS_8.seconds, null)) {
            setUp()
            manager.recordAuthentication("device-a")
            now += HOUR_S * 1000L / 2
            manager.recordAuthentication("device-b")
            now += HOUR_S * 1000L / 2

            manager.dropEndedSessions(session(HOUR_S))

            assertTrue("device-a's hour is over: $later", manager.isBiometricRequired(session(later), "device-a"))
            assertFalse("device-b's is not: $later", manager.isBiometricRequired(session(later), "device-b"))
        }
    }

    @Test
    fun `a change from no length keeps an approval`() {
        manager.recordAuthentication("device-a")
        now += HOUR_S * 1000L

        manager.dropEndedSessions(session(null))

        assertFalse(manager.isBiometricRequired(session(null), "device-a"))
    }

    @Test
    fun `an approval does not come back after a time without session approvals`() {
        for (between in listOf(
            session(null).copy(authMode = BiometricAuthMode.PER_OPERATION),
            session(null).copy(authMode = BiometricAuthMode.TIME_WINDOW),
            session(null).copy(uvPolicy = UserVerificationPolicy.DISABLED),
        )) {
            setUp()
            manager.recordAuthentication("device-a")

            manager.dropEndedSessions(between)

            assertTrue("$between", manager.isBiometricRequired(session(null), "device-a"))
        }
    }

    @Test
    fun `a length under the shortest offered one is the shortest, never no length`() {
        for (seconds in listOf(Int.MIN_VALUE, -1, 0, 299)) {
            setUp()
            manager.recordAuthentication("device-a")

            now += SessionLength.MINUTES_5.seconds * 1000L - 1
            assertFalse("$seconds s", manager.isBiometricRequired(session(seconds), "device-a"))
            now += 1
            assertTrue("$seconds s", manager.isBiometricRequired(session(seconds), "device-a"))
        }
    }

    @Test
    fun `at most 64 sessions are approved and the oldest verification is dropped`() {
        val hour = session(HOUR_S)
        repeat(64) { manager.recordAuthentication("device-$it") }
        assertFalse(manager.isBiometricRequired(hour, "device-0"))
        // Verified again, so device-1 is now the oldest.
        manager.recordAuthentication("device-0")

        manager.recordAuthentication("device-64")

        assertTrue(manager.isBiometricRequired(hour, "device-1"))
        for (kept in listOf(0) + (2..64)) {
            assertFalse("device-$kept", manager.isBiometricRequired(hour, "device-$kept"))
        }
    }

    // -------------------------------------------------------------------------
    // Mode switching and concurrency
    // -------------------------------------------------------------------------

    @Test
    fun `an approved session opens no time window and starts its length again`() {
        manager.approveSession("session-1")

        assertTrue(manager.isBiometricRequired(settings(BiometricAuthMode.TIME_WINDOW), "session-1"))
        assertFalse(manager.isBiometricRequired(session(3600), "session-1"))
        assertTrue(manager.isBiometricRequired(session(3600), "session-2"))

        now += 3_599_999L
        manager.approveSession("session-1")
        now += 3_599_999L
        assertFalse(manager.isBiometricRequired(session(3600), "session-1"))
        now += 1
        assertTrue(manager.isBiometricRequired(session(3600), "session-1"))
    }

    @Test
    fun `a verification that approves no session opens the time window only`() {
        manager.recordVerification()

        assertFalse(manager.isBiometricRequired(settings(BiometricAuthMode.TIME_WINDOW), "session-1"))
        assertTrue(manager.isBiometricRequired(session(3600), "session-1"))
        assertTrue(manager.isBiometricRequired(session(3600), null))
    }

    @Test
    fun `one authentication satisfies both the time window and the session`() {
        manager.recordAuthentication("device-a")

        assertFalse(manager.isBiometricRequired(settings(BiometricAuthMode.TIME_WINDOW), "device-a"))
        assertFalse(manager.isBiometricRequired(settings(BiometricAuthMode.PER_SESSION), "device-a"))
        assertTrue(manager.isBiometricRequired(settings(BiometricAuthMode.PER_OPERATION), "device-a"))
    }

    @Test
    fun `concurrent reads and writes do not throw and converge on authenticated`() {
        val perSession = settings(BiometricAuthMode.PER_SESSION)
        val pool = Executors.newFixedThreadPool(THREADS)
        val start = CountDownLatch(1)
        val done = CountDownLatch(THREADS)

        repeat(THREADS) { index ->
            pool.execute {
                start.await()
                repeat(ITERATIONS) {
                    if (index % 2 == 0) {
                        manager.recordAuthentication("device-a")
                    } else {
                        manager.isBiometricRequired(perSession, "device-a")
                    }
                }
                done.countDown()
            }
        }
        start.countDown()

        assertTrue(done.await(30, TimeUnit.SECONDS))
        pool.shutdown()

        manager.recordAuthentication("device-a")
        assertFalse(manager.isBiometricRequired(perSession, "device-a"))
    }

    private companion object {
        const val THREADS = 8
        const val ITERATIONS = 500

        /** A fake elapsed-realtime reading well past any window length. */
        const val BOOT_PLUS_AN_HOUR_MS = 3_600_000L

        /** One hour, a session length, in seconds. */
        val HOUR_S = SessionLength.HOURS_1.seconds

        /** The default [settings] window in milliseconds. */
        val WINDOW_MS = AuthTimeWindow.MINUTES_10.seconds * 1000L
    }
}
