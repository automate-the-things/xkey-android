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
import com.automatethethings.xkey.policy.SealTimeout
import com.automatethethings.xkey.settings.AppLockPolicy
import com.automatethethings.xkey.settings.AppLockSettingsData
import io.mockk.every
import io.mockk.mockkStatic
import io.mockk.unmockkStatic
import com.automatethethings.xkey.testing.releaseMocks
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.time.Duration

/**
 * A policy's seal timeout on [AppSealState], with an injected clock and boot
 * count: a timed seal seals after that much idle time, `on_reboot` and any
 * timed seal start the app sealed after a reboot, and a process restart in
 * the same boot does not. The values come from
 * [AppLockSettingsData.effective], as the app applies them.
 */
class SealPolicyTest {

    private var now = 0L
    private var boots = 7
    private val state = AppSealState(clock = { now }, bootCount = { boots })

    private val user = AppLockSettingsData()

    @After
    fun tearDown() = releaseMocks()

    private fun minutes(m: Long): Long = Duration.ofMinutes(m).toMillis()

    private fun timeoutUnder(policy: AppLockPolicy?): Long? = user.effective(policy).sealTimeoutMs

    private fun rebootUnder(policy: AppLockPolicy?): Boolean = user.effective(policy).sealOnReboot

    @Test
    fun sealsAfterTimeout() {
        val timeout = timeoutUnder(AppLockPolicy(sealTimeout = SealTimeout.After(Duration.ofMinutes(30))))
        assertEquals(minutes(30), timeout)
        state.markUnsealed()

        now = minutes(30) - 1
        assertFalse(state.checkTimeout(timeout))
        assertFalse(state.isSealed)

        now = minutes(30)
        assertTrue(state.checkTimeout(timeout))
        assertTrue(state.isSealed)
        assertEquals(SealReason.TIMEOUT, state.reason)
    }

    @Test
    fun activityResetsSealTimer() {
        val timeout = timeoutUnder(AppLockPolicy(sealTimeout = SealTimeout.After(Duration.ofMinutes(30))))
        state.markUnsealed()

        now = minutes(20)
        state.onUserActivity()
        now = minutes(49)
        assertFalse(state.checkTimeout(timeout))

        now = minutes(50)
        assertTrue(state.checkTimeout(timeout))
    }

    @Test
    fun clockBelowLastActivitySeals() {
        val timeout = timeoutUnder(AppLockPolicy(sealTimeout = SealTimeout.After(Duration.ofHours(1))))
        now = minutes(10)
        state.markUnsealed()

        now = minutes(5)
        assertTrue(state.checkTimeout(timeout))
        assertEquals(SealReason.TIMEOUT, state.reason)
    }

    @Test
    fun onRebootSealsWhenBootCountChanges() {
        val sealOnReboot = rebootUnder(AppLockPolicy(sealTimeout = SealTimeout.OnReboot))
        assertTrue(sealOnReboot)

        boots = 8
        assertFalse(state.onProcessStart(sealOnReboot, recordedBootCount = 7))
        assertTrue(state.isSealed)
        assertEquals(SealReason.REBOOT, state.reason)
    }

    @Test
    fun onRebootKeepsStateOnProcessRestart() {
        val sealOnReboot = rebootUnder(AppLockPolicy(sealTimeout = SealTimeout.OnReboot))

        assertTrue(state.onProcessStart(sealOnReboot, recordedBootCount = 7))
        assertEquals(SealReason.FIRST_START, state.reason)
        state.markUnsealed()
        assertFalse(state.isSealed)
        assertNull("on_reboot sets no idle seal", timeoutUnder(AppLockPolicy(sealTimeout = SealTimeout.OnReboot)))
    }

    @Test
    fun timedSealAlsoSealsAfterReboot() {
        val sealOnReboot = rebootUnder(AppLockPolicy(sealTimeout = SealTimeout.After(Duration.ofHours(4))))
        assertTrue(sealOnReboot)

        boots = 9
        assertFalse(state.onProcessStart(sealOnReboot, recordedBootCount = 7))
        assertEquals(SealReason.REBOOT, state.reason)
    }

    @Test
    fun noPolicyNeverSealsByTime() {
        val timeout = timeoutUnder(null)
        assertNull(timeout)
        assertFalse(rebootUnder(null))
        state.markUnsealed()

        now = Duration.ofDays(30).toMillis()
        assertFalse(state.checkTimeout(timeout))
        assertFalse(state.isSealed)

        boots = 8
        assertTrue("no seal on reboot without the user's switch", state.onProcessStart(rebootUnder(null), recordedBootCount = 7))
    }

    @Test
    fun appliedPolicyTimeoutReachesTheProcessSeal() {
        // The process seal's first state reads the system clock.
        mockkStatic(SystemClock::class)
        every { SystemClock.elapsedRealtime() } returns 0L
        try {
            user.effective(AppLockPolicy(sealTimeout = SealTimeout.After(Duration.ofMinutes(90)))).applyToSeal()

            assertEquals(minutes(90), AppSeal.sealTimeoutMs)
            assertTrue(AppSeal.sealOnReboot)

            user.effective(null).applyToSeal()
            assertNull(AppSeal.sealTimeoutMs)
            assertFalse(AppSeal.sealOnReboot)
        } finally {
            AppSeal.resetForTest()
            unmockkStatic(SystemClock::class)
        }
    }
}
