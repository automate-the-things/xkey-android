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

import com.automatethethings.xkey.settings.AppLockPolicy
import com.automatethethings.xkey.settings.AppLockSettingsData
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.time.Duration

/**
 * The one lock state of the app: it starts locked, an unlock lasts until the
 * idle timeout passes with no touch, and only a real change of state reaches
 * the transition listeners.
 */
class AppLockMachineTest {

    private var now = 0L
    private val machine = AppLockMachine { now }

    private fun minutes(m: Int, s: Int = 0): Long = (m * 60L + s) * 1000L

    @Test
    fun startsLocked() {
        assertEquals(AppLockState.LOCKED, machine.state.value)
        assertEquals(LockReason.START, machine.lockReason)
        assertEquals(AppLockMachine.DEFAULT_IDLE_TIMEOUT_MINUTES, machine.idleTimeoutMinutes)
        assertEquals(5, AppLockMachine.DEFAULT_IDLE_TIMEOUT_MINUTES)
    }

    @Test
    fun unlockThenIdlePastTimeoutLocks() {
        assertTrue(machine.unlocked())
        assertEquals(AppLockState.UNLOCKED, machine.state.value)

        now = minutes(4, 59)
        assertFalse(machine.checkIdle())
        assertEquals(AppLockState.UNLOCKED, machine.state.value)

        now = minutes(5)
        assertTrue(machine.checkIdle())
        assertEquals(AppLockState.LOCKED, machine.state.value)
        assertEquals(LockReason.IDLE, machine.lockReason)
    }

    @Test
    fun touchResetsIdle() {
        machine.unlocked()
        now = minutes(4)
        machine.touch()

        now = minutes(8, 59)
        assertFalse(machine.checkIdle())
        assertEquals(AppLockState.UNLOCKED, machine.state.value)
        assertEquals(minutes(9), machine.idleDeadline())

        now = minutes(9)
        assertTrue(machine.checkIdle())
        assertEquals(AppLockState.LOCKED, machine.state.value)
    }

    @Test
    fun idleLocksAtPolicyCap() {
        AppLockSettingsData(idleTimeoutMinutes = 30)
            .effective(AppLockPolicy(maxIdleTimeout = Duration.ofMinutes(5)))
            .applyTo(machine)
        assertEquals(5, machine.idleTimeoutMinutes)
        machine.unlocked()

        now = minutes(4, 59)
        assertFalse(machine.checkIdle())

        now = minutes(5)
        assertTrue(machine.checkIdle())
        assertEquals(LockReason.IDLE, machine.lockReason)
    }

    @Test
    fun tighterPolicyWhileIdleLocksAtOnce() {
        val user = AppLockSettingsData(idleTimeoutMinutes = 30)
        user.effective(null).applyTo(machine)
        machine.unlocked()
        now = minutes(10)
        assertFalse(machine.checkIdle())

        // A 5 minute cap arrives after 10 idle minutes: applied, then checked, as the app does.
        user.effective(AppLockPolicy(maxIdleTimeout = Duration.ofMinutes(5))).applyTo(machine)
        assertTrue(machine.checkIdle())
        assertEquals(AppLockState.LOCKED, machine.state.value)
        assertEquals(LockReason.IDLE, machine.lockReason)
    }

    @Test
    fun screenOffLocksWhenForced() {
        val user = AppLockSettingsData(lockOnScreenOff = false)
        user.effective(null).applyTo(machine)
        machine.unlocked()
        assertFalse(machine.screenOff())

        user.effective(AppLockPolicy(lockOnScreenOff = true)).applyTo(machine)
        assertTrue(machine.screenOff())
        assertEquals(LockReason.SCREEN_OFF, machine.lockReason)
    }

    @Test
    fun timeoutClampedToRange() {
        assertEquals(1, AppLockMachine.coerceIdleTimeout(0))
        assertEquals(60, AppLockMachine.coerceIdleTimeout(61))
        assertEquals(30, AppLockMachine.coerceIdleTimeout(30))

        machine.idleTimeoutMinutes = 0
        assertEquals(1, machine.idleTimeoutMinutes)
        machine.idleTimeoutMinutes = 61
        assertEquals(60, machine.idleTimeoutMinutes)
        machine.idleTimeoutMinutes = 30
        assertEquals(30, machine.idleTimeoutMinutes)

        machine.unlocked()
        now = minutes(29, 59)
        assertFalse(machine.checkIdle())
        now = minutes(30)
        assertTrue(machine.checkIdle())
    }

    @Test
    fun lockWhileLockedIsNoOp() {
        val seen = mutableListOf<LockTransition>()
        machine.addTransitionListener { seen += it }

        assertFalse(machine.lock(LockReason.ACTION))

        assertEquals(AppLockState.LOCKED, machine.state.value)
        assertEquals(LockReason.START, machine.lockReason)
        assertTrue(seen.isEmpty())
    }

    @Test
    fun unlockWhileUnlockedIsNoOp() {
        val seen = mutableListOf<LockTransition>()
        machine.addTransitionListener { seen += it }

        assertTrue(machine.unlocked())
        assertFalse(machine.unlocked())

        assertEquals(listOf(LockTransition(AppLockState.UNLOCKED, null)), seen)
    }

    @Test
    fun listenerSeesEachRealTransitionWithReason() {
        val seen = mutableListOf<LockTransition>()
        val listener: (LockTransition) -> Unit = { seen += it }
        machine.addTransitionListener(listener)

        machine.unlocked()
        machine.lock(LockReason.ACTION)
        machine.lock(LockReason.TILE)
        machine.unlocked()
        now = minutes(5)
        machine.checkIdle()

        assertEquals(
            listOf(
                LockTransition(AppLockState.UNLOCKED, null),
                LockTransition(AppLockState.LOCKED, LockReason.ACTION),
                LockTransition(AppLockState.UNLOCKED, null),
                LockTransition(AppLockState.LOCKED, LockReason.IDLE),
            ),
            seen
        )

        machine.removeTransitionListener(listener)
        machine.unlocked()
        assertEquals(4, seen.size)
    }

    @Test
    fun checkIdleWhileLockedDoesNothing() {
        val seen = mutableListOf<LockTransition>()
        machine.addTransitionListener { seen += it }

        now = minutes(10)
        assertFalse(machine.checkIdle())

        assertEquals(AppLockState.LOCKED, machine.state.value)
        assertEquals(LockReason.START, machine.lockReason)
        assertEquals(null, machine.idleDeadline())
        assertTrue(seen.isEmpty())
    }
}
