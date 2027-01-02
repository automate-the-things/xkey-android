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
package com.automatethethings.xkey.applock

import android.app.Application
import com.automatethethings.xkey.lock.AppLock
import com.automatethethings.xkey.lock.LockReason
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.UnconfinedTestDispatcher
import kotlinx.coroutines.test.runTest
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/**
 * The wipe registry: every wipe registered by a holder of an in-memory
 * secret runs once on each lock, a failing wipe never stops the others,
 * and nothing runs without an unlocked-to-locked transition.
 */
@OptIn(ExperimentalCoroutinesApi::class)
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36], application = Application::class)
class LockWipeRegistryTest {

    @Before
    fun setUp() {
        LockWipeRegistry.clear()
        AppLock.resetForTest()
    }

    @After
    fun tearDown() {
        LockWipeRegistry.clear()
        AppLock.resetForTest()
    }

    @Test
    fun `every registered wipe runs once on wipeAll`() {
        val runs = mutableListOf<String>()
        LockWipeRegistry.register("a") { runs += "a" }
        LockWipeRegistry.register("b") { runs += "b" }

        val failures = LockWipeRegistry.wipeAll()

        assertEquals(listOf("a", "b"), runs.sorted())
        assertTrue(failures.isEmpty())
    }

    @Test
    fun `a throwing wipe does not stop the rest and is reported`() {
        val runs = mutableListOf<String>()
        LockWipeRegistry.register("first") { runs += "first" }
        LockWipeRegistry.register("broken") { throw IllegalStateException("boom") }
        LockWipeRegistry.register("last") { runs += "last" }

        val failures = LockWipeRegistry.wipeAll()

        assertEquals(listOf("first", "last"), runs.sorted())
        assertEquals(listOf("broken"), failures.map { it.name })
        assertTrue(failures.single().error is IllegalStateException)
    }

    @Test
    fun `an unregistered wipe does not run`() {
        var ran = false
        LockWipeRegistry.register("gone") { ran = true }
        LockWipeRegistry.unregister("gone")

        LockWipeRegistry.wipeAll()

        assertFalse(ran)
    }

    @Test
    fun `registering a name again replaces its wipe`() {
        val runs = mutableListOf<String>()
        LockWipeRegistry.register("vault") { runs += "old" }
        LockWipeRegistry.register("vault") { runs += "new" }

        LockWipeRegistry.wipeAll()

        assertEquals(listOf("new"), runs)
    }

    @Test
    fun `each unlocked-to-locked transition wipes once`() = runTest {
        var wipes = 0
        LockWipeRegistry.register("count") { wipes++ }
        val locked = MutableStateFlow(false)
        val job = launch(UnconfinedTestDispatcher(testScheduler)) { LockWipeRegistry.wipeOnEachLock(locked) }

        assertEquals("start unlocked wipes nothing", 0, wipes)
        locked.value = true
        assertEquals(1, wipes)
        locked.value = true
        assertEquals("locked again without unlocking wipes nothing more", 1, wipes)
        locked.value = false
        assertEquals("an unlock wipes nothing", 1, wipes)
        locked.value = true
        assertEquals(2, wipes)
        job.cancel()
    }

    @Test
    fun `unlocked to unlocked runs nothing`() = runTest {
        var wipes = 0
        LockWipeRegistry.register("count") { wipes++ }
        val locked = MutableStateFlow(false)
        val job = launch(UnconfinedTestDispatcher(testScheduler)) { LockWipeRegistry.wipeOnEachLock(locked) }

        locked.value = false
        locked.value = false

        assertEquals(0, wipes)
        job.cancel()
    }

    @Test
    fun `the app lock state follows the app lock and each of its locks wipes`() = runTest {
        var wipes = 0
        LockWipeRegistry.register("count") { wipes++ }
        assertTrue("the app lock starts locked", AppLockState.isLocked)
        val job = launch(UnconfinedTestDispatcher(testScheduler)) { LockWipeRegistry.wipeOnEachLock(AppLockState.locked) }
        assertEquals("starting locked wipes nothing", 0, wipes)

        AppLock.machine.unlocked()
        assertFalse(AppLockState.isLocked)
        assertEquals(0, wipes)

        AppLock.machine.lock(LockReason.IDLE)
        assertTrue(AppLockState.isLocked)
        assertEquals(1, wipes)

        AppLock.machine.unlocked()
        AppLock.machine.lock(LockReason.ACTION)
        assertEquals(2, wipes)
        job.cancel()
    }
}
