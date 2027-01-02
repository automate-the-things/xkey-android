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

import android.app.Application
import android.content.Intent
import android.os.Looper
import java.time.Duration
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config

/** Unit tests for [DeviceLockFollower], on the main looper's own clock. */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36], application = Application::class)
class DeviceLockFollowerTest {

    private val app: Application = RuntimeEnvironment.getApplication()

    private var locked = false
    private var open = true
    private var closes = 0
    private var questions = 0

    private val follower = DeviceLockFollower(
        context = app,
        deviceLocked = {
            questions++
            locked
        },
        isOpen = { open },
        close = {
            closes++
            open = false
        },
        delayMillis = DELAY_MS
    )

    @After
    fun tearDown() = follower.stop()

    private fun broadcast(action: String) {
        app.sendBroadcast(Intent(action))
        shadowOf(Looper.getMainLooper()).idle()
    }

    private fun screenOff() = broadcast(Intent.ACTION_SCREEN_OFF)

    private fun screenOn() = broadcast(Intent.ACTION_SCREEN_ON)

    private fun wait(delays: Int) = shadowOf(Looper.getMainLooper()).idleFor(Duration.ofMillis(delays * DELAY_MS))

    /** The follower's receivers, by the actions they are registered for. */
    private fun receivers(): List<Set<String>> = shadowOf(app).registeredReceivers
        .map { it.intentFilter.actionsIterator().asSequence().toSet() }
        .filter { Intent.ACTION_SCREEN_OFF in it }

    @Test
    fun `screen off on a locked device closes`() {
        follower.start()
        locked = true

        screenOff()

        assertEquals(1, closes)
        wait(delays = 3)
        assertEquals("nothing is planned", 1, questions)
    }

    @Test
    fun `screen off without a lock does not close`() {
        follower.start()

        screenOff()
        wait(delays = 5)

        assertEquals(0, closes)
        assertTrue(open)
    }

    @Test
    fun `a lock that comes after screen off closes without another broadcast`() {
        follower.start()
        screenOff()
        wait(delays = 3)
        assertEquals(0, closes)

        locked = true
        wait(delays = 1)

        assertEquals(1, closes)
        val asked = questions
        wait(delays = 3)
        assertEquals("the checks end", asked, questions)
    }

    @Test
    fun `screen on ends the checks, and closes if the device has locked`() {
        follower.start()
        screenOff()
        screenOn()
        val asked = questions
        wait(delays = 3)
        assertEquals("the checks end", asked, questions)
        assertEquals(0, closes)

        locked = true
        screenOn()

        assertEquals(1, closes)
    }

    @Test
    fun `a closed vault is not watched`() {
        follower.start()
        screenOff()
        open = false
        wait(delays = 1)
        val asked = questions

        wait(delays = 3)
        screenOff()
        assertEquals("one question for the broadcast", asked + 1, questions)
        wait(delays = 3)

        assertEquals(asked + 1, questions)
        assertEquals(0, closes)
    }

    @Test
    fun `screen off twice plans one check`() {
        follower.start()
        screenOff()
        screenOff()
        val asked = questions

        wait(delays = 1)

        assertEquals(asked + 1, questions)
    }

    @Test
    fun `starting twice registers once and stopping ends it`() {
        assertFalse(receivers().any())
        follower.start()
        follower.start()
        assertEquals(listOf(setOf(Intent.ACTION_SCREEN_OFF, Intent.ACTION_SCREEN_ON)), receivers())

        follower.stop()
        follower.stop()

        assertFalse(receivers().any())
    }

    @Test
    fun `after stop nothing runs`() {
        follower.start()
        screenOff()
        val asked = questions
        follower.stop()
        locked = true

        wait(delays = 3)
        screenOff()
        screenOn()

        assertEquals(asked, questions)
        assertEquals(0, closes)
    }

    @Test
    fun `it can be started again`() {
        follower.start()
        follower.stop()
        follower.start()
        locked = true

        screenOff()

        assertEquals(1, closes)
    }

    private companion object {
        const val DELAY_MS = 1000L
    }
}
