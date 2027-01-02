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
package com.automatethethings.xkey.tcp

import android.app.Application
import android.content.ContentResolver
import android.provider.Settings
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config

/**
 * [SystemAdbDebuggingState] reads `Settings.Global.ADB_ENABLED`: a missing or
 * zero value is off (fail closed), one is on, and its flow follows changes
 * through a content observer that goes away with the collector.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36], application = Application::class)
class AdbDebuggingStateTest {

    private lateinit var resolver: ContentResolver
    private lateinit var state: SystemAdbDebuggingState

    private val uri get() = Settings.Global.getUriFor(Settings.Global.ADB_ENABLED)

    @Before
    fun setUp() {
        val app = RuntimeEnvironment.getApplication()
        resolver = app.contentResolver
        state = SystemAdbDebuggingState(app)
    }

    private fun write(value: Int) {
        Settings.Global.putInt(resolver, Settings.Global.ADB_ENABLED, value)
        resolver.notifyChange(uri, null)
    }

    @Test
    fun `missing value reads as off`() = runBlocking {
        assertFalse(state.isEnabled())
        assertFalse(state.enabled.first())
    }

    @Test
    fun `zero reads as off and one as on`() = runBlocking {
        write(0)
        assertFalse(state.isEnabled())
        assertFalse(state.enabled.first())

        write(1)
        assertTrue(state.isEnabled())
        assertTrue(state.enabled.first())
    }

    @Test
    fun `a change emits the new value`() = runBlocking {
        val seen = Channel<Boolean>(Channel.UNLIMITED)
        val collector = launch(Dispatchers.Unconfined) { state.enabled.collect { seen.send(it) } }

        assertEquals(false, withTimeout(10_000) { seen.receive() })
        write(1)
        assertEquals(true, withTimeout(10_000) { seen.receive() })
        write(0)
        assertEquals(false, withTimeout(10_000) { seen.receive() })

        collector.cancelAndJoin()
        assertTrue("no further values", seen.tryReceive().isFailure)
    }

    @Test
    fun `cancelling the collector unregisters the observer`() = runBlocking {
        val seen = Channel<Boolean>(Channel.UNLIMITED)
        val collector = launch(Dispatchers.Unconfined) { state.enabled.collect { seen.send(it) } }
        withTimeout(10_000) { seen.receive() }
        assertEquals(1, shadowOf(resolver).getContentObservers(uri).size)

        collector.cancelAndJoin()

        assertTrue(shadowOf(resolver).getContentObservers(uri).isEmpty())
    }
}
