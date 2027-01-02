// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Copyright (c) 2026 Jeremy Hahn
 * Copyright (c) 2026 Automate The Things, LLC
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
package com.automatethethings.xkey.ble

import android.app.Application
import com.automatethethings.xkey.protocol.RequestHandler
import com.automatethethings.xkey.remote.BidirectionalMessageRouter
import com.automatethethings.xkey.tcp.AdbDebuggingState
import com.automatethethings.xkey.tcp.TcpHsmServer
import com.automatethethings.xkey.tcp.TcpHsmState
import com.automatethethings.xkey.testing.ReleaseMocks
import com.automatethethings.xkey.ui.FakeAndroidKeyStore
import io.mockk.Runs
import io.mockk.every
import io.mockk.just
import io.mockk.mockk
import io.mockk.mockkConstructor
import io.mockk.verify
import io.mockk.verifyOrder
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNotSame
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/**
 * [XKeyGattService] asked to start TCP pairing while it already holds a
 * server: one that failed is torn down and replaced, any other is kept.
 *
 * The service is built without `create()`; its fields are set by reflection,
 * as in [TransportPolicyServiceTest].
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36], application = Application::class)
class TcpServerReplaceServiceTest {

    @get:Rule
    val releaseMocks = ReleaseMocks()

    private object DebuggingOn : AdbDebuggingState {
        override val enabled: Flow<Boolean> = MutableStateFlow(true)
        override fun isEnabled(): Boolean = true
    }

    private lateinit var service: XKeyGattService

    private val heldState = MutableStateFlow<TcpHsmState>(TcpHsmState.Stopped)
    private val held = mockk<TcpHsmServer>(relaxed = true)
    private val heldRouter = mockk<BidirectionalMessageRouter>(relaxed = true)
    private val heldStateJob = Job()

    @Before
    fun setUp() {
        FakeAndroidKeyStore.install()
        every { held.state } returns heldState
        every { held.connectedDesktop(any()) } returns null
        mockkConstructor(TcpHsmServer::class)
        every { anyConstructed<TcpHsmServer>().start(any(), any()) } just Runs
        every { anyConstructed<TcpHsmServer>().stop() } just Runs
        every { anyConstructed<TcpHsmServer>().state } returns MutableStateFlow(TcpHsmState.Stopped)
        every { anyConstructed<TcpHsmServer>().connectedDesktop(any()) } returns null
        service = Robolectric.buildService(XKeyGattService::class.java).get()
        service.adbDebuggingState = DebuggingOn
        setField("requestHandler", mockk<RequestHandler>(relaxed = true))
        setField("tcpHsmServer", held)
        setField("tcpMessageRouter", heldRouter)
        setField("tcpStateJob", heldStateJob)
    }

    @After
    fun tearDown() {
        getField<CoroutineScope>("serviceScope").cancel()
        FakeAndroidKeyStore.clear()
    }

    @Test
    fun `a failed server is torn down and replaced by one new server`() {
        heldState.value = TcpHsmState.Error("Address already in use")

        start()

        verifyOrder {
            held.stop()
            anyConstructed<TcpHsmServer>().start(any(), any())
        }
        verify(exactly = 1) { anyConstructed<TcpHsmServer>().start(any(), any()) }
        assertNotNull(getField("tcpHsmServer"))
        assertNotSame(held, getField("tcpHsmServer"))
        assertNotSame(heldRouter, getField("tcpMessageRouter"))
        assertTrue("the old server is no longer followed", heldStateJob.isCancelled)
        assertNotSame(heldStateJob, getField("tcpStateJob"))

        // The replacement did not fail, so asking again keeps it.
        val replacement = getField<Any?>("tcpHsmServer")
        start()
        assertSame(replacement, getField("tcpHsmServer"))
        verify(exactly = 1) { anyConstructed<TcpHsmServer>().start(any(), any()) }
    }

    @Test
    fun `a server in any other state is kept`() {
        // Stopped is also what a server reports before its loop has bound.
        listOf(
            TcpHsmState.Stopped,
            TcpHsmState.Listening(TcpHsmServer.DEFAULT_PORT),
            TcpHsmState.Handshaking,
            TcpHsmState.Connected("127.0.0.1:50000"),
        ).forEach { state ->
            heldState.value = state

            start()

            assertSame("$state", held, getField("tcpHsmServer"))
            assertSame("$state", heldRouter, getField("tcpMessageRouter"))
        }
        verify(exactly = 0) { held.stop() }
        verify(exactly = 0) { anyConstructed<TcpHsmServer>().start(any(), any()) }
        assertFalse(heldStateJob.isCancelled)
    }

    private fun start() = runBlocking { service.applyTcpTransport(true) }

    private fun setField(name: String, value: Any?) {
        XKeyGattService::class.java.getDeclaredField(name).apply { isAccessible = true }.set(service, value)
    }

    @Suppress("UNCHECKED_CAST")
    private fun <T> getField(name: String): T =
        XKeyGattService::class.java.getDeclaredField(name).apply { isAccessible = true }.get(service) as T
}
