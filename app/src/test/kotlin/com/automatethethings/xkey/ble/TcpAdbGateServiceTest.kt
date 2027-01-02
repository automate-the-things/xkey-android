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
package com.automatethethings.xkey.ble

import android.app.Application
import com.automatethethings.xkey.protocol.RequestHandler
import com.automatethethings.xkey.tcp.AdbDebuggingState
import com.automatethethings.xkey.tcp.TcpHsmServer
import com.automatethethings.xkey.tcp.TcpHsmState
import com.automatethethings.xkey.testing.releaseMocks
import com.automatethethings.xkey.usb.UsbHsmSettingsData
import io.mockk.Runs
import io.mockk.every
import io.mockk.just
import io.mockk.mockk
import io.mockk.mockkConstructor
import io.mockk.verify
import io.mockk.verifyOrder
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.advanceUntilIdle
import kotlinx.coroutines.withTimeout
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.io.File
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

/**
 * The TCP pairing server of [XKeyGattService] runs only while the "TCP
 * Pairing (ADB)" setting and USB debugging are both on, and every start and
 * stop goes through one serialized entry.
 *
 * The service is built without `create()`, as in `DesktopBackupServiceTest`.
 * [TcpHsmServer] is constructor-mocked so no socket opens; USB debugging is a
 * fake [AdbDebuggingState] over a [MutableStateFlow].
 */
@OptIn(ExperimentalCoroutinesApi::class)
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36], application = Application::class)
class TcpAdbGateServiceTest {

    private class FakeAdbDebuggingState(initial: Boolean) : AdbDebuggingState {
        val value = MutableStateFlow(initial)
        override val enabled: Flow<Boolean> get() = value
        override fun isEnabled(): Boolean = value.value
    }

    private lateinit var service: XKeyGattService
    private val testScope = TestScope(StandardTestDispatcher())
    private val realScope = CoroutineScope(SupervisorJob() + Dispatchers.Default)

    @Before
    fun setUp() {
        service = Robolectric.buildService(XKeyGattService::class.java).get()
        field("requestHandler").set(service, mockk<RequestHandler>(relaxed = true))
        mockkConstructor(TcpHsmServer::class)
        every { anyConstructed<TcpHsmServer>().start(any(), any()) } just Runs
        every { anyConstructed<TcpHsmServer>().stop() } just Runs
        every { anyConstructed<TcpHsmServer>().state } returns MutableStateFlow(TcpHsmState.Stopped)
        every { anyConstructed<TcpHsmServer>().connectedDesktop(any()) } returns null
    }

    @After
    fun tearDown() {
        realScope.cancel()
        testScope.cancel()
        releaseMocks()
    }

    // --- Fixtures -----------------------------------------------------------

    private fun field(name: String) =
        XKeyGattService::class.java.getDeclaredField(name).apply { isAccessible = true }

    private fun server(): Any? = field("tcpHsmServer").get(service)

    private fun router(): Any? = field("tcpMessageRouter").get(service)

    private fun directStart() {
        XKeyGattService::class.java.getDeclaredMethod("startTcpHsmServer")
            .apply { isAccessible = true }
            .invoke(service)
    }

    private fun adb(initial: Boolean) =
        FakeAdbDebuggingState(initial).also { service.adbDebuggingState = it }

    private fun settings(tcpOn: Boolean) =
        MutableStateFlow(UsbHsmSettingsData(tcpHsmEnabled = tcpOn))

    private fun starts(count: Int) =
        verify(exactly = count) { anyConstructed<TcpHsmServer>().start(any(), any()) }

    private fun stops(count: Int) =
        verify(exactly = count) { anyConstructed<TcpHsmServer>().stop() }

    private fun assertStopped() {
        assertNull("no TCP server", server())
        assertNull("no TCP router", router())
    }

    private fun settle() = testScope.advanceUntilIdle()

    // --- The watcher ---------------------------------------------------------

    @Test
    fun `setting on and USB debugging off starts nothing`() {
        val adb = adb(false)
        service.observeTcpTransport(settings(true), adb.enabled, testScope)
        settle()

        assertStopped()
        starts(0)
    }

    @Test
    fun `USB debugging turned on starts the server`() {
        val adb = adb(false)
        service.observeTcpTransport(settings(true), adb.enabled, testScope)
        settle()

        adb.value.value = true
        settle()

        assertNotNull(server())
        assertNotNull(router())
        starts(1)
    }

    @Test
    fun `USB debugging turned off stops a running server`() {
        val adb = adb(true)
        service.observeTcpTransport(settings(true), adb.enabled, testScope)
        settle()
        assertNotNull(server())

        adb.value.value = false
        settle()

        assertStopped()
        starts(1)
        stops(1)
    }

    @Test
    fun `USB debugging turned back on restarts the server`() {
        val adb = adb(true)
        service.observeTcpTransport(settings(true), adb.enabled, testScope)
        settle()
        adb.value.value = false
        settle()

        adb.value.value = true
        settle()

        assertNotNull(server())
        starts(2)
        stops(1)
    }

    @Test
    fun `setting off with USB debugging on starts nothing`() {
        val adb = adb(true)
        service.observeTcpTransport(settings(false), adb.enabled, testScope)
        settle()

        assertStopped()
        starts(0)
    }

    @Test
    fun `setting turned off stops the server`() {
        val adb = adb(true)
        val settings = settings(true)
        service.observeTcpTransport(settings, adb.enabled, testScope)
        settle()
        assertNotNull(server())

        settings.value = UsbHsmSettingsData(tcpHsmEnabled = false)
        settle()

        assertStopped()
        stops(1)
    }

    @Test
    fun `repeated equal states do not restart the server`() {
        val adb = adb(true)
        val settings = settings(true)
        service.observeTcpTransport(settings, adb.enabled, testScope)
        settle()

        settings.value = UsbHsmSettingsData(tcpHsmEnabled = true, nativeUsbEnabled = true)
        settle()
        settings.value = UsbHsmSettingsData(tcpHsmEnabled = true)
        settle()

        assertNotNull(server())
        starts(1)
        stops(0)
    }

    @Test
    fun `cancelling the watcher stops a running server`() {
        val adb = adb(true)
        val watcher = service.observeTcpTransport(settings(true), adb.enabled, testScope)
        settle()
        assertNotNull(server())

        watcher.cancel()
        settle()

        assertStopped()
        stops(1)
    }

    // --- The start gate ------------------------------------------------------

    @Test
    fun `a direct start with USB debugging off opens nothing`() {
        adb(false)

        directStart()

        assertStopped()
        starts(0)
    }

    @Test
    fun `a direct start reads the system setting when no state was set`() {
        // Robolectric has no ADB_ENABLED value: off, so the start fails closed.
        assertNull(service.adbDebuggingState)

        directStart()

        assertStopped()
        starts(0)
    }

    // --- Serialization -------------------------------------------------------

    /**
     * Holds [TcpHsmServer.start] until [release]: the window in which the
     * server is open but not yet published in `tcpHsmServer`.
     */
    private fun holdStart(entered: CountDownLatch, release: CountDownLatch) {
        every { anyConstructed<TcpHsmServer>().start(any(), any()) } answers {
            entered.countDown()
            assertTrue("hang guard", release.await(10, TimeUnit.SECONDS))
        }
    }

    @Test
    fun `a stop that lands during a start stops the server once the start ends`() {
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1)
        holdStart(entered, release)
        val adb = adb(true)
        val watcher = service.observeTcpTransport(settings(true), adb.enabled, realScope)
        assertTrue("start reached", entered.await(10, TimeUnit.SECONDS))

        // Undispatched: this thread runs the stop until it has to wait, so it
        // has landed (finished, or queued on the lock) before the start ends.
        val stopper = realScope.launch(Dispatchers.IO, start = CoroutineStart.UNDISPATCHED) {
            service.applyTcpTransport(false)
        }
        release.countDown()
        runBlocking { withTimeout(10_000) { stopper.join() } }

        assertStopped()
        starts(1)
        stops(1)
        verifyOrder {
            anyConstructed<TcpHsmServer>().start(any(), any())
            anyConstructed<TcpHsmServer>().stop()
        }
        runBlocking { withTimeout(10_000) { watcher.cancelAndJoinQuietly() } }
        stops(1)
    }

    @Test
    fun `cancelling the watcher and USB debugging off during a start stop the server once`() {
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1)
        holdStart(entered, release)
        val adb = adb(true)
        val watcher = service.observeTcpTransport(settings(true), adb.enabled, realScope)
        assertTrue("start reached", entered.await(10, TimeUnit.SECONDS))

        val canceller = Thread {
            watcher.cancel()
            adb.value.value = false
        }
        canceller.start()
        canceller.join(10_000)
        release.countDown()
        runBlocking { withTimeout(10_000) { watcher.join() } }

        assertStopped()
        starts(1)
        stops(1)
        verifyOrder {
            anyConstructed<TcpHsmServer>().start(any(), any())
            anyConstructed<TcpHsmServer>().stop()
        }
    }

    private suspend fun kotlinx.coroutines.Job.cancelAndJoinQuietly() {
        cancel()
        join()
    }

    // --- No bypass -----------------------------------------------------------

    @Test
    fun `only applyTcpTransport starts or stops the TCP server`() {
        val source = File(
            "src/main/kotlin/com/automatethethings/xkey/ble/XKeyGattService.kt"
        ).readText()
        val calls = Regex("""\b(start|stop)TcpHsmServer\(\)""").findAll(source)
            .filterNot { source.lineStartingAt(it.range.first).trimStart().startsWith("private fun ") }
            .map { source.lineStartingAt(it.range.first).trim() }
            .toList()

        assertEquals(
            listOf("if (wanted) startTcpHsmServer() else stopTcpHsmServer()",
                "if (wanted) startTcpHsmServer() else stopTcpHsmServer()"),
            calls
        )
    }

    private fun String.lineStartingAt(index: Int): String {
        val start = lastIndexOf('\n', index) + 1
        val end = indexOf('\n', index).let { if (it < 0) length else it }
        return substring(start, end)
    }
}
