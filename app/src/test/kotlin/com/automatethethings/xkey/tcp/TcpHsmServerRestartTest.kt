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

package com.automatethethings.xkey.tcp

import android.content.Context
import com.automatethethings.xkey.ble.NoiseTestKeyStore
import com.automatethethings.xkey.testing.ReleaseMocks
import io.mockk.mockk
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.job
import kotlinx.coroutines.joinAll
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner

/**
 * [TcpHsmServer] over several runs: a start that failed says so and can be
 * repeated, every run gives its port back, and a run that ends late leaves the
 * run that followed it alone.
 */
@RunWith(RobolectricTestRunner::class)
class TcpHsmServerRestartTest {

    @get:Rule
    val releaseMocks = ReleaseMocks()

    private val context = mockk<Context>(relaxed = true)
    private val loopback = InetAddress.getLoopbackAddress()
    private val watcher = CoroutineScope(Dispatchers.Unconfined)

    /** Every state the server published after the first, as seen without a dispatch. */
    private val published = CopyOnWriteArrayList<TcpHsmState>()

    /** Lets the held old run go; released in tearDown too, so no failure leaves it waiting. */
    private val release = CountDownLatch(1)

    private lateinit var server: TcpHsmServer

    @Before
    fun setUp() {
        NoiseTestKeyStore.install()
        server = TcpHsmServer(requestHandler = mockk(relaxed = true))
        watcher.launch { server.state.collect { published += it } }
    }

    @After
    fun tearDown() {
        release.countDown()
        server.stopAndAwaitStopped()
        watcher.cancel()
    }

    @Test
    fun `a failed bind stays an error until the port is free and the server is started again`() {
        val holder = ServerSocket(0, 1, loopback)
        val port = holder.localPort
        holder.use {
            server.start(context, port)
            awaitEnd(loops())
            assertTrue("a failed bind is an error: ${server.state.value}", server.state.value is TcpHsmState.Error)
        }

        server.start(context, port)

        awaitState(TcpHsmState.Listening(port))
        assertAccepts(port)
    }

    @Test
    fun `a stop clears the error of a failed bind`() {
        ServerSocket(0, 1, loopback).use {
            server.start(context, it.localPort)
            awaitEnd(loops())
            assertTrue("a failed bind is an error: ${server.state.value}", server.state.value is TcpHsmState.Error)

            server.stop()

            assertEquals(TcpHsmState.Stopped, server.state.value)
        }
    }

    @Test
    fun `a stop between bind and publication gives the port back`() {
        val port = freePort()
        val bound = CountDownLatch(1)
        server.afterBindForTest = { hold(bound) }
        server.start(context, port)
        assertTrue("the server bound its port", bound.await(TIMEOUT_MS, TimeUnit.MILLISECONDS))
        val old = loops()

        server.stop()
        release.countDown()
        awaitEnd(old)

        ServerSocket(port, 1, loopback).close()
        assertEquals(TcpHsmState.Stopped, server.state.value)
        assertTrue("never listened: $published", published.none { it is TcpHsmState.Listening })
    }

    @Test
    fun `a start right after a stop during startup gets the same port`() {
        val port = freePort()
        val bound = CountDownLatch(1)
        server.afterBindForTest = { hold(bound) }
        server.start(context, port)
        assertTrue("the server bound its port", bound.await(TIMEOUT_MS, TimeUnit.MILLISECONDS))

        // The old run is still held when the new one binds.
        server.stop()
        server.afterBindForTest = null
        server.start(context, port)

        awaitState(TcpHsmState.Listening(port))
        assertAccepts(port)
    }

    @Test
    fun `an old run that was starting ends without touching the newer run`() {
        val bound = CountDownLatch(1)
        server.afterBindForTest = { hold(bound) }
        server.start(context, freePort())
        assertTrue("the old run bound its port", bound.await(TIMEOUT_MS, TimeUnit.MILLISECONDS))
        val old = loops()
        server.stop()
        server.afterBindForTest = null

        assertNewRunSurvives(old)
    }

    @Test
    fun `an old run that was serving ends without touching the newer run`() {
        val serving = CountDownLatch(1)
        server.outputStreamForTest = { hold(serving); it }
        val oldPort = freePort()
        server.start(context, oldPort)
        awaitState(TcpHsmState.Listening(oldPort))
        Socket(loopback, oldPort).use {
            assertTrue("the old run serves", serving.await(TIMEOUT_MS, TimeUnit.MILLISECONDS))
            val old = loops()
            server.stop()
            server.outputStreamForTest = null

            assertNewRunSurvives(old)
        }
    }

    @Test
    fun `a second start while running changes nothing`() {
        val port = freePort()
        val other = freePort()
        server.start(context, port)
        awaitState(TcpHsmState.Listening(port))

        server.start(context, other)

        assertEquals(TcpHsmState.Listening(port), server.state.value)
        assertEquals("one run", 1, loops().size)
        ServerSocket(other, 1, loopback).close()
    }

    /** Starts a new run, lets the [old] one end, and expects nothing of the new one changed. */
    private fun assertNewRunSurvives(old: List<Job>) {
        val port = freePort()
        server.start(context, port)
        awaitState(TcpHsmState.Listening(port))
        published.clear()

        release.countDown()
        awaitEnd(old)

        assertEquals("the old run published nothing", emptyList<TcpHsmState>(), published.toList())
        assertEquals(TcpHsmState.Listening(port), server.state.value)
        // The new run still owns its socket: a stop closes it, which ends its
        // loop. The port is free once the thread in accept() has let go of it.
        val new = loops()
        server.stop()
        awaitEnd(new)
        ServerSocket(port, 1, loopback).close()
    }

    /**
     * Signals [reached] and blocks the server's thread until [release], well
     * past every wait of a test, so no test passes because a hold ran out.
     */
    private fun hold(reached: CountDownLatch) {
        reached.countDown()
        release.await(3 * TIMEOUT_MS, TimeUnit.MILLISECONDS)
    }

    /** The accept loops of the current run, read before a stop clears it. */
    private fun loops(): List<Job> {
        val scope = TcpHsmServer::class.java.getDeclaredField("serverScope")
            .apply { isAccessible = true }.get(server) as CoroutineScope
        return scope.coroutineContext.job.children.toList()
    }

    private fun awaitEnd(loops: List<Job>) = runBlocking { withTimeout(TIMEOUT_MS) { loops.joinAll() } }

    private fun awaitState(expected: TcpHsmState) {
        runBlocking { withTimeout(TIMEOUT_MS) { server.state.first { it == expected } } }
    }

    /** The server's loop takes a connection on [port]. */
    private fun assertAccepts(port: Int) {
        Socket(loopback, port).use { awaitState(TcpHsmState.Handshaking) }
    }

    private fun freePort(): Int = ServerSocket(0, 1, loopback).use { it.localPort }

    private companion object {
        const val TIMEOUT_MS = 10_000L
    }
}
