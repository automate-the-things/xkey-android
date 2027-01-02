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

import com.automatethethings.xkey.ble.NoiseTestKeyStore
import android.content.Context
import android.util.Log
import com.automatethethings.xkey.protocol.RequestHandler
import com.automatethethings.xkey.settings.InMemorySharedPreferences
import com.automatethethings.xkey.settings.PairedDeviceRepository
import com.automatethethings.xkey.ble.NoiseInitiatorSession
import com.automatethethings.xkey.transport.DesktopPeer
import com.automatethethings.xkey.transport.StreamMessageFraming
import io.mockk.clearMocks
import io.mockk.coEvery
import io.mockk.every
import io.mockk.mockk
import io.mockk.mockkStatic
import com.automatethethings.xkey.testing.releaseMocks
import io.mockk.verify
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.net.SocketTimeoutException
import java.security.SecureRandom
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean
import kotlin.concurrent.thread
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.asCoroutineDispatcher
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.setMain
import kotlinx.coroutines.withTimeout
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Before
import org.junit.Test

/**
 * The handshake deadline: a peer that connects and does not finish the
 * identity exchange and the Noise XX handshake in time is cut, so the accept
 * loop serves the next desktop. The deadline is shortened through the
 * server's seam; the encrypted session that follows a handshake has none.
 */
@OptIn(ExperimentalCoroutinesApi::class)
class TcpHsmServerHandshakeTimeoutTest {

    private companion object {
        const val TIMEOUT_MS = 10_000L

        /** The test's handshake deadline for a peer that is meant to be cut. */
        const val DEADLINE_MS = 500L

        /**
         * The deadline for a desktop that is meant to pair. Long, so how
         * loaded the runner is never decides whether its handshake fits.
         */
        const val PAIRING_DEADLINE_MS = TIMEOUT_MS

        /** The deadline in the idle test, whose handshake must finish inside it. */
        const val IDLE_DEADLINE_MS = 2_000L
    }

    private lateinit var repo: PairedDeviceRepository
    private lateinit var requestHandler: RequestHandler
    private lateinit var server: TcpHsmServer
    private lateinit var mainThread: ExecutorService
    private var port = 0

    @Before
    fun setUp() {
        NoiseTestKeyStore.install()
        mockkStatic(Log::class)
        every { Log.v(any(), any<String>()) } returns 0
        every { Log.d(any(), any<String>()) } returns 0
        every { Log.i(any(), any<String>()) } returns 0
        every { Log.w(any(), any<String>()) } returns 0
        every { Log.e(any(), any<String>()) } returns 0
        every { Log.d(any(), any<String>(), any()) } returns 0
        every { Log.i(any(), any<String>(), any()) } returns 0
        every { Log.w(any(), any<String>(), any()) } returns 0
        every { Log.e(any(), any<String>(), any()) } returns 0
        mainThread = Executors.newSingleThreadExecutor()
        Dispatchers.setMain(mainThread.asCoroutineDispatcher())

        repo = PairedDeviceRepository(InMemorySharedPreferences())
        requestHandler = mockk(relaxed = true)
        coEvery { requestHandler.handleRawRequest(any<ByteArray>()) } answers {
            val id = JSONObject(String(firstArg<ByteArray>())).optLong("id")
            """{"jsonrpc":"2.0","id":$id,"result":{"ok":true}}""".toByteArray()
        }
        server = TcpHsmServer(requestHandler = requestHandler, pairedDeviceRepository = repo)
        port = ServerSocket(0, 1, InetAddress.getLoopbackAddress()).use { it.localPort }
        server.start(mockk<Context>(relaxed = true), port)
        runBlocking {
            withTimeout(TIMEOUT_MS) { server.state.first { it is TcpHsmState.Listening } }
            warmUp()
        }
        // Read as each connection is accepted, when no test deadline is queued.
        server.handshakeTimeoutMs = DEADLINE_MS
    }

    /**
     * Serves one desktop end to end under the default deadline. The
     * first connection in a JVM is cold: the phone's static-key load, which
     * comes before `serve` starts the deadline, took over a second on two
     * CPUs, and the desktop's key setup and both sides' first handshake run
     * inside the deadline. A cold first test was cut late, or cut a desktop
     * that was meant to pair. Each test times warm connections instead.
     */
    private suspend fun warmUp() {
        val desktop = DesktopPeer(Socket(InetAddress.getLoopbackAddress(), port))
        repo.addDevice(desktop.publicKeyHex, "warm-up")
        desktop.handshake()
        assertTrue(desktop.request("system.ping").getJSONObject("result").getBoolean("ok"))
        server.closeAndAwaitListening(desktop)
        clearMocks(requestHandler, answers = false)
    }

    @After
    fun tearDown() {
        server.stopAndAwaitStopped()
        Dispatchers.resetMain()
        mainThread.shutdownNow()
        releaseMocks()
    }

    /**
     * The #64 regression: a peer that sends the identity exchange and half of
     * msg1, then goes quiet, is closed at the deadline, and the desktop
     * queued behind it pairs.
     */
    @Test
    fun aPeerThatGoesQuietMidHandshakeIsCutAndTheNextDesktopPairs() = runBlocking {
        // Each connection's deadline, fixed before it connects: the next
        // desktop waits in the backlog and can be accepted the moment the
        // silent peer is cut.
        queueDeadlines(DEADLINE_MS, PAIRING_DEADLINE_MS)
        // Everything the silent peer sends, built before it connects: its
        // identity frame, then a frame header promising 48 bytes of msg1 and
        // one of them. It goes out in one write as the socket connects, so
        // none of the peer's own steps has to fit inside the deadline.
        val identityKey = NoiseInitiatorSession(ByteArray(32).also { SecureRandom().nextBytes(it) })
            .getLocalStaticPublicKey()
        val quietBytes = ByteArrayOutputStream().apply {
            StreamMessageFraming.writeMessage(this, byteArrayOf(0x01) + identityKey)
            write(byteArrayOf(0x00, 0x30, 0x01))
        }.toByteArray()
        // Read before the connect, as the server starts the deadline only
        // after it accepts: read after it, a test thread preempted between
        // the connect and this read sees the cut early.
        val started = System.nanoTime()
        val silentSocket = Socket(InetAddress.getLoopbackAddress(), port)
        silentSocket.getOutputStream().apply { write(quietBytes); flush() }

        // Connected now, so it waits in the backlog behind the silent peer.
        val next = DesktopPeer(Socket(InetAddress.getLoopbackAddress(), port))
        repo.addDevice(next.publicKeyHex, "desktop")

        // The phone acks the identity, unless its deadline ran out first.
        silentSocket.soTimeout = TIMEOUT_MS.toInt()
        val ack = try {
            StreamMessageFraming.readMessage(silentSocket.getInputStream())
        } catch (e: IOException) {
            null
        }
        if (ack != null) assertArrayEquals("identity ack", byteArrayOf(0x00), ack)
        assertClosedByThePhone(silentSocket)
        val elapsedMs = (System.nanoTime() - started) / 1_000_000
        assertTrue("cut after ${elapsedMs} ms, before the deadline", elapsedMs >= DEADLINE_MS)
        // The cut connection never reached the encrypted session.
        verify(exactly = 0) { requestHandler.setConnectedDevicePublicKeyHex(any(), any()) }

        next.handshake()
        withTimeout(TIMEOUT_MS) { server.state.first { it is TcpHsmState.Connected } }
        assertTrue(next.request("system.ping").getJSONObject("result").getBoolean("ok"))
        assertTrue("a queued deadline was not taken", server.handshakeDeadlinesForTest.isEmpty())
        silentSocket.close()
        server.closeAndAwaitListening(next)
    }

    /**
     * A peer that drips the identity frame one byte at a time, each well
     * inside the deadline, is still cut when the deadline for the whole
     * handshake runs out, before its last byte. The drip outlasts
     * [TIMEOUT_MS], so a phone that waited for the whole frame fails the test
     * however loaded the runner is.
     */
    @Test
    fun aPeerThatDripsBytesIsCutAtTheWholeHandshakeDeadline() = runBlocking {
        val gapMs = 300L
        // The identity frame: a 2-byte length (33) and [0x01 | 32-byte key].
        val frame = byteArrayOf(0x00, 0x21, 0x01) + ByteArray(32) { 0x11 }
        assertTrue("the drip must outlast the test timeout", frame.size * gapMs > TIMEOUT_MS)
        val dripped = AtomicBoolean(false)
        // The dripper's deadline, then the next desktop's, before either connects.
        queueDeadlines(DEADLINE_MS, PAIRING_DEADLINE_MS)
        val started = System.nanoTime()
        val socket = Socket(InetAddress.getLoopbackAddress(), port)
        val dripper = thread(name = "drip") {
            try {
                for (b in frame) {
                    socket.getOutputStream().apply { write(b.toInt()); flush() }
                    Thread.sleep(gapMs)
                }
                dripped.set(true)
            } catch (e: IOException) {
                // The phone closed the connection under the drip.
            } catch (e: InterruptedException) {
                // The test is over.
            }
        }

        assertClosedByThePhone(socket)
        val elapsedMs = (System.nanoTime() - started) / 1_000_000
        assertTrue("cut after ${elapsedMs} ms, before the deadline", elapsedMs >= DEADLINE_MS)
        assertFalse("the phone waited for the whole dripped frame", dripped.get())
        dripper.interrupt()
        dripper.join()
        socket.close()

        val next = DesktopPeer(Socket(InetAddress.getLoopbackAddress(), port))
        repo.addDevice(next.publicKeyHex, "desktop")
        next.handshake()
        assertTrue(next.request("system.ping").getJSONObject("result").getBoolean("ok"))
        assertTrue("a queued deadline was not taken", server.handshakeDeadlinesForTest.isEmpty())
        server.closeAndAwaitListening(next)
    }

    /**
     * Once the handshake completes the deadline is gone: a quiet paired
     * desktop stays connected until twice the deadline has passed since it
     * connected.
     */
    @Test
    fun aCompletedHandshakeThatThenIdlesStaysOpen() = runBlocking {
        server.handshakeTimeoutMs = IDLE_DEADLINE_MS
        val started = System.nanoTime()
        val desktop = DesktopPeer(Socket(InetAddress.getLoopbackAddress(), port))
        repo.addDevice(desktop.publicKeyHex, "desktop")
        desktop.handshake()
        withTimeout(TIMEOUT_MS) { server.state.first { it is TcpHsmState.Connected } }

        val elapsedMs = (System.nanoTime() - started) / 1_000_000
        delay((IDLE_DEADLINE_MS * 2 - elapsedMs).coerceAtLeast(0))

        assertTrue(server.state.value is TcpHsmState.Connected)
        assertTrue(desktop.request("system.ping").getJSONObject("result").getBoolean("ok"))
        server.closeAndAwaitListening(desktop)
    }

    /**
     * Queues one handshake deadline per connection, taken in order as each is
     * accepted. Called before the first of them connects, so the accept loop
     * cannot take a connection before its deadline is set.
     */
    private fun queueDeadlines(vararg deadlinesMs: Long) {
        server.handshakeDeadlinesForTest.addAll(deadlinesMs.toList())
    }

    /**
     * The phone closes [socket]: a read ends without a byte. The wait has
     * no bound tied to the deadline, only [TIMEOUT_MS], so a slow runner
     * cannot fail it; the callers check the deadline's lower bound.
     */
    private fun assertClosedByThePhone(socket: Socket) {
        socket.soTimeout = TIMEOUT_MS.toInt()
        try {
            val read = socket.getInputStream().read()
            if (read != -1) fail("expected the transport to close, got a byte")
        } catch (e: SocketTimeoutException) {
            fail("the phone did not close the transport within $TIMEOUT_MS ms")
        } catch (e: IOException) {
            // A reset: the phone closed it.
        } finally {
            socket.soTimeout = 0
        }
    }
}
