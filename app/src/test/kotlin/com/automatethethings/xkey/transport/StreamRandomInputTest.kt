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

package com.automatethethings.xkey.transport

import android.content.Context
import android.util.Log
import com.automatethethings.xkey.ble.NoiseInitiatorSession
import com.automatethethings.xkey.ble.NoiseSession
import com.automatethethings.xkey.ble.NoiseTestKeyStore
import com.automatethethings.xkey.protocol.RequestHandler
import com.automatethethings.xkey.settings.InMemorySharedPreferences
import com.automatethethings.xkey.settings.PairedDeviceRepository
import com.automatethethings.xkey.testing.releaseMocks
import io.mockk.coEvery
import io.mockk.every
import io.mockk.mockk
import io.mockk.mockkStatic
import java.io.IOException
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.Random
import java.util.UUID
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicInteger
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineExceptionHandler
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.asCoroutineDispatcher
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.setMain
import kotlinx.coroutines.withTimeout
import org.json.JSONObject
import org.junit.After
import org.junit.AfterClass
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.BeforeClass
import org.junit.Test

/**
 * [StreamPairingSession.serve] against random frames, over a loopback socket
 * with [DesktopPeer]: in place of the identity message, of the first and of
 * the third handshake message, and after a finished handshake. None reaches
 * the request handler, the session ends with nothing worse than an exception,
 * and the next paired desktop is served. The frames come from a fixed seed.
 */
@OptIn(ExperimentalCoroutinesApi::class)
class StreamRandomInputTest {

    private companion object {
        const val SEED = 7004L
        const val CASES = 10
        const val MAX_FRAME_BYTES = 4096

        /** How long a wait may take before the test fails. */
        const val WAIT_MS = 30_000L

        /** Longer than any wait here, so no session ends because its handshake deadline passed. */
        const val HANDSHAKE_DEADLINE_MS = 600_000L

        const val IDENTITY_BYTES = 33
        const val MSG1_BYTES = 32
        const val MSG3_BYTES = 64

        /** Once for the class: installing the static mocks takes longer than the cases of a test. */
        @BeforeClass
        @JvmStatic
        fun installMocks() {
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
        }

        @AfterClass
        @JvmStatic
        fun removeMocks() {
            releaseMocks()
        }
    }

    private val random = Random(SEED)
    private val handled = AtomicInteger()
    private val uncaught = CopyOnWriteArrayList<Throwable>()
    private val connections = ServedConnections()
    private lateinit var context: Context
    private lateinit var repo: PairedDeviceRepository
    private lateinit var pairing: StreamPairingSession
    private lateinit var mainThread: ExecutorService
    private lateinit var listener: ServerSocket

    /** The static key of the one paired desktop. */
    private val desktopKey = randomBytes(32)

    @Before
    fun setUp() {
        mainThread = Executors.newSingleThreadExecutor()
        Dispatchers.setMain(mainThread.asCoroutineDispatcher())

        context = mockk(relaxed = true)
        repo = PairedDeviceRepository(InMemorySharedPreferences())
        val requestHandler = mockk<RequestHandler>(relaxed = true)
        coEvery { requestHandler.handleRawRequest(any<ByteArray>()) } coAnswers {
            handled.incrementAndGet()
            val id = JSONObject(String(firstArg<ByteArray>())).optLong("id")
            """{"jsonrpc":"2.0","id":$id,"result":{"ok":true}}""".toByteArray()
        }
        pairing = StreamPairingSession(
            requestHandler = requestHandler,
            messageRouter = null,
            pairingCallback = null,
            pairedDeviceRepository = repo,
            transportLabel = "TEST",
        )
        connections.track(pairing)
        pairing.handshakeTimeoutMs = HANDSHAKE_DEADLINE_MS
        listener = ServerSocket(0, 4, InetAddress.getLoopbackAddress())
    }

    @After
    fun tearDown() {
        connections.end()
        listener.close()
        Dispatchers.resetMain()
        mainThread.shutdownNow()
    }

    @Test
    fun aRandomFrameInPlaceOfTheIdentityMessageEndsTheSession() = eachCase { case ->
        val frame = randomFrame(case, IDENTITY_BYTES)
        // A frame of the identity's size also gets its version byte, so that it is read as one.
        if (frame.size == IDENTITY_BYTES) frame[0] = 0x01
        refusedInHandshake(case, frame) { }
    }

    @Test
    fun aRandomFrameInPlaceOfTheFirstHandshakeMessageEndsTheSession() = eachCase { case ->
        refusedInHandshake(case, randomFrame(case, MSG1_BYTES)) { it.exchangeIdentity() }
    }

    @Test
    fun aRandomFrameInPlaceOfTheThirdHandshakeMessageEndsTheSession() = eachCase { case ->
        refusedInHandshake(case, randomFrame(case, MSG3_BYTES)) {
            it.exchangeIdentity()
            it.sendMsg1AndReadMsg2()
        }
    }

    /**
     * The first random frame ends the connection: in every second case a valid
     * request follows the random frames, and does not reach the handler.
     */
    @Test
    fun randomFramesAfterTheHandshakeEndTheSession() = eachCase { case ->
        val frames = List(1 + random.nextInt(3)) { randomFrame(case, MSG3_BYTES) }
        describing(case, frames) {
            newDesktop().use { desktop ->
                val phone = serve()
                desktop.handshake()
                withTimeout(WAIT_MS) { phone.connected.await() }
                assertEquals(desktop.publicKeyHex, pairing.confirmedPeerKeyHex())

                unlessClosed {
                    frames.forEach(desktop::send)
                    if (case % 2 == 0) desktop.send(desktop.noise.encrypt(request(id = 9)))
                }
                // A request that arrives with the end of the output may be dropped for that alone,
                // so the phone must close the connection first.
                if (case % 2 == 0) desktop.assertClosedByPhone(WAIT_MS.toInt())
                unlessClosed { desktop.endOutput() }
                phone.awaitServeEnded()
            }
            assertNothingRan()
            assertNextDesktopIsServed()
        }
    }

    // ---------------------------------------------------------------------
    // Helpers
    // ---------------------------------------------------------------------

    private fun eachCase(block: suspend (Int) -> Unit) = runBlocking {
        repo.addDevice(newDesktopKeyHex(), "desktop")
        repeat(CASES) { block(it) }
    }

    /** Sends [frame] after [before], ends the output, and expects the session to end unconnected. */
    private suspend fun refusedInHandshake(case: Int, frame: ByteArray, before: (DesktopPeer) -> Unit) =
        describing(case, listOf(frame)) {
            newDesktop().use { desktop ->
                val phone = serve()
                before(desktop)
                desktop.send(frame)
                unlessClosed { desktop.endOutput() }
                phone.awaitServeEnded()
                assertFalse("the handshake did not finish", phone.connected.isCompleted)
            }
            assertNothingRan()
            assertNextDesktopIsServed()
        }

    /** Runs [block]; its failure names the seed, the case and the random frames. */
    private suspend fun describing(case: Int, frames: List<ByteArray>, block: suspend () -> Unit) {
        try {
            block()
        } catch (t: Throwable) {
            throw AssertionError("seed $SEED, case $case, frames ${frames.map(::hex)}: $t", t)
        }
    }

    private fun assertNothingRan() {
        assertEquals("requests handled", 0, handled.get())
        assertEquals("throwables that left the serve loop", emptyList<Throwable>(), uncaught.toList())
    }

    private suspend fun assertNextDesktopIsServed() {
        newDesktop().use { desktop ->
            val phone = serve()
            desktop.handshake()
            withTimeout(WAIT_MS) { phone.connected.await() }
            val reply = desktop.request("local.getCapabilities", id = 11)
            assertTrue(reply.getJSONObject("result").getBoolean("ok"))
            desktop.endOutput()
            phone.awaitServeEnded()
        }
        assertEquals("the next desktop's request ran", 1, handled.getAndSet(0))
        assertEquals("throwables that left the serve loop", emptyList<Throwable>(), uncaught.toList())
    }

    /** The phone may close the connection before the desktop has finished sending. */
    private fun unlessClosed(block: () -> Unit) {
        try {
            block()
        } catch (e: IOException) {
            // Closed by the phone; the caller waits for its serve loop to end.
        }
    }

    private fun request(id: Long): ByteArray =
        JSONObject().put("jsonrpc", "2.0").put("id", id).put("method", "local.getCapabilities").toString().toByteArray()

    /** Every third case has the [expectedSize], so that more than a size check is tested. */
    private fun randomFrame(case: Int, expectedSize: Int): ByteArray =
        randomBytes(if (case % 3 == 0) expectedSize else 1 + random.nextInt(MAX_FRAME_BYTES))

    private fun randomBytes(size: Int): ByteArray = ByteArray(size).also { random.nextBytes(it) }

    private fun hex(bytes: ByteArray): String = bytes.joinToString("") { "%02x".format(it) }

    private fun newDesktop(): DesktopPeer = DesktopPeer(Socket(listener.inetAddress, listener.localPort), desktopKey)

    private fun newDesktopKeyHex(): String =
        hex(NoiseInitiatorSession(desktopKey).getLocalStaticPublicKey())

    private class Phone(val connected: CompletableDeferred<Unit>, private val served: CompletableDeferred<Unit>) {
        /** Waits for the serve loop to end, by a return or by an exception it caught. */
        suspend fun awaitServeEnded() = withTimeout(WAIT_MS) { served.await() }
    }

    /**
     * Accepts the next connection and runs the phone's side of it. Like the
     * transports' own loops it catches an [Exception] only: anything else
     * reaches the scope's handler and is kept in [uncaught].
     */
    private suspend fun serve(): Phone {
        val accepted = connections.track(listener.accept())
        val noise = NoiseSession().also { it.loadStaticKey(context) }
        val connected = CompletableDeferred<Unit>()
        val served = CompletableDeferred<Unit>()
        val handler = CoroutineExceptionHandler { _, e ->
            uncaught += e
            served.complete(Unit)
        }
        connections.scope.launch(handler) {
            try {
                pairing.serve(
                    input = accepted.getInputStream(),
                    output = accepted.getOutputStream(),
                    noiseSession = noise,
                    connectionId = "test:${UUID.randomUUID()}",
                    isActive = { !accepted.isClosed },
                    onConnected = { connected.complete(Unit) },
                )
            } catch (e: Exception) {
                // The session refused the peer.
            } finally {
                accepted.close()
            }
            served.complete(Unit)
        }
        return Phone(connected, served)
    }
}
