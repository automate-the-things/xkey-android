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

import android.app.KeyguardManager
import android.app.NotificationManager
import android.content.Context
import android.os.Looper
import android.util.Log
import com.automatethethings.xkey.ble.NoiseSession
import com.automatethethings.xkey.ble.NoiseTestKeyStore
import com.automatethethings.xkey.crypto.KeystoreManager
import com.automatethethings.xkey.protocol.ErrorCodes
import com.automatethethings.xkey.protocol.MethodNames
import com.automatethethings.xkey.protocol.Request
import com.automatethethings.xkey.protocol.RequestHandler
import com.automatethethings.xkey.protocol.Response
import com.automatethethings.xkey.protocol.TransportMethods
import com.automatethethings.xkey.remote.BidirectionalMessageRouter
import com.automatethethings.xkey.remote.sendOnBoundSession
import com.automatethethings.xkey.settings.InMemorySharedPreferences
import com.automatethethings.xkey.settings.PairedDeviceRepository
import com.automatethethings.xkey.storage.XKeyDatabase
import com.automatethethings.xkey.testing.ReleaseMocks
import io.mockk.every
import io.mockk.mockk
import io.mockk.mockkObject
import io.mockk.mockkStatic
import java.io.ByteArrayOutputStream
import java.io.FilterInputStream
import java.io.InputStream
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.net.SocketException
import java.util.UUID
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.asCoroutineDispatcher
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.setMain
import kotlinx.coroutines.withTimeout
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test

/**
 * A request's handler asks the desktop something over a stream transport and
 * gets the answer before it replies. The desktop's frames are taken in order
 * while the request runs: an answer settles the phone's own request at once,
 * a further request waits its turn, and the end of the connection cancels
 * what runs. The session is driven through its streams only.
 */
@OptIn(ExperimentalCoroutinesApi::class)
class StreamReplyInRequestTest {

    @get:Rule
    val releaseMocks = ReleaseMocks()

    private lateinit var context: Context
    private lateinit var repo: PairedDeviceRepository
    private lateinit var router: BidirectionalMessageRouter
    private lateinit var pairing: StreamPairingSession
    private lateinit var mainThread: ExecutorService
    private lateinit var listener: ServerSocket
    private val methods = AskingMethods()
    private val connections = ServedConnections()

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
        mockkStatic(Looper::class)
        every { Looper.getMainLooper() } returns mockk(relaxed = true)
        mockkObject(XKeyDatabase.Companion)
        every { XKeyDatabase.getInstance(any()) } returns mockk(relaxed = true)
        mainThread = Executors.newSingleThreadExecutor()
        Dispatchers.setMain(mainThread.asCoroutineDispatcher())

        context = mockk(relaxed = true)
        every { context.getSystemService(Context.KEYGUARD_SERVICE) } returns
            mockk<KeyguardManager>(relaxed = true)
        every { context.getSystemService(NotificationManager::class.java) } returns
            mockk<NotificationManager>(relaxed = true)
        repo = PairedDeviceRepository(InMemorySharedPreferences())
        val handler = RequestHandler(
            context = context,
            keystoreManager = mockk<KeystoreManager>(relaxed = true),
            biometricLauncher = mockk(relaxed = true),
            sessionAuthManager = null,
        )
        router = BidirectionalMessageRouter(handler)
        pairing = StreamPairingSession(
            requestHandler = handler,
            messageRouter = router,
            pairingCallback = null,
            pairedDeviceRepository = repo,
            transportLabel = "TEST",
            transportMethods = listOf(methods),
        )
        connections.track(pairing)
        listener = ServerSocket(0, 1, InetAddress.getLoopbackAddress())
    }

    @After
    fun tearDown() {
        connections.end()
        listener.close()
        Dispatchers.resetMain()
        mainThread.shutdownNow()
    }

    @Test
    fun aReplyThatArrivesWhileARequestRunsSettlesThePhonesOwnRequest() = runBlocking<Unit> {
        val peer = connect()
        peer.sendAsk(id = 1)
        assertQuestion(FIRST_QUESTION, peer.desktop.readEncrypted())

        peer.send(result(FIRST_QUESTION, value = 7))

        assertAnswered(id = 1, values = listOf(7), reply = peer.desktop.readEncrypted())
    }

    /** What the desktop reads next is the request's own reply: the stray one is answered with nothing. */
    @Test
    fun aReplyToNoRequestIsDroppedAndTheRunningRequestGoesOn() = runBlocking<Unit> {
        val peer = connect()
        peer.sendAsk(id = 1)
        assertQuestion(FIRST_QUESTION, peer.desktop.readEncrypted())

        peer.send(result(id = 999, value = 6))
        peer.send(result(FIRST_QUESTION, value = 7))

        assertAnswered(id = 1, values = listOf(7), reply = peer.desktop.readEncrypted())
    }

    /**
     * The second request is sent ahead of the answer the first one waits for.
     * Frames are taken in order, so it has been read when the first handler
     * gets its answer; it has not started by then.
     */
    @Test
    fun aSecondRequestWaitsUntilTheFirstIsAnswered() = runBlocking<Unit> {
        val peer = connect()
        peer.sendAsk(id = 1)
        assertQuestion(FIRST_QUESTION, peer.desktop.readEncrypted())

        peer.sendPlain(id = 2)
        peer.send(result(FIRST_QUESTION, value = 7))

        assertAnswered(id = 1, values = listOf(7), reply = peer.desktop.readEncrypted())
        assertEquals("started when the first had its answer", listOf(1L), methods.startedAtAnswer.await())
        assertAnswered(id = 2, values = emptyList(), reply = peer.desktop.readEncrypted())
        assertEquals(listOf(1L, 2L), methods.started.toList())
    }

    @Test
    fun aPeerThatLeavesWhileARequestWaitsCancelsIt() = runBlocking<Unit> {
        val peer = connect()
        peer.sendAsk(id = 1)
        assertQuestion(FIRST_QUESTION, peer.desktop.readEncrypted())

        peer.sendPlain(id = 2)
        peer.desktop.endOutput()

        assertRunningRequestCancelledAndNothingWritten(peer)
    }

    @Test
    fun aFrameThatDoesNotDecryptWhileARequestRunsEndsTheConnection() = runBlocking<Unit> {
        val peer = connect()
        peer.sendAsk(id = 1)
        assertQuestion(FIRST_QUESTION, peer.desktop.readEncrypted())

        peer.sendPlain(id = 2)
        val frame = peer.desktop.noise.encrypt(request(id = 3, method = PLAIN))
        frame[frame.lastIndex] = (frame.last().toInt() xor 1).toByte()
        peer.desktop.send(frame)

        assertRunningRequestCancelledAndNothingWritten(peer)
    }

    /**
     * The session decrypts the requests that wait, and still counts them: one
     * more than the buffer holds, behind the request that runs, is too many.
     */
    @Test
    fun moreFramesThanTheBufferAheadOfARequestEndTheConnection() = runBlocking<Unit> {
        val peer = connect()
        peer.sendAsk(id = 1)
        assertQuestion(FIRST_QUESTION, peer.desktop.readEncrypted())

        var sent = 0
        try {
            repeat(FRAME_BUFFER + 1) {
                peer.sendPlain(id = 2L + sent)
                sent++
            }
        } catch (e: SocketException) {
            // The phone closes on the last of them; a failure before it is not that.
            if (sent < FRAME_BUFFER) throw e
        }

        assertRunningRequestCancelledAndNothingWritten(peer)
    }

    /** The waiting requests and the answer behind them fill the buffer and no more. */
    @Test
    fun anAnswerThatFillsTheBufferBehindWaitingRequestsIsStillDelivered() = runBlocking<Unit> {
        val peer = connect()
        peer.sendAsk(id = 1)
        assertQuestion(FIRST_QUESTION, peer.desktop.readEncrypted())

        val waiting = (2L..FRAME_BUFFER).toList()
        waiting.forEach { peer.sendPlain(it) }
        peer.send(result(FIRST_QUESTION, value = 7))

        assertAnswered(id = 1, values = listOf(7), reply = peer.desktop.readEncrypted())
        waiting.forEach { assertAnswered(it, values = emptyList(), reply = peer.desktop.readEncrypted()) }
        assertEquals(listOf(1L) + waiting, methods.started.toList())
    }

    /** An answer leaves the count when it is routed, so a long exchange does not reach the limit. */
    @Test
    fun theAnswersToTheManyQuestionsOfOneRequestDoNotAddUp() = runBlocking<Unit> {
        val questions = FRAME_BUFFER + 4
        val peer = connect()
        peer.sendAsk(id = 1, questions = questions)

        repeat(questions) { i ->
            assertQuestion(FIRST_QUESTION + i, peer.desktop.readEncrypted())
            peer.send(result(FIRST_QUESTION + i, value = i))
        }

        assertAnswered(id = 1, values = (0 until questions).toList(), reply = peer.desktop.readEncrypted())
    }

    /**
     * A pairing.confirm that does not confirm the peer is answered, and the
     * request behind it is not: the reply was the connection's last. The main
     * thread is held until the phone has read both.
     */
    @Test
    fun aRequestThatWaitsBehindTheLastReplyIsNotRun() = runBlocking<Unit> {
        val peer = connect(paired = false)
        val main = holdMainThread()
        val confirm = JSONObject().put("deviceName", "desktop").put("publicKeyHex", "00".repeat(32))
        peer.send(request(id = 1, method = MethodNames.PAIRING_CONFIRM, params = confirm))
        peer.sendPlain(id = 2)
        peer.awaitSentFramesRead()
        main.countDown()

        val reply = peer.desktop.readEncrypted()
        assertEquals(1L, reply.getLong("id"))
        assertEquals(ErrorCodes.PAIRING_REJECTED, reply.getJSONObject("error").getInt("code"))
        peer.assertServeEndedQuietly()
        assertTrue(methods.started.isEmpty())
    }

    /** The first request's handler was cancelled, no other request started, and no answer was written. */
    private suspend fun assertRunningRequestCancelledAndNothingWritten(peer: Peer) {
        withTimeout(TIMEOUT_MS) { methods.cancelled.await() }
        peer.assertServeEndedQuietly()
        assertEquals(listOf(1L), methods.started.toList())
        assertFalse("the question got no answer", methods.startedAtAnswer.isCompleted)
    }

    private fun assertQuestion(id: Long, frame: JSONObject) {
        assertEquals(QUESTION, frame.optString("method"))
        assertEquals(id, frame.getLong("id"))
    }

    private fun assertAnswered(id: Long, values: List<Int>, reply: JSONObject) {
        assertEquals("the reply to request $id: $reply", id, reply.getLong("id"))
        assertEquals(values.joinToString(), reply.getJSONObject("result").getString("values"))
    }

    /** Parks the main thread, where requests are dispatched, until the latch is released. */
    private fun holdMainThread(): CountDownLatch {
        val gate = CountDownLatch(1)
        mainThread.execute { gate.await() }
        return gate
    }

    /** Connects a desktop over loopback, paired unless told otherwise, and completes the handshake. */
    private suspend fun connect(paired: Boolean = true): Peer {
        val socket = Socket(listener.inetAddress, listener.localPort)
        socket.soTimeout = TIMEOUT_MS.toInt()
        val desktop = DesktopPeer(socket)
        if (paired) repo.addDevice(desktop.publicKeyHex, "desktop")
        val accepted = connections.track(listener.accept())
        val input = CountedInput(accepted.getInputStream())
        val connected = CompletableDeferred<Unit>()
        val served = CompletableDeferred<Result<Unit>>()
        connections.scope.launch {
            val outcome = runCatching {
                pairing.serve(
                    input = input,
                    output = accepted.getOutputStream(),
                    noiseSession = NoiseSession().also { it.loadStaticKey(context) },
                    connectionId = "test:${UUID.randomUUID()}",
                    isActive = { !accepted.isClosed },
                    onConnected = { connected.complete(Unit) },
                )
            }
            accepted.close()
            served.complete(outcome)
        }
        desktop.handshake()
        withTimeout(TIMEOUT_MS) { connected.await() }
        return Peer(desktop, input, served)
    }

    private class Peer(
        val desktop: DesktopPeer,
        private val input: CountedInput,
        private val served: CompletableDeferred<Result<Unit>>,
    ) {
        /** What the phone will have read once it has read every frame sent here; the handshake is read. */
        private var expectedBytes = input.bytes.value

        fun send(message: ByteArray) {
            val frame = desktop.noise.encrypt(message)
            expectedBytes += ByteArrayOutputStream().also { StreamMessageFraming.writeMessage(it, frame) }.size()
            desktop.send(frame)
        }

        /** A request whose handler asks this desktop [questions] questions before it replies. */
        fun sendAsk(id: Long, questions: Int = 1) =
            send(request(id, ASK, JSONObject().put("questions", questions)))

        /** A request whose handler replies at once. */
        fun sendPlain(id: Long) = send(request(id, PLAIN))

        suspend fun awaitSentFramesRead() {
            withTimeout(TIMEOUT_MS) { input.bytes.first { it >= expectedBytes } }
        }

        /** Serve returned and nothing more was written. */
        suspend fun assertServeEndedQuietly() {
            val outcome = withTimeout(TIMEOUT_MS) { served.await() }
            assertTrue("serve must return: $outcome", outcome.isSuccess)
            desktop.assertClosedByPhone()
        }
    }

    /** The phone's end of the stream, counting the bytes read. */
    private class CountedInput(input: InputStream) : FilterInputStream(input) {
        val bytes = MutableStateFlow(0L)

        override fun read(): Int = super.read().also { if (it >= 0) bytes.update { n -> n + 1 } }

        override fun read(b: ByteArray, off: Int, len: Int): Int =
            super.read(b, off, len).also { if (it > 0) bytes.update { n -> n + it } }
    }

    /**
     * Serves [ASK], which asks the desktop on the pending-request path the
     * phone's own clients use and replies with the answers, and [PLAIN],
     * which replies at once.
     */
    private inner class AskingMethods : TransportMethods {
        /** The ids of the requests that started, in order. */
        val started = CopyOnWriteArrayList<Long>()

        /** [started] when an [ASK] request had its last answer. */
        val startedAtAnswer = CompletableDeferred<List<Long>>()

        /** Completes when an [ASK] request is cancelled while it waits for an answer. */
        val cancelled = CompletableDeferred<Unit>()

        override fun handles(method: String): Boolean = method == ASK || method == PLAIN

        override suspend fun handle(request: Request): Response {
            val params = request.params!!
            started += params.getLong("n")
            val values = if (request.method == ASK) askAll(params.getInt("questions")) else emptyList()
            return Response.success(request.id, JSONObject().put("values", values.joinToString()))
        }

        private suspend fun askAll(questions: Int): List<Int> = try {
            List(questions) { ask(FIRST_QUESTION + it) }.also { startedAtAnswer.complete(started.toList()) }
        } catch (e: CancellationException) {
            cancelled.complete(Unit)
            throw e
        }

        private suspend fun ask(id: Long): Int {
            val answer = CompletableDeferred<Response>()
            router.registerPendingResponse(id, answer)
            pairing.sendOnBoundSession(request(id, QUESTION))
            return answer.await().result!!.getInt("value")
        }
    }

    private companion object {
        const val TIMEOUT_MS = 10_000L
        const val ASK = "test.ask"
        const val PLAIN = "test.plain"
        const val QUESTION = "remote.test.question"
        const val FIRST_QUESTION = 901L

        /** The frames a desktop may send ahead of the request being answered. */
        const val FRAME_BUFFER = 16

        /** A request that carries its own id as the parameter `n`. */
        fun request(id: Long, method: String, params: JSONObject = JSONObject()): ByteArray = JSONObject()
            .put("jsonrpc", "2.0")
            .put("id", id)
            .put("method", method)
            .put("params", params.put("n", id))
            .toString()
            .toByteArray()

        fun result(id: Long, value: Int): ByteArray = JSONObject()
            .put("jsonrpc", "2.0")
            .put("id", id)
            .put("result", JSONObject().put("value", value))
            .toString()
            .toByteArray()
    }
}
