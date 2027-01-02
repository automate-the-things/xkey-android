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

import android.util.Log
import com.automatethethings.xkey.protocol.Request
import com.automatethethings.xkey.protocol.Response
import com.automatethethings.xkey.protocol.TransportMethods
import com.automatethethings.xkey.testing.ReleaseMocks
import io.mockk.every
import io.mockk.mockkStatic
import java.util.concurrent.CountDownLatch
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.asCoroutineDispatcher
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.setMain
import kotlinx.coroutines.withTimeout
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test

/**
 * [ServedConnections.end] returns only once the requests of a tracked session
 * are over. A cancelled request's handler unwinds on its own thread, after
 * `serve` has returned, and then goes back to `Dispatchers.Main`: a test that
 * has reset Main by then leaks an exception into whichever `runTest` is next.
 */
@OptIn(ExperimentalCoroutinesApi::class)
class ServedConnectionsTest {

    @get:Rule
    val releaseMocks = ReleaseMocks()

    private lateinit var mainThread: ExecutorService
    private lateinit var harness: StreamSessionHarness
    private val handler = SlowToUnwind()

    @Before
    fun setUp() {
        mockkStatic(Log::class)
        every { Log.v(any(), any<String>()) } returns 0
        every { Log.d(any(), any<String>()) } returns 0
        every { Log.i(any(), any<String>()) } returns 0
        every { Log.w(any(), any<String>()) } returns 0
        every { Log.e(any(), any<String>()) } returns 0
        every { Log.w(any(), any<String>(), any()) } returns 0
        every { Log.e(any(), any<String>(), any()) } returns 0
        mainThread = Executors.newSingleThreadExecutor()
        Dispatchers.setMain(mainThread.asCoroutineDispatcher())
        harness = StreamSessionHarness(transportMethods = listOf(handler))
    }

    @After
    fun tearDown() {
        handler.release.countDown()
        harness.close()
        Dispatchers.resetMain()
        mainThread.shutdownNow()
    }

    @Test
    fun endWaitsForTheHandlerOfACancelledRequest() = runBlocking<Unit> {
        val desktop = harness.connectPaired()
        val request = JSONObject().put("jsonrpc", "2.0").put("id", 1).put("method", METHOD)
        desktop.send(desktop.noise.encrypt(request.toString().toByteArray()))
        withTimeout(TIMEOUT_MS) { handler.running.await() }
        // A frame that does not decrypt ends the connection at once, without waiting for the request.
        desktop.send(ByteArray(64))
        withTimeout(TIMEOUT_MS) { handler.cancelled.await() }
        desktop.assertClosedByPhone()

        // The connection is over and the handler is not: end() may not return.
        val error = assertThrows(AssertionError::class.java) {
            ServedConnections(timeoutMs = 200).apply { track(harness.pairing) }.end()
        }
        assertTrue("$error", error.message!!.startsWith("StreamPairingSession.requestScope still runs"))

        handler.release.countDown()
        ServedConnections().apply { track(harness.pairing) }.end()
        assertTrue("end() returned before the handler had finished", handler.finished)
    }

    /** Waits until it is cancelled, and then takes until [release] to finish. */
    private class SlowToUnwind : TransportMethods {
        val running = CompletableDeferred<Unit>()
        val cancelled = CompletableDeferred<Unit>()
        val release = CountDownLatch(1)

        @Volatile
        var finished = false

        override fun handles(method: String): Boolean = method == METHOD

        override suspend fun handle(request: Request): Response {
            running.complete(Unit)
            try {
                awaitCancellation()
            } finally {
                cancelled.complete(Unit)
                release.await()
                finished = true
            }
        }
    }

    private companion object {
        const val METHOD = "test.held"
        const val TIMEOUT_MS = 10_000L
    }
}
