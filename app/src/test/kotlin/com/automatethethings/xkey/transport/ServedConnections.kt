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

import java.net.Socket
import java.util.concurrent.CopyOnWriteArrayList
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.job
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.withTimeoutOrNull

/**
 * The phone's side of the connections a test serves, and the scope `serve`
 * runs in. [end] closes every accepted socket, so a `serve` blocked on a read
 * returns, and waits for the scope's coroutines to finish: nothing is
 * mid-serve, still logging, when the test unmocks `Log`. It then waits for
 * what the tracked sessions started themselves, which outlives `serve`.
 */
internal class ServedConnections(private val timeoutMs: Long = 10_000L) {
    val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val accepted = CopyOnWriteArrayList<Socket>()
    private val sessions = CopyOnWriteArrayList<StreamPairingSession>()

    /** Records [socket] so [end] closes it. */
    fun track(socket: Socket): Socket = socket.also { accepted += it }

    /** Records [session] so [end] waits for the coroutines it started. */
    fun track(session: StreamPairingSession): StreamPairingSession = session.also { sessions += it }

    fun end() {
        accepted.forEach { runCatching { it.close() } }
        runBlocking { withTimeout(timeoutMs) { scope.coroutineContext.job.cancelAndJoin() } }
        sessions.forEach { it.endAndAwaitCoroutines(timeoutMs) }
    }
}

/**
 * Cancels the coroutines the session started on scopes of its own and waits
 * for them. A test calls it in tearDown, once nothing is served any more and
 * before it resets `Dispatchers.Main` and unmocks; the session serves nothing
 * afterwards.
 *
 * `serve` cancels the request of a connection that ends but does not wait for
 * it. The request's handler unwinds on its own thread and then goes back to
 * Main. If the test has reset Main by then, that dispatch throws in
 * `Handler.post`, and kotlinx-coroutines-test reports it in whichever
 * `runTest` comes next, as `UncaughtExceptionsBeforeTest`.
 */
internal fun StreamPairingSession.endAndAwaitCoroutines(timeoutMs: Long = 10_000L) {
    for (name in listOf("readScope", "requestScope", "teardownScope")) {
        val job = try {
            StreamPairingSession::class.java.getDeclaredField(name).apply { isAccessible = true }.get(this) as CoroutineScope
        } catch (e: NoSuchFieldException) {
            throw AssertionError("StreamPairingSession.$name is a seam these tests wait on", e)
        }.coroutineContext.job
        runBlocking { withTimeoutOrNull(timeoutMs) { job.cancelAndJoin() } }
            ?: throw AssertionError("StreamPairingSession.$name still runs $timeoutMs ms after its end: ${job.children.toList()}")
    }
}
