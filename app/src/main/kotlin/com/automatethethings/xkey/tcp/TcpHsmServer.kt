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

import android.content.Context
import android.util.Log
import com.automatethethings.xkey.ble.EnrollmentRequester
import com.automatethethings.xkey.ble.NoiseSession
import com.automatethethings.xkey.protocol.AttestationHelper
import com.automatethethings.xkey.protocol.RequestHandler
import com.automatethethings.xkey.remote.BidirectionalMessageRouter
import com.automatethethings.xkey.remote.ConnectedDesktop
import com.automatethethings.xkey.transport.StreamPairingSession
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import java.io.IOException
import java.io.OutputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.UUID
import java.util.concurrent.ConcurrentLinkedQueue

/**
 * TCP pairing server for ADB-forwarded (and emulator) connections.
 *
 * The phone listens on loopback `:8444`; the desktop reaches it via
 * `adb forward tcp:8444 tcp:8444` and connects to its own `localhost:8444`
 * (matching go-xkms `xkey/pkg/pairing` `DefaultTCPAddress = "localhost:8444"`).
 * The pairing protocol — identity exchange, Noise XX handshake, encrypted
 * JSON-RPC loop — is handled by the shared [StreamPairingSession], identical to the USB
 * transport; only the byte streams differ (a [Socket] instead of a USB
 * accessory file descriptor).
 *
 * Binding to the loopback address keeps the listener reachable only via ADB
 * forwarding (or a local emulator), not the LAN. One connection is served at a
 * time, which matches a single paired desktop.
 *
 * @param requestHandler The shared request handler for processing JSON-RPC requests.
 * @param messageRouter Optional bidirectional message router for remote.* requests.
 * @param pairingCallback Optional callback for pairing confirmation UI.
 * @param pairedDeviceRepository Optional repository for paired device management.
 * @param checkDesktop Checks a desktop at an operation that needs it, as
 *   [StreamPairingSession] describes; null refuses such an operation.
 */
class TcpHsmServer(
    requestHandler: RequestHandler,
    messageRouter: BidirectionalMessageRouter? = null,
    pairingCallback: com.automatethethings.xkey.ble.PairingConfirmationCallback? = null,
    pairedDeviceRepository: com.automatethethings.xkey.settings.PairedDeviceRepository? = null,
    checkDesktop: (suspend (String, EnrollmentRequester) -> AttestationHelper.AttestationResult)? = null,
) {
    companion object {
        private const val TAG = "TcpHsmServer"

        /** Default listening port (matches go-xkms pairing.DefaultTCPAddress). */
        const val DEFAULT_PORT = 8444
    }

    private val pairingSession = StreamPairingSession(
        requestHandler = requestHandler,
        messageRouter = messageRouter,
        pairingCallback = pairingCallback,
        pairedDeviceRepository = pairedDeviceRepository,
        transportLabel = "TCP",
        checkDesktop = checkDesktop,
    )

    /** Test seam: the pairing session's handshake deadline. */
    internal var handshakeTimeoutMs: Long
        get() = pairingSession.handshakeTimeoutMs
        set(value) {
            pairingSession.handshakeTimeoutMs = value
        }

    /**
     * Test seam: handshake deadlines, one taken by each connection when it is
     * accepted, in order; a connection that finds the queue empty gets
     * [handshakeTimeoutMs]. A test queues each connection's deadline before
     * that connection exists, so no accept can race the setting.
     */
    internal val handshakeDeadlinesForTest = ConcurrentLinkedQueue<Long>()

    /** Test seam: the pairing session's confirm deadline for an unapproved peer. */
    internal var confirmTimeoutMs: Long
        get() = pairingSession.confirmTimeoutMs
        set(value) {
            pairingSession.confirmTimeoutMs = value
        }

    /** Test seam: runs when a send starts, before it waits on the send lock. */
    internal var beforeSendLockForTest: (suspend () -> Unit)?
        get() = pairingSession.beforeSendLockForTest
        set(value) {
            pairingSession.beforeSendLockForTest = value
        }

    /** Test seam: wraps each accepted connection's output stream. */
    @Volatile internal var outputStreamForTest: ((OutputStream) -> OutputStream)? = null

    /** Test seam: runs after a run bound its port, before it publishes that it listens. */
    @Volatile internal var afterBindForTest: (() -> Unit)? = null

    private val _state = MutableStateFlow<TcpHsmState>(TcpHsmState.Stopped)

    /** Observable state of the TCP server. */
    val state: StateFlow<TcpHsmState> = _state.asStateFlow()

    /**
     * The peer this connection's session confirmed, or null while none is
     * established and confirmed. It ends with the session, unlike the request
     * handler's peer, which every transport shares.
     */
    fun confirmedPeerKeyHex(): String? = pairingSession.confirmedPeerKeyHex()

    /**
     * What one [start] owns: its scope and its sockets. Its loop always closes
     * its own server socket, so a run that ends late can neither leave a port
     * taken nor touch the run that followed it.
     */
    private class Run {
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

        // The fields below are read and written under runLock.
        var serverSocket: ServerSocket? = null
        var activeSocket: Socket? = null

        /** The loop is over; the next [start] may take its place. */
        var ended = false
    }

    /** Guards [currentRun], its sockets and every write of [_state]. */
    private val runLock = Any()

    /** The run of the last [start], until a [stop]. */
    private var currentRun: Run? = null

    /** The scope of [currentRun]. */
    private var serverScope: CoroutineScope? = null

    /**
     * Runs [block] if [run] is still the current one, and returns whether it
     * did. A [stop] or a newer [start] cannot come in between.
     */
    private inline fun publish(run: Run, block: () -> Unit): Boolean = synchronized(runLock) {
        (currentRun === run).also { if (it) block() }
    }

    /**
     * Starts listening on loopback [port]. No-op while a run is starting or
     * listening; a run that ended in [TcpHsmState.Error] is replaced.
     *
     * @param context Android context for per-connection Noise key loading.
     */
    fun start(context: Context, port: Int = DEFAULT_PORT) {
        val run = synchronized(runLock) {
            if (currentRun?.ended == false) {
                Log.w(TAG, "TCP server already started")
                return
            }
            serverScope?.cancel()
            Run().also {
                currentRun = it
                serverScope = it.scope
                _state.value = TcpHsmState.Stopped
            }
        }
        run.scope.launch { acceptLoop(run, context, port) }
    }

    /**
     * Stops the server, closing the listener and any active connection.
     */
    fun stop() {
        Log.i(TAG, "Stopping TCP server")
        synchronized(runLock) {
            closeQuietly(currentRun?.activeSocket)
            closeQuietly(currentRun?.serverSocket)
            currentRun = null
            serverScope?.cancel()
            serverScope = null
            _state.value = TcpHsmState.Stopped
        }
    }

    /**
     * One run from bind to end. A run that fails while it is the current one
     * leaves [TcpHsmState.Error] until the next [start] or [stop].
     */
    private suspend fun acceptLoop(run: Run, context: Context, port: Int) {
        try {
            ServerSocket().use { server -> listen(run, server, context, port) }
        } catch (e: Exception) {
            val failed = publish(run) {
                run.ended = true
                _state.value = TcpHsmState.Error(e.message ?: "accept failed")
            }
            // accept() also throws when stop() closes the server socket.
            if (failed) Log.e(TAG, "TCP accept loop error", e) else Log.i(TAG, "TCP accept loop ended by a stop")
        } finally {
            publish(run) {
                if (!run.ended) {
                    run.ended = true
                    _state.value = TcpHsmState.Stopped
                }
            }
        }
    }

    /** Binds [server] and serves its connections until [run] is no longer the current one. */
    private suspend fun listen(run: Run, server: ServerSocket, context: Context, port: Int) {
        // Setting the option creates the socket, so a close from here on, also
        // one during bind(), really ends it.
        server.reuseAddress = true
        if (!publish(run) { run.serverSocket = server }) return
        server.bind(InetSocketAddress(InetAddress.getLoopbackAddress(), port))
        afterBindForTest?.invoke()
        if (!publish(run) { _state.value = TcpHsmState.Listening(port) }) return
        Log.i(TAG, "TCP server listening on loopback:$port")

        while (true) {
            val socket = server.accept()
            if (!publish(run) { run.activeSocket = socket }) {
                closeQuietly(socket)
                return
            }
            handleConnection(run, context, socket)
            publish(run) { run.activeSocket = null }
        }
    }

    /**
     * Serves a single accepted connection for its lifetime, then returns so the
     * accept loop can take the next one.
     */
    private suspend fun handleConnection(run: Run, context: Context, socket: Socket) {
        val remote = socket.remoteSocketAddress?.toString() ?: "unknown"
        val handshakeDeadlineMs = handshakeDeadlinesForTest.poll() ?: handshakeTimeoutMs
        try {
            socket.tcpNoDelay = true
            publish(run) { _state.value = TcpHsmState.Handshaking }

            val noiseSession = NoiseSession()
            noiseSession.loadStaticKey(context)

            pairingSession.serve(
                input = socket.getInputStream(),
                output = socket.getOutputStream().let { outputStreamForTest?.invoke(it) ?: it },
                noiseSession = noiseSession,
                // Each accepted socket is its own connection with its own approval.
                connectionId = "tcp:${UUID.randomUUID()}",
                handshakeDeadlineMs = handshakeDeadlineMs,
                isActive = { run.scope.isActive && !socket.isClosed },
                onConnected = { publish(run) { _state.value = TcpHsmState.Connected(remote) } },
            )
        } catch (e: Exception) {
            Log.e(TAG, "TCP connection error from $remote", e)
        } finally {
            closeQuietly(socket)
            Log.i(TAG, "TCP connection closed: $remote")
            publish(run) { _state.value = TcpHsmState.Listening(socket.localPort) }
        }
    }

    /**
     * The desktop on this server for outbound `remote.*` clients, or null
     * unless a session is [TcpHsmState.Connected].
     */
    fun connectedDesktop(router: BidirectionalMessageRouter?): ConnectedDesktop? =
        ConnectedDesktop.ifEstablished(
            state.value is TcpHsmState.Connected,
            pairingSession.boundSender(),
            router
        )

    private fun closeQuietly(closeable: java.io.Closeable?) {
        try {
            closeable?.close()
        } catch (e: IOException) {
            Log.w(TAG, "Error closing ${closeable?.javaClass?.simpleName}", e)
        }
    }
}

/**
 * Represents the state of the TCP HSM server.
 */
sealed class TcpHsmState {
    /** Server is not running. */
    data object Stopped : TcpHsmState()

    /** Server is listening for connections on [port]. */
    data class Listening(val port: Int) : TcpHsmState()

    /** A client connected and is performing the Noise XX handshake. */
    data object Handshaking : TcpHsmState()

    /** A client is connected and the encrypted session is established. */
    data class Connected(val remote: String) : TcpHsmState()

    /** An error occurred. */
    data class Error(val message: String) : TcpHsmState()
}
