// SPDX-License-Identifier: AGPL-3.0-only
package com.automatethethings.xkey.tlsproof

import java.io.ByteArrayOutputStream
import java.io.Closeable
import java.io.EOFException
import java.nio.ByteBuffer
import javax.net.ssl.SSLEngine
import javax.net.ssl.SSLEngineResult
import javax.net.ssl.SSLEngineResult.HandshakeStatus
import javax.net.ssl.SSLException

/** What carries the TLS bytes between two ends: a socket or Bluetooth LE. */
interface Carrier : Closeable {
    fun send(flight: ByteArray)

    /** The next bytes the peer sent, at least one. Throws EOFException when it sends no more. */
    fun receive(): ByteArray
}

/**
 * One end of a TLS connection on an SSLEngine, whatever carries its bytes: bytes
 * from the peer go into [take], [pump] gives the bytes to send. It counts both.
 */
class EngineEnd(val engine: SSLEngine) {
    val probe = ServerHelloGroupProbe()

    /** The size of every flight sent and received so far. */
    val flightsOut = mutableListOf<Int>()
    val flightsIn = mutableListOf<Int>()

    /** From [start] to the end of this side's handshake, or null when it has not ended. */
    var handshakeNanos: Long? = null
        private set
    val finished get() = handshakeNanos != null

    private var startedAt = 0L
    private var closed = false
    private var fromPeer = ByteArray(0)
    private val plain = ByteArrayOutputStream()

    fun start() {
        startedAt = System.nanoTime()
        engine.beginHandshake()
    }

    fun take(flight: ByteArray) {
        flightsIn += flight.size
        if (engine.useClientMode) probe.feed(flight)
        fromPeer += flight
    }

    /** Runs the engine until it needs bytes from the peer. The bytes to send, empty when there are none. */
    fun pump(): ByteArray {
        val out = ByteArrayOutputStream()
        while (true) {
            val moved = when (engine.handshakeStatus) {
                HandshakeStatus.NEED_TASK -> {
                    generateSequence { engine.delegatedTask }.forEach(Runnable::run)
                    true
                }
                HandshakeStatus.NEED_WRAP -> wrap(ByteBuffer.allocate(0), out)
                else -> unwrap()
            }
            if (!moved) break
        }
        return sent(out)
    }

    /** The bytes that carry [data] to the peer once the handshake has ended. */
    fun write(data: ByteArray): ByteArray {
        val out = ByteArrayOutputStream()
        val left = ByteBuffer.wrap(data)
        while (left.hasRemaining()) {
            val before = left.remaining() to out.size()
            wrap(left, out)
            if (before == left.remaining() to out.size()) throw SSLException("the engine takes no data")
        }
        return sent(out)
    }

    /** The application data received since the last call. */
    fun read(): ByteArray = plain.toByteArray().also { plain.reset() }

    /** The bytes that end the connection, an alert after a failure; empty when the engine has none. */
    fun close(): ByteArray {
        engine.closeOutbound()
        val out = ByteArrayOutputStream()
        repeat(MAX_CLOSING) { if (!engine.isOutboundDone) wrap(ByteBuffer.allocate(0), out) }
        return out.toByteArray()
    }

    fun handshake(carrier: Carrier) {
        start()
        while (true) {
            val out = pump()
            if (out.isNotEmpty()) carrier.send(out)
            if (finished) return
            if (closed) throw SSLException("the peer closed the connection during the handshake")
            take(carrier.receive())
        }
    }

    fun write(data: ByteArray, carrier: Carrier) = carrier.send(write(data))

    /** The next line of application data, without its line feed. */
    fun readLine(carrier: Carrier): String {
        while (true) {
            val text = plain.toString(Charsets.UTF_8.name())
            val end = text.indexOf('\n')
            if (end >= 0) {
                plain.reset()
                plain.write(text.substring(end + 1).toByteArray())
                return text.substring(0, end)
            }
            if (closed) throw EOFException("the peer closed the connection")
            require(plain.size() <= MAX_LINE) { "a line above $MAX_LINE bytes" }
            // What came with the last handshake flight is read before more is awaited.
            if (fromPeer.isEmpty()) take(carrier.receive())
            val before = plain.size()
            val out = pump()
            if (out.isNotEmpty()) carrier.send(out)
            if (plain.size() == before && fromPeer.isNotEmpty() && !closed) take(carrier.receive())
        }
    }

    private fun sent(out: ByteArrayOutputStream): ByteArray {
        val flight = out.toByteArray()
        if (flight.isEmpty()) return flight
        flightsOut += flight.size
        if (!engine.useClientMode) probe.feed(flight)
        return flight
    }

    /** Whether the engine got further. */
    private fun wrap(data: ByteBuffer, out: ByteArrayOutputStream): Boolean {
        val net = ByteBuffer.allocate(engine.session.packetBufferSize + data.remaining())
        val result = engine.wrap(data, net)
        out.write(net.array(), 0, net.position())
        note(result)
        if (result.status == SSLEngineResult.Status.CLOSED) return net.position() > 0
        if (result.status != SSLEngineResult.Status.OK) throw SSLException("wrap: ${result.status}")
        return result.bytesProduced() > 0 || result.bytesConsumed() > 0 || engine.handshakeStatus != HandshakeStatus.NEED_WRAP
    }

    private fun unwrap(): Boolean {
        val before = engine.handshakeStatus
        val net = ByteBuffer.wrap(fromPeer)
        val app = ByteBuffer.allocate(engine.session.applicationBufferSize + MAX_RECORD)
        val result = engine.unwrap(net, app)
        fromPeer = fromPeer.copyOfRange(net.position(), fromPeer.size)
        plain.write(app.array(), 0, app.position())
        note(result)
        return when (result.status) {
            SSLEngineResult.Status.BUFFER_UNDERFLOW -> false
            SSLEngineResult.Status.CLOSED -> {
                closed = true
                false
            }
            SSLEngineResult.Status.OK ->
                result.bytesConsumed() > 0 || result.bytesProduced() > 0 || engine.handshakeStatus != before
            else -> throw SSLException("unwrap: ${result.status}")
        }
    }

    private fun note(result: SSLEngineResult) {
        if (!finished && result.handshakeStatus == HandshakeStatus.FINISHED) {
            handshakeNanos = System.nanoTime() - startedAt
        }
    }

    private companion object {
        const val MAX_RECORD = 16_384
        const val MAX_LINE = 65_536

        /** An alert and a close_notify, and room to spare. */
        const val MAX_CLOSING = 4
    }
}
