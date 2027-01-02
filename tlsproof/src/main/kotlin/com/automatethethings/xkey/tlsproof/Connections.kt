// SPDX-License-Identifier: AGPL-3.0-only
package com.automatethethings.xkey.tlsproof

import java.io.EOFException
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.security.cert.Certificate
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ExecutionException
import java.util.concurrent.FutureTask
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLEngine
import javax.net.ssl.SSLException
import javax.net.ssl.SSLSocket

/** The fields of a run, filled as it goes: a run that fails or hangs keeps what it read before. */
class Findings {
    private val values = ConcurrentHashMap<String, Any>()

    /** A null [value] was not read and leaves the field out. */
    operator fun set(field: String, value: Any?) {
        if (value != null) values[field] = value
    }

    fun snapshot(): Map<String, Any> = HashMap(values)
}

/** Names the end a failure came from, for the error text. */
class EndFailure(end: String, cause: Throwable) : Exception(end, cause)

/** The platform's exporter calls, which the JVM of the unit tests does not have. */
interface ExporterSource {
    /** Whether the platform says it can export from [engine]. */
    fun supports(engine: SSLEngine): Boolean
    fun of(engine: SSLEngine): Exporter
    fun of(socket: SSLSocket): Exporter
}

object Connections {
    private const val PING = "ping"
    private const val PONG = "pong"

    /** Runs [body] on its own thread and gives up on it after [millis]. */
    fun <T> limited(millis: Long, body: () -> T): T {
        val task = FutureTask(body)
        Thread(task, "tlsproof-run").apply { isDaemon = true }.start()
        try {
            return task.get(millis, TimeUnit.MILLISECONDS)
        } catch (e: ExecutionException) {
            throw e.cause ?: e
        } catch (e: TimeoutException) {
            task.cancel(true)
            throw TimeoutException("no end after $millis ms").apply { initCause(e) }
        }
    }

    /** Writes what [end] has seen so far. With [mtu] null its bytes went over a stream, which has no messages. */
    fun note(end: EngineEnd, mtu: Int?, found: Findings) {
        val session = end.engine.session
        found["protocol"] = session.protocol.takeIf { it != "NONE" }
        found["cipher_suite"] = session.cipherSuite.takeIf { "NULL_WITH_NULL" !in it }
        found["group_server_hello"] = end.probe.group?.let(ServerHelloGroupProbe::groupName)
        found["resumed"] = end.probe.resumed
        found["hello_retry"] = end.probe.helloRetry.takeIf { end.probe.resumed != null || it }
        found["connect_to_finished_ms"] = end.handshakeNanos?.let { it / 1e6 }
        found["bytes_out"] = end.flightsOut.sum()
        found["bytes_in"] = end.flightsIn.sum()
        found["flights_out"] = end.flightsOut.toList()
        val fromServer = if (end.engine.useClientMode) end.flightsIn else end.flightsOut
        if (mtu == null) {
            for (field in listOf("mtu", "messages_out", "messages_in")) found[field] = ResultFile.NOT_APPLICABLE
            // A stream gives the peer's flights in pieces of its own.
            found["flights_in"] = ResultFile.NOT_APPLICABLE
            if (end.engine.useClientMode) return
        } else {
            found["mtu"] = mtu
            found["messages_out"] = end.flightsOut.sumOf { FragmentCount.messages(it, mtu) }
            found["messages_in"] = end.flightsIn.sumOf { FragmentCount.messages(it, mtu) }
            found["flights_in"] = end.flightsIn.toList()
        }
        // A HelloRetryRequest is a flight of its own before the one with the ServerHello.
        val first = fromServer.getOrNull(if (end.probe.helloRetry) 1 else 0) ?: return
        found["first_server_flight_bytes"] = first
        found["first_server_flight_messages"] =
            FragmentCount.MTUS.associate { it.toString() to FragmentCount.messages(first, it) }
    }

    /** What the exporter gives before the handshake: "null", "a value" or its error. */
    fun beforeHandshake(exporter: Exporter): String = Exporters.one(exporter, Exporters.CHANNEL, null, 32).let {
        it.error ?: if (it.value == null) "null" else "a value"
    }

    fun exported(
        exporter: Exporter, client: Boolean, cipherSuite: String, own: Identity, peer: Array<Certificate>
    ): List<Exported> {
        val theirs = peer[0].publicKey.encoded
        return Exporters.read(
            exporter, cipherSuite, if (client) own.spki else theirs, if (client) theirs else own.spki
        )
    }

    private fun exported(source: ExporterSource, end: EngineEnd, own: Identity): List<Exported> {
        val session = end.engine.session
        return exported(
            source.of(end.engine), end.engine.useClientMode, session.cipherSuite, own, session.peerCertificates
        )
    }

    /** One end of a run inside this process. [prepare] sets what else its engine needs. */
    class Side(val context: SSLContext, val identity: Identity, val prepare: (SSLEngine) -> Unit = {})

    /**
     * The handshake over [carrier] with an end in another process, then both
     * ends' exporter values compared. The peer sends a [PeerLine]; this end sends
     * its own when [tell] is set and a short answer otherwise.
     */
    fun withPeer(
        end: EngineEnd, carrier: Carrier, mtu: Int?, own: Identity, source: ExporterSource, tell: Boolean,
        found: Findings
    ): List<Exported> {
        found["engine_supported"] = source.supports(end.engine)
        found["exporter_before_handshake"] = beforeHandshake(source.of(end.engine))
        shake(end, carrier, mtu, found)
        val values = exported(source, end, own)
        // Kept when the peer says nothing: the values are then present and not compared.
        found["exporters"] = Exporters.report(values, emptyList())
        if (tell) end.write((PeerLine.write(end.probe.group?.let(ServerHelloGroupProbe::groupName), values) + "\n")
            .toByteArray(), carrier)
        val (group, theirs) = PeerLine.parse(end.readLine(carrier))
        found["group_peer"] = group
        val exporter = source.of(end.engine)
        // A length is part of what is exported, so a value the peer read at another length is read again at that one.
        val same = values.map { mine ->
            val other = theirs.firstOrNull { it.label == mine.label && it.withContext == mine.withContext }
            if (other == null || other.length == mine.length || mine.withContext) mine
            else Exporters.one(exporter, mine.label, null, other.length)
        }
        found["exporters"] = Exporters.report(same, theirs)
        if (!tell) end.write("ok\n".toByteArray(), carrier)
        return values
    }

    /**
     * One connection between two engines in this thread, each flight cut into
     * fragments for [mtu] and joined again. Returns the exporter values of [own].
     */
    fun engineToEngine(
        own: Side, peer: Side, ownIsClient: Boolean, mtu: Int, source: ExporterSource, found: Findings
    ): List<Exported> {
        val mine = EngineEnd(Tls.engine(own.context, ownIsClient))
        val theirs = EngineEnd(Tls.engine(peer.context, !ownIsClient))
        try {
            found["engine_supported"] = source.supports(mine.engine)
            found["exporter_before_handshake"] = beforeHandshake(source.of(mine.engine))
            at(OWN) { own.prepare(mine.engine) }
            at(PEER) { peer.prepare(theirs.engine) }
            at(OWN) { mine.start() }
            at(PEER) { theirs.start() }
            while (!mine.finished || !theirs.finished) {
                val ownMoved = move(OWN, mine, theirs, mtu)
                val moved = move(PEER, theirs, mine, mtu) || ownMoved
                // A server can finish on the client's last flight and have nothing to send.
                if (!moved && !(mine.finished && theirs.finished)) throw SSLException("both ends wait for each other")
            }
        } finally {
            note(mine, mtu, found)
        }
        val values = at(OWN) { exported(source, mine, own.identity) }
        found["exporters"] = Exporters.report(values, at(PEER) { exported(source, theirs, peer.identity) })
        say(PING, mine, theirs)
        say(PONG, theirs, mine)
        return values
    }

    private fun move(name: String, from: EngineEnd, to: EngineEnd, mtu: Int): Boolean {
        val flight = at(name) { from.pump() }
        if (flight.isEmpty()) return false
        val join = FragmentJoin()
        var joined: ByteArray? = null
        for (fragment in FragmentCount.cut(flight, mtu, id = from.flightsOut.size)) joined = join.add(fragment)
        to.take(checkNotNull(joined) { "a flight without a last fragment" })
        return true
    }

    private fun say(text: String, from: EngineEnd, to: EngineEnd) {
        to.take(from.write(text.toByteArray()))
        // What the engine sends of its own accord, such as a key update, reaches the other end too.
        to.pump().let { if (it.isNotEmpty()) from.take(it) }
        val heard = to.read().decodeToString()
        if (heard != text) throw SSLException("sent $text, received $heard")
    }

    /** One connection between an engine and an SSLSocket over a loopback socket. Returns the exporter values of [own]. */
    fun engineToSocket(
        own: Side, peer: Side, ownIsClient: Boolean, timeoutMillis: Int, source: ExporterSource, found: Findings
    ): List<Exported> = ServerSocket(0, 1, InetAddress.getLoopbackAddress()).use { listener ->
        Socket(listener.inetAddress, listener.localPort).use { near ->
            listener.accept().use { far ->
                near.soTimeout = timeoutMillis
                far.soTimeout = timeoutMillis
                val answer = FutureTask { answer(peer, far, !ownIsClient, source) }
                Thread(answer, "tlsproof-peer").apply { isDaemon = true }.start()
                val mine = EngineEnd(Tls.engine(own.context, ownIsClient))
                val values = try {
                    talk(mine, StreamCarrier(near), own.identity, source, found)
                } finally {
                    // Ends the peer's read, so its side of a failure is known too.
                    near.shutdownOutput()
                    found["peer_error"] = runCatching { answer.get(timeoutMillis.toLong(), TimeUnit.MILLISECONDS) }
                        .exceptionOrNull()?.let { ResultFile.errorText((it as? ExecutionException)?.cause ?: it) }
                        ?: "none"
                }
                found["exporters"] = Exporters.report(values, answer.get())
                values
            }
        }
    }

    private fun talk(
        end: EngineEnd, carrier: Carrier, own: Identity, source: ExporterSource, found: Findings
    ): List<Exported> {
        found["engine_supported"] = source.supports(end.engine)
        found["exporter_before_handshake"] = beforeHandshake(source.of(end.engine))
        return at(OWN) {
            shake(end, carrier, null, found)
            val values = exported(source, end, own)
            end.write("$PING\n".toByteArray(), carrier)
            val heard = end.readLine(carrier)
            if (heard != PONG) throw SSLException("sent $PING, received $heard")
            values
        }
    }

    /** The handshake over [carrier], noted in [found] also when it fails; the peer is told of a failure. */
    fun shake(end: EngineEnd, carrier: Carrier, mtu: Int?, found: Findings) {
        try {
            end.handshake(carrier)
        } catch (e: Exception) {
            try {
                val alert = end.close()
                if (alert.isNotEmpty()) carrier.send(alert)
            } catch (second: Exception) {
                e.addSuppressed(second)
            }
            throw e
        } finally {
            note(end, mtu, found)
        }
    }

    private fun answer(side: Side, plain: Socket, client: Boolean, source: ExporterSource): List<Exported> {
        val socket = Tls.socket(side.context, plain, client)
        socket.startHandshake()
        val heard = socket.inputStream.bufferedReader().readLine() ?: throw EOFException("no line from the engine")
        if (heard != PING) throw SSLException("expected $PING, received $heard")
        val session = socket.session
        val values = exported(source.of(socket), client, session.cipherSuite, side.identity, session.peerCertificates)
        socket.outputStream.write("$PONG\n".toByteArray())
        socket.outputStream.flush()
        return values
    }

    private fun <T> at(end: String, body: () -> T): T = try {
        body()
    } catch (e: Exception) {
        throw EndFailure(end, e)
    }

    private const val OWN = "own end"
    private const val PEER = "peer end"
}

/** A connected socket as a [Carrier]. */
class StreamCarrier(private val socket: Socket) : Carrier {
    private val buffer = ByteArray(BUFFER)

    override fun send(flight: ByteArray) = socket.getOutputStream().run {
        write(flight)
        flush()
    }

    override fun receive(): ByteArray {
        val read = socket.getInputStream().read(buffer)
        if (read < 0) throw EOFException("the peer closed the connection")
        return buffer.copyOf(read)
    }

    override fun close() = socket.close()

    private companion object {
        const val BUFFER = 32_768
    }
}
