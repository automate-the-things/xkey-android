// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Copyright (c) 2026 Jeremy Hahn
 * Copyright (c) 2026 Automate The Things, LLC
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
package com.automatethethings.xkey.bootstrap

import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.ServerSocket
import java.net.SocketException
import java.security.KeyStore
import java.security.SecureRandom
import java.security.cert.X509Certificate
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicInteger
import javax.net.ssl.ExtendedSSLSession
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLServerSocket
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory
import javax.net.ssl.TrustManagerFactory

/**
 * A loopback DNS server that answers TLSA queries with canned bytes.
 *
 * `DnsTlsaResolver` only reaches its UDP exchange, truncation retry and TCP
 * framing when something actually answers on the wire, so this binds the *same*
 * ephemeral port for both UDP and TCP -- which is what a real resolver does, and
 * what the truncation fallback needs, since the client derives the TCP endpoint
 * from the same configured `host:port`.
 *
 * [respond] receives the raw query and whether it arrived over TCP; returning
 * null leaves the query unanswered, which is how the timeout path is driven.
 */
internal class DnsStubServer(
    private val respond: (query: ByteArray, overTcp: Boolean) -> ByteArray?
) : AutoCloseable {

    private val loopback: InetAddress = InetAddress.getLoopbackAddress()
    private val udp: DatagramSocket
    private val tcp: ServerSocket

    /** The port both listeners share. */
    val port: Int

    /** `host:port` of both listeners, as an entry for a DNS server has it. */
    val address: String

    init {
        var boundUdp: DatagramSocket? = null
        var boundTcp: ServerSocket? = null
        for (attempt in 1..BIND_ATTEMPTS) {
            val candidate = DatagramSocket(0, loopback)
            try {
                boundTcp = ServerSocket(candidate.localPort, 1, loopback)
                boundUdp = candidate
                break
            } catch (_: SocketException) {
                candidate.close()
            } catch (_: java.io.IOException) {
                candidate.close()
            }
        }
        udp = requireNotNull(boundUdp) { "could not bind UDP and TCP to one loopback port" }
        tcp = requireNotNull(boundTcp)
        port = udp.localPort
        address = "127.0.0.1:$port"

        Thread({ serveUdp() }, "dns-stub-udp").apply { isDaemon = true }.start()
        Thread({ serveTcp() }, "dns-stub-tcp").apply { isDaemon = true }.start()
    }

    private fun serveUdp() {
        val buffer = ByteArray(BUFFER_SIZE)
        while (!udp.isClosed) {
            try {
                val packet = DatagramPacket(buffer, buffer.size)
                udp.receive(packet)
                val reply = respond(buffer.copyOf(packet.length), false) ?: continue
                udp.send(DatagramPacket(reply, reply.size, packet.address, packet.port))
            } catch (_: Exception) {
                return
            }
        }
    }

    private fun serveTcp() {
        while (!tcp.isClosed) {
            try {
                tcp.accept().use { socket ->
                    val input = DataInputStream(socket.getInputStream())
                    val query = ByteArray(input.readUnsignedShort())
                    input.readFully(query)
                    val reply = respond(query, true) ?: return@use
                    val output = DataOutputStream(socket.getOutputStream())
                    output.writeShort(reply.size)
                    output.write(reply)
                    output.flush()
                }
            } catch (_: Exception) {
                return
            }
        }
    }

    override fun close() {
        runCatching { udp.close() }
        runCatching { tcp.close() }
    }

    companion object {
        private const val BIND_ATTEMPTS = 32
        private const val BUFFER_SIZE = 4096

        /** A loopback port with nothing bound to it. */
        fun unusedAddress(): String {
            val socket = DatagramSocket(0, InetAddress.getLoopbackAddress())
            val port = socket.localPort
            socket.close()
            return "127.0.0.1:$port"
        }
    }
}

/**
 * A loopback DNS-over-TLS server that completes a real handshake with [identity]
 * and offers only the TLS [version]. It answers each query with [respond], or not
 * at all where that returns null, and waits [bytePauseMs] before each byte it sends.
 */
internal class DnsTlsStubServer(
    private val identity: TestCertificate,
    private val version: String = "TLSv1.3",
    private val bytePauseMs: Long = 0,
    private val respond: (query: ByteArray) -> ByteArray?
) : AutoCloseable {

    private val server = serverContext().serverSocketFactory
        .createServerSocket(0, BACKLOG, InetAddress.getLoopbackAddress()) as SSLServerSocket

    /** The port on 127.0.0.1; nothing listens on it at any other loopback address. */
    val port: Int = server.localPort

    private val accepted = AtomicInteger()
    private val received = CopyOnWriteArrayList<ByteArray>()
    private val indicated = CopyOnWriteArrayList<String>()

    /** TCP connections accepted, whether or not the handshake completed. */
    val connections: Int get() = accepted.get()

    /** Every query that arrived, in order. */
    val queries: List<ByteArray> get() = received.toList()

    /** The name each query asks about, lowercased and with a dot at the end. */
    val queriedNames: List<String> get() = queries.map(DnsWire::queriedName)

    /** The server names (SNI) of the completed handshakes; a handshake without one adds none. */
    val serverNames: List<String> get() = indicated.toList()

    init {
        server.enabledProtocols = arrayOf(version)
        Thread({ serve() }, "dns-tls-stub").apply { isDaemon = true }.start()
    }

    private fun serve() {
        while (true) {
            val socket = try {
                server.accept() as SSLSocket
            } catch (_: java.io.IOException) {
                return
            }
            accepted.incrementAndGet()
            // A thread for each, so that one the client gave up on delays no other.
            Thread({ runCatching { socket.use(::handle) } }, "dns-tls-stub-connection")
                .apply { isDaemon = true }.start()
        }
    }

    private fun handle(socket: SSLSocket) {
        socket.soTimeout = SOCKET_TIMEOUT_MS
        socket.startHandshake()
        (socket.session as ExtendedSSLSession).requestedServerNames
            .filterIsInstance<SNIHostName>().forEach { indicated.add(it.asciiName) }
        val input = DataInputStream(socket.getInputStream())
        val query = ByteArray(input.readUnsignedShort()).also(input::readFully)
        received.add(query)
        val response = respond(query)
        if (response == null) {
            input.read() // Until the client closes the connection.
            return
        }
        val framed = ByteArrayOutputStream().apply { writeU16(response.size); write(response) }.toByteArray()
        val output = socket.getOutputStream()
        if (bytePauseMs == 0L) {
            output.write(framed)
        } else {
            framed.forEach { byte ->
                Thread.sleep(bytePauseMs)
                output.write(byte.toInt())
                output.flush()
            }
        }
        output.flush()
    }

    private fun serverContext(): SSLContext {
        val password = "stub".toCharArray()
        val store = emptyStore()
        store.setKeyEntry("dns", identity.keyPair.private, password, arrayOf(identity.certificate))
        val keys = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm())
        keys.init(store, password)
        return SSLContext.getInstance("TLS").apply { init(keys.keyManagers, null, SecureRandom()) }
    }

    override fun close() = server.close()

    companion object {
        private const val BACKLOG = 16
        private const val SOCKET_TIMEOUT_MS = 30_000

        private fun emptyStore() = KeyStore.getInstance(KeyStore.getDefaultType()).apply { load(null, null) }

        /**
         * Answers A and AAAA queries from [zone], which maps a host name to address
         * literals. A name that is not in it does not exist (NXDOMAIN).
         */
        fun answering(zone: Map<String, List<String>>): (ByteArray) -> ByteArray? = { query ->
            val name = DnsWire.queriedName(query)
            val type = DnsWire.queriedType(query)
            val addresses = zone[name.removeSuffix(".")]
            if (addresses == null) {
                DnsWire.replyTo(query, emptyList(), flags = DnsWire.FLAGS_OK or DnsWire.RCODE_NAME_ERROR)
            } else {
                val size = if (type == DnsWire.TYPE_A) 4 else 16
                val answers = addresses.map { InetAddress.getByName(it).address }
                    .filter { it.size == size }
                    .map { DnsAnswer(name, type, it) }
                DnsWire.replyTo(query, answers)
            }
        }

        /**
         * Answers each TLSA query with records that hold [records], passing its name to
         * [asked], and the other queries with 127.0.0.1 for [host].
         */
        fun answeringTlsa(
            host: String,
            records: List<ByteArray>,
            flags: Int = DnsWire.FLAGS_OK,
            asked: (name: String) -> Unit = {}
        ): (ByteArray) -> ByteArray? {
            val addresses = answering(mapOf(host to listOf("127.0.0.1")))
            return { query ->
                if (DnsWire.queriedType(query) == DnsWire.TYPE_TLSA) {
                    val name = DnsWire.queriedName(query)
                    asked(name)
                    DnsWire.replyTo(query, records.map { DnsAnswer(name, DnsWire.TYPE_TLSA, it) }, flags = flags)
                } else {
                    addresses(query)
                }
            }
        }

        /** The lookup over TLS at [port] of 127.0.0.1, where a server with [identity], made for [name], must answer. */
        fun lookupAt(port: Int, identity: TestCertificate, name: String): NameLookup = NameLookup.overTls(
            EncryptedDns(
                listOf(DnsTlsServer.parse("127.0.0.1:$port#$name")), { null }, 20_000, trusting(identity.certificate)
            )
        )

        /** A client socket factory that trusts [certificates] and nothing else. */
        fun trusting(vararg certificates: X509Certificate): SSLSocketFactory {
            val store = emptyStore()
            certificates.forEachIndexed { index, certificate ->
                store.setCertificateEntry("anchor-$index", certificate)
            }
            val trust = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm())
            trust.init(store)
            return SSLContext.getInstance("TLS")
                .apply { init(null, trust.trustManagers, SecureRandom()) }.socketFactory
        }
    }
}

/** A resource record to serialize into a synthetic DNS answer section. */
internal class DnsAnswer(
    val owner: String,
    val type: Int,
    val rdata: ByteArray,
    val rrClass: Int = DnsWire.CLASS_IN
)

/**
 * Hand encoders for the slice of RFC 1035 the resolver parses. Responses are
 * built from the real query so the transaction ID and question section echo
 * exactly what was asked, which is what `parseResponse` insists on.
 */
internal object DnsWire {

    const val TYPE_A = 1
    const val TYPE_AAAA = 28
    const val TYPE_TLSA = 52
    const val TYPE_CNAME = 5
    const val TYPE_OPT = 41
    const val CLASS_IN = 1
    const val CLASS_CH = 3

    const val FLAG_QR = 0x8000
    const val FLAG_RD = 0x0100
    const val FLAG_RA = 0x0080
    const val FLAG_TC = 0x0200
    const val FLAG_AD = 0x0020

    /** QR + RD + RA + AD, rcode NOERROR: what a validating resolver returns. */
    const val FLAGS_OK = FLAG_QR or FLAG_RD or FLAG_RA or FLAG_AD

    const val RCODE_SERVER_FAILURE = 2
    const val RCODE_NAME_ERROR = 3

    fun encodeName(name: String): ByteArray {
        val out = ByteArrayOutputStream()
        for (label in name.trimEnd('.').split('.')) {
            val bytes = label.toByteArray(Charsets.US_ASCII)
            out.write(bytes.size)
            out.write(bytes)
        }
        out.write(0)
        return out.toByteArray()
    }

    fun tlsaRdata(usage: Int, selector: Int, matching: Int, association: ByteArray): ByteArray =
        byteArrayOf(usage.toByte(), selector.toByte(), matching.toByte()) + association

    /**
     * An OPT record without options (RFC 6891 Section 6.1.2). [extendedRcode]
     * holds the upper eight bits of the response code.
     */
    fun opt(extendedRcode: Int = 0): ByteArray =
        byteArrayOf(0, 0, TYPE_OPT.toByte(), 0x10, 0, extendedRcode.toByte(), 0, 0, 0, 0, 0)

    /** The (lowercased, dot-terminated) name [query] asks about. */
    fun queriedName(query: ByteArray): String {
        val name = StringBuilder()
        var offset = HEADER_SIZE
        while (query[offset].toInt() != 0) {
            val length = query[offset].toInt() and 0xFF
            name.append(String(query, offset + 1, length, Charsets.US_ASCII).lowercase())
            name.append('.')
            offset += length + 1
        }
        return name.toString()
    }

    /** The record type [query] asks for. */
    fun queriedType(query: ByteArray): Int {
        val question = questionOf(query)
        val high = question[question.size - 4].toInt() and 0xFF
        return (high shl 8) or (question[question.size - 3].toInt() and 0xFF)
    }

    /** What follows the question section of [query]: its additional records. */
    fun additionalOf(query: ByteArray): ByteArray =
        query.copyOfRange(HEADER_SIZE + questionOf(query).size, query.size)

    /** The question section of [query], copied verbatim. */
    fun questionOf(query: ByteArray): ByteArray {
        var offset = HEADER_SIZE
        while (query[offset].toInt() != 0) {
            offset += (query[offset].toInt() and 0xFF) + 1
        }
        return query.copyOfRange(HEADER_SIZE, offset + 1 + 4)
    }

    /**
     * A response to [query] carrying [answers], with [flags] in the header and
     * an optional [answerCount] override so a test can lie about ANCOUNT.
     * [additional] holds whole records, as [opt] makes them.
     */
    fun replyTo(
        query: ByteArray,
        answers: List<DnsAnswer>,
        flags: Int = FLAGS_OK,
        questionCount: Int = 1,
        answerCount: Int = answers.size,
        additional: List<ByteArray> = emptyList()
    ): ByteArray {
        val out = ByteArrayOutputStream()
        out.write(query[0].toInt())
        out.write(query[1].toInt())
        out.writeU16(flags)
        out.writeU16(questionCount)
        out.writeU16(answerCount)
        out.writeU16(0)
        out.writeU16(additional.size)
        out.write(questionOf(query))
        answers.forEach { answer ->
            out.write(encodeName(answer.owner))
            out.writeU16(answer.type)
            out.writeU16(answer.rrClass)
            out.writeU16(0)
            out.writeU16(300)
            out.writeU16(answer.rdata.size)
            out.write(answer.rdata)
        }
        additional.forEach { out.write(it) }
        return out.toByteArray()
    }

    private const val HEADER_SIZE = 12
}

/** Writes [value] as a big-endian 16-bit field, the only integer DNS uses. */
internal fun ByteArrayOutputStream.writeU16(value: Int) {
    write((value shr 8) and 0xFF)
    write(value and 0xFF)
}
