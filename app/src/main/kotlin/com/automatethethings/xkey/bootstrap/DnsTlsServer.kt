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
import java.io.Closeable
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.IOException
import java.io.InterruptedIOException
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.SocketTimeoutException
import java.util.Timer
import java.util.concurrent.ExecutionException
import java.util.concurrent.FutureTask
import java.util.concurrent.Semaphore
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException
import javax.net.ssl.SNIHostName
import javax.net.ssl.SNIServerName
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory
import kotlin.concurrent.schedule

/**
 * A DNS server: an address and, if given, a port and the name its certificate
 * must carry. It is asked over TLS, and without a name the certificate must then
 * carry the address (RFC 8310 Section 8.1). Where the user chose the lookup in
 * clear text ([NameLookup.plain]), the same server is asked without TLS.
 *
 * The address is always a literal, so that reaching the server needs no lookup.
 */
class DnsTlsServer private constructor(
    private val addressText: String,
    private val addressBytes: ByteArray,
    private val givenPort: Int?,
    val name: String?
) {
    /** The port it is asked on over TLS. */
    val port: Int = givenPort ?: DEFAULT_PORT

    private val plainPort: Int = givenPort ?: PLAIN_PORT

    /** The endpoint; the host string of its address is what the certificate is checked against. */
    internal fun socketAddress(): InetSocketAddress {
        val address = if (name == null) {
            InetAddress.getByAddress(addressBytes)
        } else {
            InetAddress.getByAddress(name, addressBytes)
        }
        return InetSocketAddress(address, port)
    }

    /** The endpoint of a lookup in clear text. */
    internal fun plainSocketAddress(): InetSocketAddress =
        InetSocketAddress(InetAddress.getByAddress(addressBytes), plainPort)

    /** The form [parse] reads: `address[:port][#name]`, without the default port. */
    override fun toString(): String {
        val address = endpointText(port, DEFAULT_PORT)
        return if (name == null) address else "$address#$name"
    }

    /** The server as a lookup in clear text asks it: `address[:port]`, without port 53. */
    internal fun plainText(): String = endpointText(plainPort, PLAIN_PORT)

    private fun endpointText(port: Int, defaultPort: Int): String = when {
        port == defaultPort -> addressText
        ':' in addressText -> "[$addressText]:$port"
        else -> "$addressText:$port"
    }

    companion object {
        /** DNS over TLS (RFC 7858 Section 3.1). */
        const val DEFAULT_PORT = 853

        /** DNS in clear text (RFC 1035 Section 4.2). */
        private const val PLAIN_PORT = 53

        private const val MAX_NAME_LENGTH = 253
        private val IPV4_NUMBER = Regex("0|[1-9][0-9]{0,2}")
        private val IPV6_GROUP = Regex("[0-9a-fA-F]{1,4}")
        private val PORT = Regex("[1-9][0-9]{0,4}")
        private val LABEL = Regex("[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?")

        /**
         * Reads an entry of the form `address[:port][#name]`. The address is an
         * IPv4 or IPv6 literal; IPv6 stands in brackets when a port follows.
         * Throws [IllegalArgumentException] for anything else. The text is never
         * handed to a resolver.
         */
        fun parse(entry: String): DnsTlsServer {
            val endpoint = entry.substringBefore('#')
            val name = if ('#' in entry) entry.substringAfter('#') else null
            require(name == null || isHostName(name)) {
                "a DNS server's name after '#' must be a host name"
            }
            val (address, port) = splitPort(endpoint)
            val bytes = requireNotNull(literalAddress(address)) {
                "a DNS server needs an IPv4 or IPv6 address, for example 192.0.2.1#dns.example"
            }
            return DnsTlsServer(address, bytes, port, name)
        }

        /** The server at [address] that must present a certificate for [name]. */
        internal fun of(address: InetAddress, port: Int, name: String): DnsTlsServer =
            DnsTlsServer(address.hostAddress.orEmpty().substringBefore('%'), address.address, port, name)

        private fun splitPort(endpoint: String): Pair<String, Int?> {
            if (endpoint.startsWith("[")) {
                val address = endpoint.substring(1).substringBefore(']', "")
                require(':' in address) { "only an IPv6 address stands in brackets" }
                val rest = endpoint.substringAfter(']')
                return address to if (rest.isEmpty()) null else port(rest)
            }
            // More than one colon without brackets: an IPv6 address without a port.
            val colon = endpoint.indexOf(':')
            if (colon < 0 || colon != endpoint.lastIndexOf(':')) return endpoint to null
            return endpoint.substring(0, colon) to port(endpoint.substring(colon))
        }

        private fun port(text: String): Int {
            val port = text.removePrefix(":").takeIf { text.startsWith(":") && PORT.matches(it) }?.toInt()
            require(port != null && port <= 65535) { "a DNS server's port must be 1 to 65535" }
            return port
        }

        /** The bytes of an IPv4 or IPv6 literal without a zone, or null if [text] is none. */
        internal fun literalAddress(text: String): ByteArray? =
            if (':' in text) ipv6(text) else ipv4(text)

        private fun ipv4(text: String): ByteArray? {
            val numbers = text.split('.')
            if (numbers.size != 4 || !numbers.all(IPV4_NUMBER::matches)) return null
            val values = numbers.map { it.toInt() }
            return if (values.all { it <= 255 }) ByteArray(4) { values[it].toByte() } else null
        }

        /** RFC 4291 Section 2.2: eight groups, one run of zeros as `::`, an IPv4 address at the end. */
        private fun ipv6(text: String): ByteArray? {
            val halves = text.split("::")
            if (halves.size > 2) return null
            val head = ipv6Groups(halves.first(), mayEndInIpv4 = halves.size == 1) ?: return null
            if (halves.size == 1) return head.takeIf { it.size == 16 }
            val tail = ipv6Groups(halves.last(), mayEndInIpv4 = true) ?: return null
            val zeros = 16 - head.size - tail.size
            return if (zeros >= 2) head + ByteArray(zeros) + tail else null
        }

        private fun ipv6Groups(text: String, mayEndInIpv4: Boolean): ByteArray? {
            val out = ByteArrayOutputStream()
            if (text.isEmpty()) return out.toByteArray()
            val groups = text.split(':')
            groups.forEachIndexed { index, group ->
                if (mayEndInIpv4 && index == groups.lastIndex && '.' in group) {
                    out.write(ipv4(group) ?: return null)
                } else {
                    if (!IPV6_GROUP.matches(group)) return null
                    val value = group.toInt(16)
                    out.write(value shr 8)
                    out.write(value and 0xFF)
                }
            }
            return out.toByteArray()
        }

        /**
         * Whether [text] is an ASCII host name a certificate can carry. A last
         * label of digits only is refused: it would be read as an address.
         */
        internal fun isHostName(text: String): Boolean {
            val labels = text.split('.')
            return text.length <= MAX_NAME_LENGTH &&
                labels.all(LABEL::matches) &&
                !labels.last().all { it in '0'..'9' }
        }
    }
}

/** The moment at which a series of network steps has to be over. */
internal class Deadline private constructor(private val endNanos: Long) {

    /** The time that is left, rounded up to a whole millisecond; 0 once the deadline has passed. */
    fun remainingMs(): Int {
        val nanos = endNanos - System.nanoTime()
        if (nanos <= 0) return 0
        return ((nanos + 999_999) / 1_000_000).coerceAtMost(Int.MAX_VALUE.toLong()).toInt()
    }

    val isPassed: Boolean get() = remainingMs() == 0

    /** One of [parts] equal shares of the time that is left. */
    fun share(parts: Int): Deadline = after(remainingMs().toLong() / parts)

    companion object {
        fun after(limitMs: Long): Deadline =
            Deadline(System.nanoTime() + limitMs.coerceIn(0, MAX_LIMIT_MS) * 1_000_000)

        /** A day; keeps the sum far from an overflow. */
        private const val MAX_LIMIT_MS = 86_400_000L
    }
}

/**
 * Finds the address of a DNS server that is known by its name only, with the
 * platform's resolver. That one takes no time limit and cannot be stopped, so
 * each lookup runs on a daemon thread of its own and is left behind at the
 * deadline. At most [limit] of them run at once, those left behind included.
 *
 * @param resolve the platform's lookup; a test can supply another one.
 */
internal class PlatformLookups(
    limit: Int = MAX_OUTSTANDING,
    private val resolve: (String) -> List<InetAddress> = { InetAddress.getAllByName(it).toList() }
) {
    private val places = Semaphore(limit, true)

    /**
     * The addresses of [host]. Fails as the platform's lookup does, and with a
     * [SocketTimeoutException] at the [deadline], also if no place became free.
     */
    fun find(host: String, deadline: Deadline): List<InetAddress> = try {
        if (!places.tryAcquire(deadline.remainingMs().toLong(), TimeUnit.MILLISECONDS)) throw timedOut(host)
        start(host).get(deadline.remainingMs().toLong(), TimeUnit.MILLISECONDS)
    } catch (e: TimeoutException) {
        throw timedOut(host).apply { initCause(e) }
    } catch (e: ExecutionException) {
        throw e.cause ?: e
    } catch (e: InterruptedException) {
        Thread.currentThread().interrupt()
        throw InterruptedIOException("the lookup of DNS server $host was interrupted").apply { initCause(e) }
    }

    /** Starts the lookup, which gives its place back when it ends and not when its caller leaves. */
    private fun start(host: String): FutureTask<List<InetAddress>> {
        val task = FutureTask {
            try {
                resolve(host)
            } finally {
                places.release()
            }
        }
        try {
            Thread(task, "dns-server-lookup").apply { isDaemon = true }.start()
        } catch (e: Throwable) {
            places.release()
            throw e
        }
        return task
    }

    private fun timedOut(host: String) = SocketTimeoutException("the lookup of DNS server $host timed out")

    companion object {
        /** How many lookups can be outstanding in the whole app. */
        const val MAX_OUTSTANDING = 4

        /** The one instance of the app, so that all downloads share its places. */
        val shared = PlatformLookups()
    }
}

/** Thrown before a connection is made when the platform has no TLS 1.3. */
internal class NoTls13Exception :
    IOException("DNS-over-TLS needs TLS 1.3, which this device does not support")

/**
 * One DNS-over-TLS connection (RFC 7858): [connect], then [handshake], then
 * [exchange], each bounded by [deadline].
 *
 * The socket enables endpoint identification, so the server's certificate is
 * checked against the host string of the address that is connected to — without
 * it an SSLSocket validates the chain but not the name, which leaves DoT open to
 * any host holding a valid certificate (RFC 8310 Section 8.1) — and restricts
 * the connection to TLS 1.3 only ([TlsPolicy]). A socket that cannot speak TLS
 * 1.3 fails closed with a [NoTls13Exception] when it is made, before any
 * connection; there is no fallback to TLS 1.2.
 *
 * A read time-out bounds a single read only, and a server that sends one byte at
 * a time never reaches it. So a timer closes the socket at the deadline, which
 * ends the step in progress with a [SocketTimeoutException].
 *
 * @param serverName the name sent as SNI, or null for a server known by its
 *   address: literal addresses must not be sent (RFC 6066 Section 3).
 */
internal class DnsTlsConnection(
    socketFactory: SSLSocketFactory,
    serverName: String?,
    private val deadline: Deadline
) : Closeable {

    private val socket = socketFactory.createSocket() as SSLSocket
    private var timer: Timer? = null

    @Volatile
    private var closedAtDeadline = false

    init {
        try {
            socket.sslParameters = socket.sslParameters.apply {
                endpointIdentificationAlgorithm = "HTTPS"
                if (serverName != null) serverNames = listOf<SNIServerName>(SNIHostName(serverName))
            }
            if (TlsPolicy.TLS_1_3 !in socket.supportedProtocols) throw NoTls13Exception()
            socket.enabledProtocols = arrayOf(TlsPolicy.TLS_1_3)
        } catch (e: Exception) {
            socket.close()
            throw e
        }
    }

    /** Opens the TCP connection, in at most [timeoutMs] and never later than the deadline. */
    fun connect(address: InetSocketAddress, timeoutMs: Int = Int.MAX_VALUE) = bounded { remainingMs ->
        timer = Timer("dns-over-tls-deadline", true).apply {
            schedule(remainingMs.toLong()) {
                closedAtDeadline = true
                runCatching { socket.close() }
            }
        }
        socket.connect(address, timeoutMs.coerceIn(1, remainingMs))
    }

    fun handshake() = bounded { socket.startHandshake() }

    /** Sends [query] and returns the one answer that is read. */
    fun exchange(query: ByteArray): ByteArray = bounded { exchangeStream(socket, query) }

    private inline fun <T> bounded(step: (remainingMs: Int) -> T): T {
        val remainingMs = deadline.remainingMs()
        if (remainingMs == 0) throw timedOut(null)
        try {
            socket.soTimeout = remainingMs
            return step(remainingMs)
        } catch (e: IOException) {
            // The timer closes the socket under the step, which reports that as it likes.
            val isOver = closedAtDeadline || deadline.isPassed
            throw if (isOver && e !is SocketTimeoutException) timedOut(e) else e
        }
    }

    private fun timedOut(cause: Throwable?): SocketTimeoutException =
        SocketTimeoutException("DNS-over-TLS exchange timed out").apply { initCause(cause) }

    override fun close() {
        try {
            socket.close()
        } finally {
            timer?.cancel()
        }
    }

    companion object {
        /** TCP/TLS DNS framing: 2-byte big-endian length prefix (RFC 1035 4.2.2). */
        fun exchangeStream(socket: Socket, query: ByteArray): ByteArray {
            val output = DataOutputStream(socket.getOutputStream())
            output.writeShort(query.size)
            output.write(query)
            output.flush()
            val input = DataInputStream(socket.getInputStream())
            val response = ByteArray(input.readUnsignedShort())
            input.readFully(response)
            return response
        }
    }
}
