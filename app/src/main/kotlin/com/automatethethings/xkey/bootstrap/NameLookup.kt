/*
 * Copyright (c) 2026 Jeremy Hahn
 * Copyright (c) 2026 Automate The Things, LLC
 *
 * This file is part of xKey.
 *
 * xKey is dual-licensed:
 *
 * 1. GNU Affero General Public License v3.0 (AGPL-3.0)
 *    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
 *
 * 2. Commercial License
 *    Contact licensing@automatethethings.com for commercial licensing options.
 */
package com.automatethethings.xkey.bootstrap

import android.content.Context
import android.net.ConnectivityManager
import com.automatethethings.xkey.settings.BootstrapSettingsData
import com.automatethethings.xkey.settings.BootstrapSettingsRepository
import com.automatethethings.xkey.settings.NameLookupChoice
import java.io.IOException
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.SocketTimeoutException
import java.net.UnknownHostException
import java.util.Timer
import kotlin.concurrent.schedule
import okhttp3.Dns
import okhttp3.OkHttpClient

/**
 * A lookup of a [NameLookup] that failed. The message names the DNS server, if
 * one was asked, and not the name that was looked up, and ends with [advice] for
 * the user. OkHttp passes this type on as the failure of the call.
 */
open class NameLookupException internal constructor(
    reason: String,
    cause: Throwable? = null,
    advice: String = OTHER_SERVER_ADVICE
) : UnknownHostException("$reason. $advice") {
    init {
        initCause(cause)
    }

    internal companion object {
        const val OTHER_SERVER_ADVICE = "Another DNS server or the phone's resolver can be chosen in Settings"
        const val PHONE_ADVICE = "A DNS server to ask instead can be chosen in Settings"
    }
}

/** This client with [dns] in place of its own `Dns`, for the host of a redirect too; the client itself without one. */
internal fun OkHttpClient.lookingUpThrough(dns: Dns?): OkHttpClient =
    if (dns == null) this else newBuilder().dns(dns).build()

/**
 * How the names of one download are looked up: over TLS, in clear text or by the
 * phone's resolver. Each form asks in its own way only, and none of them goes
 * over to another one after a failure.
 */
class NameLookup private constructor(private val lookupUntil: (limitMs: Long) -> Dns) {

    /**
     * The lookup for one run, with one deadline for all that is asked through it:
     * [limitMs] from now. It is an [EncryptedDns] for the lookup over TLS and for
     * no other. Each failure is a [NameLookupException], which is thrown here
     * already if the servers of the setting cannot be read.
     */
    internal fun forOneRun(limitMs: Long): Dns = lookupUntil(limitMs)

    companion object {
        /** DNS over TLS, with the servers of [dns]. */
        fun overTls(dns: EncryptedDns): NameLookup = NameLookup(dns::forOneRun)

        /**
         * DNS in clear text (RFC 1035), at [servers] or, if there are none, at the
         * addresses of [EncryptedDns.DEFAULT_SERVERS]. A server without a port of
         * its own is asked on port 53, and its name is not used.
         */
        fun plain(servers: List<DnsTlsServer>): NameLookup = NameLookup { limitMs ->
            PlainDns(servers.ifEmpty { EncryptedDns.DEFAULT_SERVERS }, Deadline.after(limitMs))
        }

        /** The phone's resolver, which decides who is asked and whether that is encrypted. */
        fun phone(): NameLookup = NameLookup { PhoneDns(phoneLookups, Deadline.after(it)) }

        /** As [phone], with [resolver] in its place. */
        internal fun phone(resolver: Dns): NameLookup {
            val lookups = PlatformLookups(resolve = resolver::lookup)
            return NameLookup { PhoneDns(lookups, Deadline.after(it)) }
        }

        /**
         * The lookup the user chose in [settings]. DNS over TLS asks the server the
         * phone's Private DNS names now, at each lookup, and only if it names none the
         * servers of [settings]. If it cannot be read, as without an active network,
         * the lookup fails. A list of servers that cannot be read fails each
         * run that would ask them, so that nobody else is asked in their place.
         */
        fun of(settings: BootstrapSettingsData, context: Context): NameLookup =
            of(settings, { privateDnsHost(context) }, phone())

        /** As [of], with the phone's Private DNS server given by [privateDnsHost] and [phone] for its resolver. */
        internal fun of(settings: BootstrapSettingsData, privateDnsHost: () -> String?, phone: NameLookup): NameLookup {
            if (settings.nameLookup == NameLookupChoice.PHONE) return phone
            if (!settings.areDnsServersValid()) return NameLookup { throw NameLookupException(UNREADABLE_SERVERS) }

            val servers = settings.dnsServers.map(DnsTlsServer::parse)
            return if (settings.nameLookup == NameLookupChoice.PLAIN) {
                plain(servers)
            } else {
                overTls(EncryptedDns(servers, privateDnsHost, settings.timeoutSeconds * 1000L))
            }
        }

        /** The lookup the settings of the app hold now. */
        internal suspend fun stored(context: Context): NameLookup =
            of(BootstrapSettingsRepository(context).getSettings(), context)

        /**
         * The host name the phone's Private DNS is set to, or null if it names none.
         * A phone whose network cannot be read does not tell, which is a failure and
         * not "none": the servers of the setting must not stand in for a host that
         * may be named there.
         */
        private fun privateDnsHost(context: Context): String? {
            val connectivity = context.getSystemService(ConnectivityManager::class.java)
            val network = connectivity.activeNetwork ?: throw IOException("there is no active network")
            val properties = connectivity.getLinkProperties(network)
                ?: throw IOException("the properties of the active network cannot be read")
            return properties.privateDnsServerName
        }

        private const val UNREADABLE_SERVERS =
            "the setting \"DNS servers\" holds an entry that cannot be read, so no server was asked"

        /** The one instance of the app, so that all downloads share its places. */
        private val phoneLookups = PlatformLookups(resolve = Dns.SYSTEM::lookup)
    }
}

/**
 * The servers of one lookup, which are addresses of one operator in the order
 * they are tried, and the reading of what they answer. A server that was passed
 * over is not tried again.
 */
internal abstract class DnsServers(
    protected val list: List<DnsTlsServer>,
    protected val deadline: Deadline
) {
    protected var position = 0

    /** Sends [query] and returns the answer, which carries the query's ID and is complete. */
    abstract fun exchange(query: ByteArray): ByteArray

    /** The failure of this kind of lookup, for a [reason] that names the server. */
    protected abstract fun exception(reason: String, cause: Throwable?): NameLookupException

    /** How a message names [server]. */
    protected open fun text(server: DnsTlsServer): String = server.toString()

    protected fun names(): String = list.joinToString(transform = ::text)

    /** What went wrong with the current server. */
    fun failure(reason: String, cause: Throwable? = null): NameLookupException =
        exception("DNS server ${text(list[position])} $reason", cause)

    /** What went wrong with all of them. */
    protected fun failureOfAll(reason: String, cause: Throwable? = null): NameLookupException =
        exception("DNS server ${names()} $reason", cause)

    /** The addresses of [hostname], IPv4 first. */
    fun addressesOf(hostname: String): List<InetAddress> {
        if (!isQueryName(hostname)) throw failureOfAll("was not asked: this is not a valid DNS name")
        val addresses = addresses(hostname, DnsRecordType.A) + addresses(hostname, DnsRecordType.AAAA)
        if (addresses.isEmpty()) throw unknownName()
        return addresses.distinct()
    }

    private fun addresses(hostname: String, type: DnsRecordType): List<InetAddress> {
        val query = DnsMessage.query(hostname, type, dnssecOk = false, hideClientSubnet = true)
        val response = exchange(query)
        return reading {
            val message = DnsMessage.open(response, query)
            if (message.rcode != 0 && message.rcode != DnsMessage.RCODE_NAME_ERROR) {
                throw failure("answered with error code ${message.rcode}")
            }
            message.checkQuestion()
            if (message.rcode == DnsMessage.RCODE_NAME_ERROR) throw unknownName()
            message.records(type).map { address ->
                if (address.size != if (type == DnsRecordType.A) 4 else 16) {
                    throw DnsMessageException("$type record has ${address.size} bytes")
                }
                InetAddress.getByAddress(address)
            }
        }
    }

    private fun unknownName(): NameLookupException = failure(
        "knows no address for this name; the names of a private network, that of its proxy too, " +
            "are known only to that network's own DNS server"
    )

    /** Runs [block], which reads an answer of the current server. */
    fun <T> reading(block: () -> T): T = try {
        block()
    } catch (e: DnsMessageException) {
        throw failure("sent an answer that cannot be used", e)
    }

    /** [response] to [query], which has to be complete. */
    protected fun complete(response: ByteArray, query: ByteArray): ByteArray = reading {
        if (DnsMessage.open(response, query).isTruncated) {
            throw DnsMessageException("DNS response is truncated")
        }
        response
    }

    private companion object {
        const val MAX_NAME_LENGTH = 253
        val QUERY_LABEL = Regex("[A-Za-z0-9_-]{1,63}")

        fun isQueryName(hostname: String): Boolean {
            val name = hostname.removeSuffix(".")
            return name.length <= MAX_NAME_LENGTH && name.split('.').all(QUERY_LABEL::matches)
        }
    }
}

/**
 * Looks names up in clear text, over UDP and after a truncated answer over TCP,
 * until [deadline]. The next server is asked only where the one before sent no
 * answer; an answer that cannot be used ends the lookup.
 */
private class PlainDns(private val servers: List<DnsTlsServer>, private val deadline: Deadline) : Dns {

    override fun lookup(hostname: String): List<InetAddress> {
        DnsTlsServer.literalAddress(hostname)?.let { return listOf(InetAddress.getByAddress(it)) }
        return try {
            Servers().addressesOf(hostname)
        } catch (e: NameLookupException) {
            throw e
        } catch (e: Exception) {
            throw NameLookupException("the lookup in clear text failed", e)
        }
    }

    private inner class Servers : DnsServers(servers, deadline) {

        override fun exception(reason: String, cause: Throwable?) = NameLookupException(reason, cause)

        override fun text(server: DnsTlsServer): String = server.plainText()

        override fun exchange(query: ByteArray): ByteArray {
            var unanswered: IOException? = null
            while (true) {
                if (deadline.isPassed) throw failure("was not asked, since no time was left", unanswered)
                val server = list[position].plainSocketAddress()
                try {
                    val response = PlainDnsExchange.overUdp(server, query, deadline.share(list.size - position))
                    return if (isTruncated(response, query)) askOverTcp(server, query) else response
                } catch (e: IOException) {
                    if (e is NameLookupException) throw e
                    unanswered = e
                }
                if (position == list.lastIndex) throw failureOfAll("did not answer", unanswered)
                position++
            }
        }

        private fun isTruncated(response: ByteArray, query: ByteArray): Boolean =
            reading { DnsMessage.open(response, query).isTruncated }

        private fun askOverTcp(server: InetSocketAddress, query: ByteArray): ByteArray {
            val response = try {
                PlainDnsExchange.overTcp(server, query, deadline)
            } catch (e: IOException) {
                throw failure("gave no complete answer over TCP", e)
            }
            return complete(response, query)
        }
    }
}

/** Passes each lookup on to the phone's resolver and ends it at [deadline]. */
private class PhoneDns(private val lookups: PlatformLookups, private val deadline: Deadline) : Dns {

    override fun lookup(hostname: String): List<InetAddress> {
        val addresses = try {
            lookups.find(hostname, deadline)
        } catch (e: SocketTimeoutException) {
            throw failure("did not answer in time", e)
        } catch (e: Exception) {
            throw failure("found no address for this name", e)
        }
        return addresses.ifEmpty { throw failure("found no address for this name", null) }
    }

    private fun failure(reason: String, cause: Exception?) =
        NameLookupException("the phone's resolver $reason", cause, NameLookupException.PHONE_ADVICE)
}

/** One query and its answer in clear text (RFC 1035 Section 4.2). */
internal object PlainDnsExchange {

    /** How long the first sending over UDP waits for an answer before the query is sent again. */
    private const val FIRST_WAIT_MS = 1_000L

    /** How long each later sending waits. */
    private const val LATER_WAIT_MS = 2_000L

    /**
     * Sends [query] over UDP and returns the first datagram that actually came
     * from [server]. Accepting any arriving datagram would let an off-path
     * attacker race the real resolver, so the socket is connected (the kernel
     * then drops foreign sources) and the source address and port are re-checked
     * on every datagram; unmatched datagrams are discarded.
     *
     * UDP loses datagrams, so the same bytes are sent again from the same socket
     * after [firstWaitMs] without an answer and then after each [laterWaitMs],
     * until [deadline]. An answer to any of the sendings is the answer.
     */
    fun overUdp(
        server: InetSocketAddress,
        query: ByteArray,
        deadline: Deadline,
        firstWaitMs: Long = FIRST_WAIT_MS,
        laterWaitMs: Long = LATER_WAIT_MS
    ): ByteArray {
        DatagramSocket().use { socket ->
            socket.connect(server)
            var waitMs = firstWaitMs
            while (!deadline.isPassed) {
                socket.send(DatagramPacket(query, query.size, server))
                val waitEnd = Deadline.after(minOf(waitMs, deadline.remainingMs().toLong()))
                receiveFrom(server, socket, waitEnd)?.let { return it }
                waitMs = laterWaitMs
            }
        }
        throw timedOut(null)
    }

    /**
     * The first datagram [socket] gets from [server], or null if there is none
     * until [waitEnd], which a datagram from another sender does not move.
     */
    fun receiveFrom(server: InetSocketAddress, socket: DatagramSocket, waitEnd: Deadline): ByteArray? {
        val buffer = ByteArray(DnsMessage.UDP_PAYLOAD_SIZE)
        while (true) {
            val remainingMs = waitEnd.remainingMs()
            if (remainingMs == 0) return null
            socket.soTimeout = remainingMs
            val packet = DatagramPacket(buffer, buffer.size)
            try {
                socket.receive(packet)
            } catch (_: SocketTimeoutException) {
                return null
            }
            if (packet.address == server.address && packet.port == server.port) {
                return buffer.copyOf(packet.length)
            }
        }
    }

    /**
     * Sends [query] over TCP and returns the one answer that is read. A read
     * time-out bounds a single read only, so a timer closes the socket at
     * [deadline].
     */
    fun overTcp(server: InetSocketAddress, query: ByteArray, deadline: Deadline): ByteArray {
        val remainingMs = deadline.remainingMs()
        if (remainingMs == 0) throw timedOut(null)
        val timer = Timer("dns-over-tcp-deadline", true)
        try {
            Socket().use { socket ->
                timer.schedule(remainingMs.toLong()) { runCatching { socket.close() } }
                socket.soTimeout = remainingMs
                socket.connect(server, remainingMs)
                return DnsTlsConnection.exchangeStream(socket, query)
            }
        } catch (e: IOException) {
            // The timer closes the socket under the step, which reports that as it likes.
            throw if (deadline.isPassed && e !is SocketTimeoutException) timedOut(e) else e
        } finally {
            timer.cancel()
        }
    }

    private fun timedOut(cause: Throwable?): SocketTimeoutException =
        SocketTimeoutException("DNS query timed out").apply { initCause(cause) }
}
