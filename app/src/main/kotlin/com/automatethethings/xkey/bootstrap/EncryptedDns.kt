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

import java.io.IOException
import java.net.InetAddress
import java.net.SocketTimeoutException
import java.net.UnknownHostException
import java.util.concurrent.ExecutionException
import java.util.concurrent.FutureTask
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException
import javax.net.ssl.SSLSocketFactory
import okhttp3.Dns
import okhttp3.OkHttpClient

/**
 * A lookup of [EncryptedDns] that failed. The message names the DNS server and
 * not the name that was looked up. OkHttp passes this type on as the failure of
 * the call.
 */
class EncryptedDnsException internal constructor(
    message: String,
    cause: Throwable? = null
) : UnknownHostException(message) {
    init {
        initCause(cause)
    }
}

/**
 * This client with [dns] in place of its own `Dns`, for the host of a redirect
 * too; the client itself without one.
 */
internal fun OkHttpClient.lookingUpThrough(dns: EncryptedDns?): OkHttpClient =
    if (dns == null) this else newBuilder().dns(dns).build()

/**
 * Looks names up over DNS over TLS (RFC 7858) and in no other way.
 *
 * The server the phone's Private DNS names comes first and is then the only one
 * that is asked. Without one, the given servers are asked, and [DEFAULT_SERVERS]
 * when none is given. Each connection uses TLS 1.3 and the strict profile of RFC
 * 8310: the certificate must verify against the platform's trust store and carry
 * the server's name, or its address if the entry has no name.
 *
 * The servers in the list are addresses of one operator. The next one is tried
 * only when no TCP connection to the one before could be made. Anything else
 * that goes wrong — a refused certificate, no TLS 1.3, a time-out, a malformed
 * answer, an error code — ends the lookup with an [EncryptedDnsException],
 * since somebody else may be answering and asking on would hide it. The name is
 * never looked up in another way instead.
 *
 * Each query asks the server to pass no part of the phone's address on (RFC 7871).
 * Whether the server validated an answer with DNSSEC is not checked: the
 * addresses are no trust anchor, the connection made to them has its own check.
 */
class EncryptedDns internal constructor(
    servers: List<DnsTlsServer>,
    private val privateDnsHost: () -> String?,
    private val timeLimitMs: Long,
    private val tlsSocketFactory: SSLSocketFactory,
    private val privateDnsPort: Int = DnsTlsServer.DEFAULT_PORT,
    private val findPrivateDnsHost: (String) -> List<InetAddress> = { findWithPlatform(it) },
    private val runDeadline: Deadline? = null
) : Dns {

    /**
     * @param servers the servers of one operator, in the order they are tried;
     *   empty for [DEFAULT_SERVERS].
     * @param privateDnsHost gives the host name the phone's Private DNS is set to,
     *   or null if it names none. It is asked at each lookup, and the lookup fails
     *   if it throws.
     * @param timeLimitMs bounds each lookup, and all of them together after [forOneRun].
     */
    constructor(
        servers: List<DnsTlsServer>,
        privateDnsHost: () -> String?,
        timeLimitMs: Long
    ) : this(servers, privateDnsHost, timeLimitMs, SSLSocketFactory.getDefault() as SSLSocketFactory)

    private val servers: List<DnsTlsServer> = servers.ifEmpty { DEFAULT_SERVERS }

    /** This lookup with one deadline for all that is asked through it: [limitMs] from now. */
    fun forOneRun(limitMs: Long = timeLimitMs): EncryptedDns = EncryptedDns(
        servers, privateDnsHost, limitMs, tlsSocketFactory, privateDnsPort, findPrivateDnsHost,
        Deadline.after(limitMs)
    )

    /** The addresses of [hostname], IPv4 first; an address literal is returned without a query. */
    override fun lookup(hostname: String): List<InetAddress> {
        DnsTlsServer.literalAddress(hostname)?.let { return listOf(InetAddress.getByAddress(it)) }
        return asked { servers ->
            if (!isQueryName(hostname)) {
                throw EncryptedDnsException("DNS server ${servers.names()} was not asked: this is not a valid DNS name")
            }
            val addresses = addresses(servers, hostname, DnsRecordType.A) +
                addresses(servers, hostname, DnsRecordType.AAAA)
            if (addresses.isEmpty()) throw servers.unknownName()
            addresses.distinct()
        }
    }

    /**
     * Sends the TLSA [query], built by [DnsMessage.query], and returns what [read]
     * finds in the answer, which carries the query's ID and is complete. An answer
     * that [read] refuses is a failed lookup like any other.
     */
    internal fun <T> lookupTlsa(query: ByteArray, read: (response: ByteArray) -> T): T = asked { servers ->
        val response = servers.exchange(query)
        servers.reading {
            try {
                read(response)
            } catch (e: DaneTlsaException) {
                throw servers.failure("gave no usable TLSA record: ${e.message}", e)
            }
        }
    }

    /** Runs [block] with the servers to ask; only an [EncryptedDnsException] leaves it. */
    private fun <T> asked(block: (Servers) -> T): T = try {
        val deadline = runDeadline ?: Deadline.after(timeLimitMs)
        block(Servers(currentServers(deadline), deadline))
    } catch (e: EncryptedDnsException) {
        throw e
    } catch (e: Exception) {
        throw EncryptedDnsException("the lookup with DNS server ${servers.joinToString()} failed", e)
    }

    private fun addresses(servers: Servers, hostname: String, type: DnsRecordType): List<InetAddress> {
        val query = DnsMessage.query(hostname, type, dnssecOk = false, hideClientSubnet = true)
        val response = servers.exchange(query)
        return servers.reading {
            val message = DnsMessage.open(response, query)
            if (message.rcode != 0 && message.rcode != DnsMessage.RCODE_NAME_ERROR) {
                throw servers.failure("answered with error code ${message.rcode}")
            }
            message.checkQuestion()
            if (message.rcode == DnsMessage.RCODE_NAME_ERROR) throw servers.unknownName()
            message.records(type).map { address ->
                if (address.size != if (type == DnsRecordType.A) 4 else 16) {
                    throw DnsMessageException("$type record has ${address.size} bytes")
                }
                InetAddress.getByAddress(address)
            }
        }
    }

    private fun currentServers(deadline: Deadline): List<DnsTlsServer> {
        val setting = try {
            privateDnsHost()
        } catch (e: Exception) {
            throw EncryptedDnsException("the phone's Private DNS server could not be read", e)
        } ?: return servers

        val host = setting.removeSuffix(".")
        if (!DnsTlsServer.isHostName(host)) {
            throw EncryptedDnsException("the phone's Private DNS server '$setting' is not a valid host name")
        }
        return privateDnsAddresses(host, deadline).map { DnsTlsServer.of(it, privateDnsPort, host) }
    }

    /** Finds [host] on a thread of its own, since the platform's lookup takes no time limit. */
    private fun privateDnsAddresses(host: String, deadline: Deadline): List<InetAddress> {
        fun failure(cause: Throwable?) =
            EncryptedDnsException("the phone's Private DNS server $host could not be found", cause)

        val remainingMs = deadline.remainingMs()
        if (remainingMs == 0) throw EncryptedDnsException("no time was left to ask DNS server $host")
        val task = FutureTask { findPrivateDnsHost(host) }
        Thread(task, "private-dns-host").apply { isDaemon = true }.start()
        val addresses = try {
            task.get(remainingMs.toLong(), TimeUnit.MILLISECONDS)
        } catch (e: ExecutionException) {
            throw failure(e.cause)
        } catch (e: TimeoutException) {
            throw failure(e)
        } catch (e: InterruptedException) {
            Thread.currentThread().interrupt()
            throw failure(e)
        }
        return addresses.ifEmpty { throw failure(null) }
    }

    /** The servers of one lookup. A server that could not be connected to is not tried again. */
    private inner class Servers(private val list: List<DnsTlsServer>, private val deadline: Deadline) {
        private var position = 0

        fun names(): String = list.joinToString()

        fun failure(reason: String, cause: Throwable? = null): EncryptedDnsException =
            EncryptedDnsException("DNS server ${list[position]} $reason", cause)

        fun unknownName(): EncryptedDnsException = failure(
            "knows no address for this name; the names of a private network are known " +
                "only to that network's own DNS server"
        )

        fun exchange(query: ByteArray): ByteArray {
            var unreachable: IOException? = null
            while (true) {
                if (deadline.isPassed) throw failure("was not asked, since no time was left", unreachable)
                try {
                    DnsTlsConnection(tlsSocketFactory, list[position].name, deadline).use { connection ->
                        unreachable = connect(connection)
                        if (unreachable == null) {
                            connection.handshake()
                            val response = connection.exchange(query)
                            return reading {
                                if (DnsMessage.open(response, query).isTruncated) {
                                    throw DnsMessageException("DNS response is truncated")
                                }
                                response
                            }
                        }
                    }
                } catch (e: Exception) {
                    throw e as? EncryptedDnsException ?: failure(reason(e), e)
                }
                if (deadline.isPassed) throw failure("could not be reached in time", unreachable)
                if (position == list.lastIndex) {
                    throw EncryptedDnsException("DNS server ${names()} cannot be reached", unreachable)
                }
                position++
            }
        }

        /** Connects with a share of the time that is left; returns why it failed, or null. */
        private fun connect(connection: DnsTlsConnection): IOException? = try {
            val share = deadline.remainingMs() / (list.size - position)
            connection.connect(list[position].socketAddress(), share)
            null
        } catch (e: IOException) {
            e
        }

        /** Runs [block], which reads an answer of the current server. */
        fun <T> reading(block: () -> T): T = try {
            block()
        } catch (e: DnsMessageException) {
            throw failure("sent an answer that cannot be used", e)
        }

        private fun reason(failure: Exception): String = when {
            failure is NoTls13Exception ->
                "was not asked: this needs TLS 1.3, which this Android version does not support"
            TlsPolicy.isCertificateFailure(failure) ->
                "was refused: its certificate is not trusted or is not for this server"
            TlsPolicy.isServerWithoutTls13(failure) -> "does not offer TLS 1.3"
            failure is SocketTimeoutException -> "did not answer in time"
            else -> "ended the connection without an answer"
        }
    }

    companion object {
        /** Google Public DNS. */
        val DEFAULT_SERVERS: List<DnsTlsServer> = listOf(
            "8.8.8.8#dns.google",
            "8.8.4.4#dns.google",
            "2001:4860:4860::8888#dns.google",
            "2001:4860:4860::8844#dns.google"
        ).map(DnsTlsServer::parse)

        private const val MAX_NAME_LENGTH = 253
        private val QUERY_LABEL = Regex("[A-Za-z0-9_-]{1,63}")

        private fun isQueryName(hostname: String): Boolean {
            val name = hostname.removeSuffix(".")
            return name.length <= MAX_NAME_LENGTH && name.split('.').all(QUERY_LABEL::matches)
        }

        /**
         * The one use of the platform's resolver, for the host the phone's Private
         * DNS is set to: Android gives only its name. With that setting the
         * platform itself asks this server alone, over TLS, and the addresses are
         * not trusted, since the server's certificate is checked against the name.
         */
        private fun findWithPlatform(host: String): List<InetAddress> = InetAddress.getAllByName(host).toList()
    }
}
