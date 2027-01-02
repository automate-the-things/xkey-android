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

import java.io.IOException
import java.net.InetAddress
import java.net.SocketTimeoutException
import javax.net.ssl.SSLSocketFactory
import okhttp3.Dns

/** A lookup of [EncryptedDns] that failed. */
class EncryptedDnsException internal constructor(
    reason: String,
    cause: Throwable? = null
) : NameLookupException(reason, cause)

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
    private val platformLookups: PlatformLookups = PlatformLookups.shared,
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
        servers, privateDnsHost, limitMs, tlsSocketFactory, privateDnsPort, platformLookups,
        Deadline.after(limitMs)
    )

    /** The addresses of [hostname], IPv4 first; an address literal is returned without a query. */
    override fun lookup(hostname: String): List<InetAddress> {
        DnsTlsServer.literalAddress(hostname)?.let { return listOf(InetAddress.getByAddress(it)) }
        return asked { servers -> servers.addressesOf(hostname) }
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

    /**
     * The one use of the platform's resolver here, for the host the phone's Private
     * DNS is set to: Android gives only its name. With that setting the platform
     * itself asks this server alone, over TLS, and the addresses are not trusted,
     * since the server's certificate is checked against the name.
     */
    private fun privateDnsAddresses(host: String, deadline: Deadline): List<InetAddress> {
        fun failure(cause: Throwable?) =
            EncryptedDnsException("the phone's Private DNS server $host could not be found", cause)

        if (deadline.isPassed) throw EncryptedDnsException("no time was left to ask DNS server $host")
        val addresses = try {
            platformLookups.find(host, deadline)
        } catch (e: Exception) {
            throw failure(e)
        }
        return addresses.ifEmpty { throw failure(null) }
    }

    /** The servers of one lookup. The next one is tried only where the one before could not be connected to. */
    private inner class Servers(list: List<DnsTlsServer>, deadline: Deadline) : DnsServers(list, deadline) {

        override fun exception(reason: String, cause: Throwable?) = EncryptedDnsException(reason, cause)

        override fun exchange(query: ByteArray): ByteArray {
            var unreachable: IOException? = null
            while (true) {
                if (deadline.isPassed) throw failure("was not asked, since no time was left", unreachable)
                try {
                    DnsTlsConnection(tlsSocketFactory, list[position].name, deadline).use { connection ->
                        unreachable = connect(connection)
                        if (unreachable == null) {
                            connection.handshake()
                            val response = connection.exchange(query)
                            return complete(response, query)
                        }
                    }
                } catch (e: Exception) {
                    throw e as? NameLookupException ?: failure(reason(e), e)
                }
                if (deadline.isPassed) throw failure("could not be reached in time", unreachable)
                if (position == list.lastIndex) {
                    throw failureOfAll("cannot be reached", unreachable)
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
    }
}
