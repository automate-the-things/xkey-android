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

import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.UnknownHostException
import java.security.MessageDigest
import java.security.cert.CertPathValidator
import java.security.cert.CertificateFactory
import java.security.cert.PKIXParameters
import java.security.cert.TrustAnchor
import java.security.cert.X509Certificate
import javax.net.ssl.SSLSocketFactory
import javax.net.ssl.X509TrustManager

/**
 * RFC 6698 TLSA record as returned from DNS.
 *
 * Mirrors go-truststrap's `dane.TLSARecord`; the Android bootstrap DANE mode
 * is wire- and policy-compatible with the go-xkms desktop implementation.
 */
data class TlsaRecord(
    val usage: Int,
    val selector: Int,
    val matchingType: Int,
    val certData: ByteArray
) {
    companion object {
        /** Certificate Usage 2 (DANE-TA): trust anchor assertion. */
        const val USAGE_DANE_TA = 2

        /** Certificate Usage 3 (DANE-EE): end-entity assertion. */
        const val USAGE_DANE_EE = 3

        /** Selector 0: match the full certificate. */
        const val SELECTOR_FULL_CERT = 0

        /** Selector 1: match the SubjectPublicKeyInfo. */
        const val SELECTOR_SPKI = 1

        /** Matching Type 0: exact match of the selected content. */
        const val MATCHING_EXACT = 0

        /** Matching Type 1: SHA-256 of the selected content. */
        const val MATCHING_SHA256 = 1

        /** Matching Type 2: SHA-512 of the selected content. */
        const val MATCHING_SHA512 = 2
    }

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is TlsaRecord) return false
        return usage == other.usage && selector == other.selector &&
            matchingType == other.matchingType && certData.contentEquals(other.certData)
    }

    override fun hashCode(): Int {
        var result = usage
        result = 31 * result + selector
        result = 31 * result + matchingType
        result = 31 * result + certData.contentHashCode()
        return result
    }
}

/** Thrown for DNS lookup or TLSA verification failures in the DANE pipeline. */
class DaneTlsaException(message: String, cause: Throwable? = null) : Exception(message, cause)

/**
 * Minimal DNS TLSA resolver querying `_<port>._tcp.<hostname>.` (RFC 6698
 * Section 3) against a configured DNS server over UDP (with TCP fallback on
 * truncation) or DNS-over-TLS. Sets the EDNS0 DO bit and, when
 * [requireDnssec] is set, requires the Authenticated Data flag in the
 * response — the same trust model as go-truststrap's resolver (`RequireAD`).
 *
 * DNS-over-TLS uses the platform's default socket factory; only code of this
 * module can supply another one.
 *
 * Given an [EncryptedDns], it sends the query to the servers of that lookup, over
 * the same kind of connection, and uses no server and no time limit of its own.
 */
class DnsTlsaResolver internal constructor(
    dnsServer: String,
    private val dnsOverTls: Boolean,
    private val requireDnssec: Boolean,
    private val timeoutMs: Int,
    private val tlsSocketFactory: SSLSocketFactory,
    private val encryptedDns: EncryptedDns? = null,
    private val platformLookups: PlatformLookups = PlatformLookups.shared
) {
    constructor(
        dnsServer: String,
        dnsOverTls: Boolean = false,
        requireDnssec: Boolean = true,
        timeoutMs: Int = 5000
    ) : this(
        dnsServer,
        dnsOverTls,
        requireDnssec,
        timeoutMs,
        SSLSocketFactory.getDefault() as SSLSocketFactory
    )

    /** A resolver that asks through [encryptedDns]. */
    internal constructor(encryptedDns: EncryptedDns, requireDnssec: Boolean) : this(
        dnsServer = "",
        dnsOverTls = true,
        requireDnssec = requireDnssec,
        timeoutMs = 0,
        tlsSocketFactory = SSLSocketFactory.getDefault() as SSLSocketFactory,
        encryptedDns = encryptedDns
    )

    private val serverHost: String
    private val serverPort: Int

    init {
        val idx = dnsServer.lastIndexOf(':')
        if (idx > 0 && !dnsServer.substring(idx + 1).contains(']')) {
            serverHost = dnsServer.substring(0, idx)
            val configured = dnsServer.substring(idx + 1).toIntOrNull() ?: DEFAULT_DNS_PORT
            // A plain-DNS port with DoT enabled means the default DoT port.
            serverPort = if (dnsOverTls && configured == DEFAULT_DNS_PORT) DOT_PORT else configured
        } else {
            serverHost = dnsServer
            serverPort = if (dnsOverTls) DOT_PORT else DEFAULT_DNS_PORT
        }
    }

    companion object {
        private const val DEFAULT_DNS_PORT = 53
        private const val DOT_PORT = 853
    }

    /**
     * Looks up TLSA records for [hostname]:[port]. Throws [DaneTlsaException]
     * when the lookup fails, DNSSEC is required but the AD flag is absent, or
     * no TLSA records exist. With an [EncryptedDns] each of these is an
     * [EncryptedDnsException], which names the server that answered, and so is
     * an answer without one record that [DaneVerifier] can use. Records it cannot
     * use are returned beside one that it can.
     */
    fun lookupTlsa(hostname: String, port: Int): List<TlsaRecord> {
        require(hostname.isNotBlank() && hostname.length <= 253) { "invalid hostname" }
        require(port in 1..65535) { "invalid port" }

        val qname = "_$port._tcp.${hostname.trimEnd('.')}."
        val query = buildQuery(qname)

        if (encryptedDns != null) return encryptedDns.lookupTlsa(query) { readRecords(it, query) }

        val response = if (dnsOverTls) {
            exchangeTls(query)
        } else {
            val udpResponse = exchangeUdp(query)
            if (udpResponse.size < DnsMessage.HEADER_SIZE) throw DaneTlsaException("DNS response too short")
            // Retry over TCP when the response is truncated.
            if (DnsMessage.isTruncated(udpResponse)) exchangeTcp(query) else udpResponse
        }
        return parseResponse(response, query)
    }

    internal fun buildQuery(qname: String): ByteArray =
        DnsMessage.query(qname, DnsRecordType.TLSA, dnssecOk = true, hideClientSubnet = encryptedDns != null)

    /**
     * Sends [query] over UDP and returns the first datagram that actually came
     * from the configured server. Accepting any arriving datagram would let an
     * off-path attacker race the real resolver, so the socket is connected (the
     * kernel then drops foreign sources) and the source address and port are
     * re-checked on every datagram; unmatched datagrams are discarded and the
     * receive is retried until the overall timeout expires.
     */
    private fun exchangeUdp(query: ByteArray): ByteArray {
        DatagramSocket().use { socket ->
            val address = InetAddress.getByName(serverHost)
            socket.connect(address, serverPort)
            socket.send(DatagramPacket(query, query.size, address, serverPort))

            val deadline = System.nanoTime() + timeoutMs * 1_000_000L
            val buffer = ByteArray(DnsMessage.UDP_PAYLOAD_SIZE)
            while (true) {
                val remainingMs = (deadline - System.nanoTime()) / 1_000_000L
                if (remainingMs <= 0) throw DaneTlsaException("DNS query timed out")
                socket.soTimeout = remainingMs.coerceAtMost(Int.MAX_VALUE.toLong()).toInt()
                val packet = DatagramPacket(buffer, buffer.size)
                socket.receive(packet)
                if (packet.address == address && packet.port == serverPort) {
                    return buffer.copyOf(packet.length)
                }
            }
        }
    }

    private fun exchangeTcp(query: ByteArray): ByteArray {
        Socket().use { socket ->
            socket.soTimeout = timeoutMs
            socket.connect(InetSocketAddress(serverHost, serverPort), timeoutMs)
            return DnsTlsConnection.exchangeStream(socket, query)
        }
    }

    /**
     * Performs the exchange over DNS-over-TLS ([DnsTlsConnection]): the DNS
     * server's certificate is checked against [serverHost], and the connection
     * uses TLS 1.3 only. A socket that cannot speak TLS 1.3 fails closed with a
     * [DaneTlsaException] before any connection is made; there is no fallback to
     * TLS 1.2. The time limit covers all of it, the lookup of a server given by
     * its name included.
     */
    private fun exchangeTls(query: ByteArray): ByteArray {
        val serverName = serverHost.takeUnless(::isIpLiteral)
        val deadline = Deadline.after(timeoutMs.toLong())
        try {
            DnsTlsConnection(tlsSocketFactory, serverName, deadline).use { connection ->
                connection.connect(serverAddress(deadline))
                connection.handshake()
                return connection.exchange(query)
            }
        } catch (e: NoTls13Exception) {
            throw DaneTlsaException(e.message.orEmpty(), e)
        }
    }

    /** The server's endpoint; its host string is always [serverHost]. */
    private fun serverAddress(deadline: Deadline): InetSocketAddress {
        if (DnsTlsServer.literalAddress(serverHost) != null) return InetSocketAddress(serverHost, serverPort)
        return try {
            InetSocketAddress(platformLookups.find(serverHost, deadline).first(), serverPort)
        } catch (_: UnknownHostException) {
            // Connecting to it reports the unknown host.
            InetSocketAddress.createUnresolved(serverHost, serverPort)
        }
    }

    private fun isIpLiteral(host: String): Boolean =
        host.contains(':') || (host.isNotEmpty() && host.all { it.isDigit() || it == '.' })

    /**
     * Parses the TLSA RRset out of [response], which must be an answer to
     * [query]. Beyond the transaction ID, rcode and AD flag, the response has
     * to echo the exact question that was asked and every returned TLSA record
     * has to be owned by the queried name (or by a canonical name a CNAME in
     * the same response points at) and be of class IN — otherwise a hostile or
     * compromised resolver could hand back trust anchors for a name that was
     * never queried.
     */
    internal fun parseResponse(response: ByteArray, query: ByteArray): List<TlsaRecord> = try {
        readRecords(response, query)
    } catch (e: DnsMessageException) {
        throw DaneTlsaException(e.message ?: "malformed DNS message", e)
    }

    /** As [parseResponse], with a [DnsMessageException] for a message that is malformed or no answer. */
    private fun readRecords(response: ByteArray, query: ByteArray): List<TlsaRecord> {
        val message = DnsMessage.open(response, query)
        if (message.rcode != 0) throw DaneTlsaException("DNS lookup failed: rcode ${message.rcode}")
        if (requireDnssec && !message.isAuthenticated) {
            throw DaneTlsaException("DNSSEC validation required but AD flag not set")
        }
        val records = message.records(DnsRecordType.TLSA).map { rdata ->
            if (rdata.size < 3) throw DaneTlsaException("malformed TLSA record")
            TlsaRecord(
                usage = rdata[0].toInt() and 0xFF,
                selector = rdata[1].toInt() and 0xFF,
                matchingType = rdata[2].toInt() and 0xFF,
                certData = rdata.copyOfRange(3, rdata.size)
            )
        }
        if (records.isEmpty()) throw DaneTlsaException("no TLSA records for query")
        if (encryptedDns != null && records.none(DaneVerifier::isUsable)) {
            throw DaneTlsaException("each has a usage, selector or matching type that is not supported")
        }
        return records
    }
}

/**
 * RFC 6698/7671 DANE verification of TLS-presented certificate chains,
 * mirroring go-truststrap's `VerifyPeerChain`:
 *
 * - DANE-EE (usage 3) records match the leaf certificate directly with no
 *   PKIX validation and no name check (RFC 7671 Section 5.1).
 * - DANE-TA (usage 2) records require the trust anchor to be present in the
 *   chain; the leaf must PKIX-validate to that anchor and pass a hostname
 *   check (RFC 7671 Sections 5.2.1–5.2.2).
 * - PKIX-TA/EE (0/1) records require WebPKI and are not usable for bootstrap.
 */
object DaneVerifier {

    /**
     * Computes the RFC 6698 Certificate Association Data for [cert] with the
     * given selector and matching type.
     */
    fun computeTlsaData(cert: X509Certificate, selector: Int, matchingType: Int): ByteArray {
        val selected = when (selector) {
            TlsaRecord.SELECTOR_FULL_CERT -> cert.encoded
            TlsaRecord.SELECTOR_SPKI -> cert.publicKey.encoded
            else -> throw DaneTlsaException("unsupported TLSA selector: $selector")
        }
        return when (matchingType) {
            TlsaRecord.MATCHING_EXACT -> selected
            TlsaRecord.MATCHING_SHA256 -> MessageDigest.getInstance("SHA-256").digest(selected)
            TlsaRecord.MATCHING_SHA512 -> MessageDigest.getInstance("SHA-512").digest(selected)
            else -> throw DaneTlsaException("unsupported TLSA matching type: $matchingType")
        }
    }

    /**
     * Whether [record] can take part in [verifyPeerChain]: a DANE-TA or DANE-EE
     * record with a selector and a matching type [computeTlsaData] supports. Any
     * other record matches no certificate (RFC 6698 Section 4.1).
     */
    fun isUsable(record: TlsaRecord): Boolean =
        (record.usage == TlsaRecord.USAGE_DANE_TA || record.usage == TlsaRecord.USAGE_DANE_EE) &&
            (record.selector == TlsaRecord.SELECTOR_FULL_CERT || record.selector == TlsaRecord.SELECTOR_SPKI) &&
            (record.matchingType == TlsaRecord.MATCHING_EXACT ||
                record.matchingType == TlsaRecord.MATCHING_SHA256 ||
                record.matchingType == TlsaRecord.MATCHING_SHA512)

    /** Verifies a single certificate against a single TLSA record. */
    fun matches(cert: X509Certificate, record: TlsaRecord): Boolean = try {
        MessageDigest.isEqual(computeTlsaData(cert, record.selector, record.matchingType), record.certData)
    } catch (_: DaneTlsaException) {
        false
    }

    /**
     * Verifies a presented chain against TLSA [records] for [hostname]. Any
     * single matching DANE-TA or DANE-EE record satisfies the policy; a record
     * that is not [usable][isUsable] is passed over. Throws
     * [DaneTlsaException] when no usable records exist or nothing matches.
     */
    fun verifyPeerChain(chain: List<X509Certificate>, records: List<TlsaRecord>, hostname: String) {
        if (chain.isEmpty()) throw DaneTlsaException("empty peer certificate chain")
        val usable = records.filter(::isUsable)
        if (usable.isEmpty()) throw DaneTlsaException("no usable (DANE-TA/DANE-EE) TLSA records")

        val leaf = chain[0]
        for (record in usable) {
            when (record.usage) {
                TlsaRecord.USAGE_DANE_EE -> if (matches(leaf, record)) return
                TlsaRecord.USAGE_DANE_TA -> if (verifyDaneTa(chain, record, hostname)) return
            }
        }
        throw DaneTlsaException("TLSA verification failed: no record matches presented chain")
    }

    /**
     * Returns an [X509TrustManager] whose sole verification is
     * [verifyPeerChain] — the custom-verifier pattern go-truststrap uses for
     * its DANE `tls.Config`.
     */
    fun trustManager(records: List<TlsaRecord>, hostname: String): X509TrustManager =
        object : X509TrustManager {
            override fun checkClientTrusted(chain: Array<X509Certificate>, authType: String) {
                throw java.security.cert.CertificateException("client authentication not supported")
            }

            override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String) {
                try {
                    verifyPeerChain(chain.toList(), records, hostname)
                } catch (e: DaneTlsaException) {
                    throw java.security.cert.CertificateException(e.message, e)
                }
            }

            override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
        }

    private fun verifyDaneTa(chain: List<X509Certificate>, record: TlsaRecord, hostname: String): Boolean {
        val anchor = chain.firstOrNull { matches(it, record) } ?: return false
        val leaf = chain[0]
        if (!matchesHostname(leaf, hostname)) return false
        if (anchor == leaf) return true
        return try {
            val factory = CertificateFactory.getInstance("X.509")
            val path = factory.generateCertPath(chain.takeWhile { it != anchor })
            val params = PKIXParameters(setOf(TrustAnchor(anchor, null))).apply {
                isRevocationEnabled = false
            }
            CertPathValidator.getInstance("PKIX").validate(path, params)
            true
        } catch (_: Exception) {
            false
        }
    }

    /**
     * RFC 9525 hostname check against the certificate's dNSName SANs:
     * case-insensitive exact match, or a wildcard that is the complete
     * left-most label and stands for one label. The common name never counts.
     */
    internal fun matchesHostname(cert: X509Certificate, hostname: String): Boolean {
        val host = hostname.trimEnd('.').lowercase()
        val sans = try {
            cert.subjectAlternativeNames ?: return false
        } catch (_: Exception) {
            return false
        }
        for (san in sans) {
            if ((san[0] as? Int) != 2) continue // dNSName
            val pattern = (san[1] as? String)?.trimEnd('.')?.lowercase() ?: continue
            if (pattern == host) return true
            if (pattern.startsWith("*.")) {
                val suffix = pattern.substring(1) // ".example.com"
                val prefix = host.removeSuffix(suffix)
                if (host.endsWith(suffix) && prefix.isNotEmpty() && !prefix.contains('.')) return true
            }
        }
        return false
    }
}
