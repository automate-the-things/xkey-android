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
package com.automatethethings.xkey.bootstrap

import android.util.Log
import com.automatethethings.xkey.bootstrap.TlsPolicy.narrowedToTls13
import com.automatethethings.xkey.settings.BootstrapMethod
import com.automatethethings.xkey.settings.BootstrapSettingsData
import com.automatethethings.xkey.testing.releaseMocks
import com.automatethethings.xkey.truststore.CABundleFetchException
import com.automatethethings.xkey.truststore.CABundleFetcher
import io.mockk.every
import io.mockk.mockk
import io.mockk.mockkStatic
import kotlinx.coroutines.runBlocking
import okhttp3.ConnectionSpec
import okhttp3.Dns
import okhttp3.OkHttpClient
import okhttp3.Request
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.GeneralName
import org.bouncycastle.asn1.x509.GeneralNames
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.IOException
import java.math.BigInteger
import java.net.ConnectException
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.net.UnknownServiceException
import java.security.KeyStore
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.cert.CertificateException
import java.security.cert.X509Certificate
import java.time.Duration
import java.util.Date
import java.util.concurrent.atomic.AtomicInteger
import javax.net.SocketFactory
import javax.net.ssl.HandshakeCompletedListener
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLException
import javax.net.ssl.SSLHandshakeException
import javax.net.ssl.SSLParameters
import javax.net.ssl.SSLPeerUnverifiedException
import javax.net.ssl.SSLProtocolException
import javax.net.ssl.SSLServerSocket
import javax.net.ssl.SSLSession
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager

/**
 * Every TLS client in the app speaks TLS 1.3 and nothing else: a server that
 * offers only TLS 1.2 is refused, a TLS 1.3 server is accepted, and a socket
 * that cannot speak TLS 1.3 at all fails closed instead of falling
 * back.
 */
class Tls13OnlyTest {

    private val host = TlsBootstrapServer.HOST
    private val closeables = mutableListOf<AutoCloseable>()
    private val dnsIdentity = TestPki.selfSigned(DNS_NAME, dnsNames = listOf(DNS_NAME))

    @Before
    fun setUp() {
        mockkStatic(Log::class)
        every { Log.i(any(), any()) } returns 0
        every { Log.d(any(), any()) } returns 0
        every { Log.w(any(), any<String>()) } returns 0
        every { Log.e(any(), any<String>()) } returns 0
    }

    @After
    fun tearDown() {
        closeables.forEach { runCatching { it.close() } }
        closeables.clear()
        releaseMocks()
    }

    private fun leaf(): TestCertificate = TestPki.selfSigned("TLS 1.3 Leaf", dnsNames = listOf(host))

    private fun serve(leaf: TestCertificate, version: String): TlsBootstrapServer =
        TlsBootstrapServer(
            listOf(leaf.certificate),
            leaf.keyPair.private,
            200,
            TestPki.bundle(2).toByteArray(Charsets.UTF_8),
            protocols = listOf(version)
        ).also { closeables.add(it) }

    private fun trusting(certificate: X509Certificate): Pair<SSLSocketFactory, X509TrustManager> {
        val store = KeyStore.getInstance(KeyStore.getDefaultType()).apply {
            load(null, null)
            setCertificateEntry("anchor", certificate)
        }
        val factory = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm())
        factory.init(store)
        val trustManager = factory.trustManagers.single() as X509TrustManager
        val context = SSLContext.getInstance("TLS")
        context.init(null, arrayOf(trustManager), SecureRandom())
        return context.socketFactory to trustManager
    }

    /** [base] (a production default client) pointed at loopback and trusting [leaf]. */
    private fun loopback(base: OkHttpClient, leaf: TestCertificate): OkHttpClient {
        val (factory, trustManager) = trusting(leaf.certificate)
        return base.newBuilder()
            .dns(object : Dns {
                override fun lookup(hostname: String): List<InetAddress> =
                    listOf(InetAddress.getLoopbackAddress())
            })
            .sslSocketFactory(factory, trustManager)
            .build()
    }

    private fun get(client: OkHttpClient, port: Int): Int =
        client.newCall(Request.Builder().url("https://$host:$port/acme/ca-bundle").build())
            .execute().use { it.code }

    private fun pinOf(certificate: X509Certificate): String =
        MessageDigest.getInstance("SHA-256").digest(certificate.publicKey.encoded)
            .joinToString("") { "%02x".format(it) }

    private fun spkiClient(
        port: Int,
        pin: String,
        http: OkHttpClient = TlsBootstrapServer.loopbackClient(),
        scheme: String = "https"
    ) = BootstrapClient(
        BootstrapSettingsData(
            methodOrder = listOf(BootstrapMethod.SPKI),
            perMethodTimeoutSeconds = 15,
            daneEnabled = false,
            noiseEnabled = false,
            spkiEnabled = true,
            spkiServerUrl = "$scheme://$host:$port",
            spkiPinSha256 = pin,
            directEnabled = false
        ),
        http
    )

    private fun directClient(port: Int, http: OkHttpClient, scheme: String = "https") = BootstrapClient(
        BootstrapSettingsData(
            methodOrder = listOf(BootstrapMethod.DIRECT),
            perMethodTimeoutSeconds = 15,
            daneEnabled = false,
            noiseEnabled = false,
            spkiEnabled = false,
            directEnabled = true,
            directServerUrl = "$scheme://$host:$port"
        ),
        http
    )

    /** A DANE client whose TLSA lookup goes to the DNS-over-TLS server on [dnsPort]. */
    private fun dotClient(dnsPort: Int) = BootstrapClient(
        BootstrapSettingsData(
            methodOrder = listOf(BootstrapMethod.DANE),
            perMethodTimeoutSeconds = 15,
            daneEnabled = true,
            daneServerUrl = "https://$host",
            daneRequireDnssec = true,
            noiseEnabled = false,
            spkiEnabled = false,
            directEnabled = false
        ),
        TlsBootstrapServer.loopbackClient(),
        NameLookup.overTls(EncryptedDns(listOf(DnsTlsServer.parse("127.0.0.1:$dnsPort")), { null }, 15_000))
    )

    /** What [dotClient] tells when its DNS server on [dnsPort] fails as [reason] says. */
    private fun lookupFailure(dnsPort: Int, reason: String) = "$lookupPrefix: DNS server 127.0.0.1:$dnsPort $reason. " +
        "Another DNS server or the phone's resolver can be chosen in Settings"

    private fun daneClient(
        port: Int,
        certificate: X509Certificate,
        http: OkHttpClient = TlsBootstrapServer.loopbackClient(),
        scheme: String = "https"
    ): BootstrapClient {
        val record = DnsWire.tlsaRdata(
            TlsaRecord.USAGE_DANE_EE,
            TlsaRecord.SELECTOR_SPKI,
            TlsaRecord.MATCHING_SHA256,
            MessageDigest.getInstance("SHA-256").digest(certificate.publicKey.encoded)
        )
        val dns = DnsTlsStubServer(dnsIdentity, respond = DnsTlsStubServer.answeringTlsa(host, listOf(record)))
            .also { closeables.add(it) }
        return BootstrapClient(
            daneSettings(port, scheme), http, DnsTlsStubServer.lookupAt(dns.port, dnsIdentity, DNS_NAME)
        )
    }

    private fun daneSettings(port: Int, scheme: String = "https") = BootstrapSettingsData(
        methodOrder = listOf(BootstrapMethod.DANE),
        perMethodTimeoutSeconds = 15,
        daneEnabled = true,
        daneServerUrl = "$scheme://$host:$port",
        daneRequireDnssec = true,
        noiseEnabled = false,
        spkiEnabled = false,
        directEnabled = false
    )

    /**
     * A client whose every call runs on sockets without TLS 1.3. The pinned and
     * DANE clients replace the socket factory but keep the interceptors, so each
     * one meets the exception OkHttp itself raises on such a platform.
     */
    private fun clientWithoutTls13(leaf: TestCertificate): OkHttpClient {
        val inner = loopback(BootstrapClient.defaultHttpClient(10), leaf).newBuilder()
            .sslSocketFactory(NoTls13SocketFactory(), trusting(leaf.certificate).second)
            .build()
        return TlsBootstrapServer.loopbackClient().newBuilder()
            .addInterceptor { inner.newCall(it.request()).execute() }
            .build()
    }

    /** The message a screen shows for [client]'s failed [method], which must fail with [type]. */
    private fun <T : Throwable> messageOf(type: Class<T>, client: BootstrapClient, method: BootstrapMethod): String =
        assertThrows(type) { runBlocking { client.fetchWithMethod(method) } }.message!!

    private fun fetcherMessage(http: OkHttpClient, port: Int): String =
        assertThrows(CABundleFetchException::class.java) {
            runBlocking { CABundleFetcher(http).fetchBundle("https://$host:$port") }
        }.message!!

    private fun directPrefix(port: Int) =
        "Direct bootstrap failed: Network error fetching from https://$host:$port/v1/ca/bootstrap"

    private fun spkiPrefix(port: Int) =
        "Direct bootstrap failed: SPKI fetch failed from https://$host:$port/v1/ca/bootstrap"

    private fun danePrefix(port: Int) =
        "DANE bootstrap failed: Network error fetching from https://$host:$port/v1/ca/bootstrap"

    private fun fetcherPrefix(port: Int) =
        "Network error fetching CA bundle from https://$host:$port/acme/ca-bundle"

    private val lookupPrefix = "DANE bootstrap failed: TLSA lookup failed for $host:443"

    // ------------------------------------------------------- what the user is told

    @Test(timeout = 30_000)
    fun aTls12OnlyServerIsNamedAsTheSideWithoutTls13() {
        val leaf = leaf()
        val port = serve(leaf, "TLSv1.2").port
        val reason = ": the connection needs TLS 1.3, which the server does not offer"

        assertEquals(
            directPrefix(port) + reason,
            messageOf(
                DirectException::class.java,
                directClient(port, loopback(BootstrapClient.defaultHttpClient(10), leaf)),
                BootstrapMethod.DIRECT
            )
        )
        assertEquals(
            spkiPrefix(port) + reason,
            messageOf(DirectException::class.java, spkiClient(port, pinOf(leaf.certificate)), BootstrapMethod.SPKI)
        )
        assertEquals(
            danePrefix(port) + reason,
            messageOf(DANEException::class.java, daneClient(port, leaf.certificate), BootstrapMethod.DANE)
        )
        assertEquals(
            fetcherPrefix(port) + reason,
            fetcherMessage(loopback(CABundleFetcher.defaultHttpClient(), leaf), port)
        )
    }

    @Test(timeout = 30_000)
    fun aPlatformWithoutTls13IsNamedAsTheSideWithoutIt() {
        val leaf = leaf()
        val port = serve(leaf, "TLSv1.3").port
        val http = clientWithoutTls13(leaf)
        val reason = ": the connection needs TLS 1.3, which this Android version does not support"

        assertEquals(
            directPrefix(port) + reason,
            messageOf(DirectException::class.java, directClient(port, http), BootstrapMethod.DIRECT)
        )
        assertEquals(
            spkiPrefix(port) + reason,
            messageOf(DirectException::class.java, spkiClient(port, pinOf(leaf.certificate), http), BootstrapMethod.SPKI)
        )
        assertEquals(
            danePrefix(port) + reason,
            messageOf(DANEException::class.java, daneClient(port, leaf.certificate, http), BootstrapMethod.DANE)
        )
        assertEquals(fetcherPrefix(port) + reason, fetcherMessage(http, port))
    }

    @Test(timeout = 30_000)
    fun aTls12OnlyDnsServerIsNamedAsTheSideWithoutTls13() {
        val dns = DotServer(ipCertificate(), "TLSv1.2").also { closeables.add(it) }
        assertEquals(
            lookupFailure(dns.port, "does not offer TLS 1.3"),
            messageOf(DANEException::class.java, dotClient(dns.port), BootstrapMethod.DANE)
        )
    }

    /** No timeout: it would run the body, and so make the static mock, on another thread. */
    @Test
    fun aTlsaLookupOnAPlatformWithoutTls13NamesThePlatform() {
        mockkStatic(SSLSocketFactory::class)
        every { SSLSocketFactory.getDefault() } returns NoTls13SocketFactory()
        assertEquals(
            lookupFailure(
                UNDIALLED_PORT, "was not asked: this needs TLS 1.3, which this Android version does not support"
            ),
            messageOf(DANEException::class.java, dotClient(UNDIALLED_PORT), BootstrapMethod.DANE)
        )
    }

    @Test(timeout = 30_000)
    fun anUntrustedCertificateKeepsItsMessage() {
        val leaf = leaf()
        val other = leaf()
        val port = serve(leaf, "TLSv1.3").port

        assertEquals(
            directPrefix(port),
            messageOf(
                DirectException::class.java,
                directClient(port, loopback(BootstrapClient.defaultHttpClient(10), other)),
                BootstrapMethod.DIRECT
            )
        )
        assertEquals(
            danePrefix(port),
            messageOf(DANEException::class.java, daneClient(port, other.certificate), BootstrapMethod.DANE)
        )
        assertEquals(
            fetcherPrefix(port),
            fetcherMessage(loopback(CABundleFetcher.defaultHttpClient(), other), port)
        )
        val dns = DotServer(ipCertificate(), "TLSv1.3").also { closeables.add(it) }
        assertEquals(
            lookupFailure(dns.port, "was refused: its certificate is not trusted or is not for this server"),
            messageOf(DANEException::class.java, dotClient(dns.port), BootstrapMethod.DANE)
        )
    }

    @Test(timeout = 30_000)
    fun aPinMismatchKeepsItsMessage() {
        val leaf = leaf()
        val port = serve(leaf, "TLSv1.3").port
        val expected = "0".repeat(64)
        assertEquals(
            "SPKI pin mismatch: expected $expected, got ${pinOf(leaf.certificate)}",
            messageOf(SPKIException::class.java, spkiClient(port, expected), BootstrapMethod.SPKI)
        )
    }

    /**
     * The refusal is injected, so the refused port is never dialled: a DNS server
     * on loopback hands the DANE client its record and the address. No timeout: it
     * would run the body, and so make the static mock, on another thread.
     */
    @Test
    fun aRefusedConnectionKeepsItsMessage() {
        val leaf = leaf()
        val port = UNDIALLED_PORT
        val refusal = "injected refusal"
        val plainSockets = mockk<SocketFactory> { every { createSocket() } throws ConnectException(refusal) }
        val refusedSocket = mockk<SSLSocket>(relaxed = true) {
            every { sslParameters } returns SSLParameters()
            every { supportedProtocols } returns arrayOf("TLSv1.3")
            every { connect(any(), any()) } throws ConnectException(refusal)
        }
        val tlsSockets = mockk<SSLSocketFactory> { every { createSocket() } returns refusedSocket }
        fun refusing(base: OkHttpClient) = base.newBuilder().socketFactory(plainSockets).build()
        fun assertRefused(expected: String, type: Class<out Throwable>, fetch: suspend () -> Unit) {
            val failure = assertThrows(type) { runBlocking { fetch() } }
            assertEquals(expected, failure.message)
            val causes = generateSequence<Throwable>(failure) { it.cause }.toList()
            assertTrue(
                "not the injected refusal: $causes",
                causes.any { it is ConnectException && refusal in it.message.orEmpty() }
            )
        }

        assertRefused(directPrefix(port), DirectException::class.java) {
            directClient(port, refusing(loopback(BootstrapClient.defaultHttpClient(10), leaf)))
                .fetchWithMethod(BootstrapMethod.DIRECT)
        }
        assertRefused(spkiPrefix(port), DirectException::class.java) {
            spkiClient(port, pinOf(leaf.certificate), refusing(TlsBootstrapServer.loopbackClient()))
                .fetchWithMethod(BootstrapMethod.SPKI)
        }
        assertRefused(fetcherPrefix(port), CABundleFetchException::class.java) {
            CABundleFetcher(refusing(loopback(CABundleFetcher.defaultHttpClient(), leaf)))
                .fetchBundle("https://$host:$port")
        }

        mockkStatic(SSLSocketFactory::class)
        every { SSLSocketFactory.getDefault() } returns tlsSockets
        assertRefused(lookupFailure(port, "cannot be reached"), DANEException::class.java) {
            dotClient(port).fetchWithMethod(BootstrapMethod.DANE)
        }

        assertRefused(danePrefix(port), DANEException::class.java) {
            daneClient(port, leaf.certificate, refusing(TlsBootstrapServer.loopbackClient()))
                .fetchWithMethod(BootstrapMethod.DANE)
        }
    }

    /** Android's TLS provider words its failures differently from the JVM's. */
    @Test
    fun aVersionRefusalIsRecognisedInTheWordsOfEachTlsProvider() {
        val server = "x: the connection needs TLS 1.3, which the server does not offer"
        listOf(
            "Received fatal alert: protocol_version",
            "The server selected protocol version TLS12 is not accepted by client preferences [TLS13]",
            "error:1000042e:SSL routines:OPENSSL_internal:TLSV1_ALERT_PROTOCOL_VERSION",
            "error:100000f0:SSL routines:OPENSSL_internal:UNSUPPORTED_PROTOCOL"
        ).forEach { words ->
            val nested = IOException("closed", SSLHandshakeException("failed").initCause(SSLProtocolException(words)))
            assertEquals(server, TlsPolicy.failureMessage("x", nested))
        }
    }

    @Test
    fun otherFailuresAreNotCalledAVersionProblem() {
        val alert = "Received fatal alert: protocol_version"
        listOf(
            SSLHandshakeException("Received fatal alert: handshake_failure"),
            SSLException("Unsupported or unrecognized SSL message"),
            IOException(alert),
            // Text taken from a certificate the peer chose.
            SSLHandshakeException(alert).initCause(CertificateException(alert)),
            SSLPeerUnverifiedException("Hostname not verified: CN=$alert"),
            UnknownServiceException("CLEARTEXT communication to ca.example.com not permitted by network security policy"),
            UnknownServiceException("Unable to find acceptable protocols. modes=[], supported protocols=[TLSv1.3, TLSv1.2]"),
            DaneTlsaException("DNS lookup failed: rcode 3")
        ).forEach { assertEquals("x", TlsPolicy.failureMessage("x", it)) }
    }

    @Test(timeout = 5_000)
    fun aLoopInTheCauseChainEndsTheSearch() {
        val first = IOException("first")
        first.initCause(IOException("second", first))
        assertEquals("x", TlsPolicy.failureMessage("x", first))
    }

    // ------------------------------------------------------------ OkHttp clients

    @Test
    fun everyDefaultClientUsesTheSharedTls13OnlySpecAndKeepsCleartext() {
        val expected = listOf(TlsPolicy.TLS_1_3_ONLY, ConnectionSpec.CLEARTEXT)
        assertEquals(expected, BootstrapClient.defaultHttpClient(10).connectionSpecs)
        assertEquals(expected, CABundleFetcher.defaultHttpClient().connectionSpecs)
        assertEquals(listOf(okhttp3.TlsVersion.TLS_1_3), TlsPolicy.TLS_1_3_ONLY.tlsVersions)
    }

    @Test(timeout = 30_000)
    fun theBootstrapDefaultClientRefusesTls12AndAcceptsTls13() {
        val leaf = leaf()
        val client = loopback(BootstrapClient.defaultHttpClient(10), leaf)

        val old = serve(leaf, "TLSv1.2")
        assertThrows(IOException::class.java) { get(client, old.port) }
        assertEquals(0, old.handshakes)

        val modern = serve(leaf, "TLSv1.3")
        assertEquals(200, get(client, modern.port))
        assertEquals(1, modern.handshakes)
    }

    @Test(timeout = 30_000)
    fun theCaBundleFetcherDefaultClientRefusesTls12AndAcceptsTls13() {
        val leaf = leaf()
        val client = loopback(CABundleFetcher.defaultHttpClient(), leaf)

        val old = serve(leaf, "TLSv1.2")
        assertThrows(IOException::class.java) { get(client, old.port) }
        assertEquals(0, old.handshakes)

        val modern = serve(leaf, "TLSv1.3")
        assertEquals(200, get(client, modern.port))
        assertEquals(1, modern.handshakes)
    }

    /** [specs] on a client a caller could supply: loopback names, trusting [leaf]. */
    private fun supplied(leaf: TestCertificate, vararg specs: ConnectionSpec): OkHttpClient =
        loopback(OkHttpClient.Builder().connectionSpecs(specs.toList()).build(), leaf)

    @Test(timeout = 30_000)
    fun aSuppliedClientThatAllowsTls12IsNarrowedOnTheDirectPath() {
        val leaf = leaf()
        val http = supplied(leaf, ConnectionSpec.MODERN_TLS)

        val old = serve(leaf, "TLSv1.2")
        assertThrows(DirectException::class.java) {
            runBlocking { directClient(old.port, http).fetchWithMethod(BootstrapMethod.DIRECT) }
        }
        assertEquals(0, old.handshakes)
        assertEquals(emptyList<String>(), old.requests)

        val modern = serve(leaf, "TLSv1.3")
        val result = runBlocking { directClient(modern.port, http).fetchWithMethod(BootstrapMethod.DIRECT) }
        assertEquals(2, result.certificateCount)
    }

    @Test(timeout = 30_000)
    fun aSuppliedClientThatAllowsTls12IsNarrowedInTheCaBundleFetcher() {
        val leaf = leaf()
        val fetcher = CABundleFetcher(supplied(leaf, ConnectionSpec.MODERN_TLS))

        val old = serve(leaf, "TLSv1.2")
        assertThrows(CABundleFetchException::class.java) {
            runBlocking { fetcher.fetchBundle("https://$host:${old.port}") }
        }
        assertEquals(0, old.handshakes)
        assertEquals(emptyList<String>(), old.requests)

        val modern = serve(leaf, "TLSv1.3")
        val result = runBlocking { fetcher.fetchBundle("https://$host:${modern.port}") }
        assertEquals(2, result.certificates.size)
    }

    @Test
    fun narrowingReplacesTheTlsSpecsAndKeepsTheRestOfTheClient() {
        fun narrowed(vararg specs: ConnectionSpec) =
            OkHttpClient.Builder().connectionSpecs(specs.toList()).build().narrowedToTls13().connectionSpecs

        val tls13 = TlsPolicy.TLS_1_3_ONLY
        val cleartext = ConnectionSpec.CLEARTEXT
        assertEquals(listOf(tls13), narrowed(ConnectionSpec.MODERN_TLS))
        assertEquals(listOf(tls13), narrowed(ConnectionSpec.MODERN_TLS, ConnectionSpec.COMPATIBLE_TLS))
        assertEquals(listOf(tls13, cleartext), narrowed(ConnectionSpec.MODERN_TLS, cleartext))
        assertEquals(listOf(cleartext), narrowed(cleartext))

        val leaf = leaf()
        val base = supplied(leaf, ConnectionSpec.MODERN_TLS).newBuilder()
            .addInterceptor { it.proceed(it.request()) }
            .readTimeout(Duration.ofMillis(1_234))
            .build()
        val result = base.narrowedToTls13()
        assertEquals(base.interceptors, result.interceptors)
        assertEquals(1_234, result.readTimeoutMillis)
        assertSame(base.x509TrustManager, result.x509TrustManager)
        assertSame(base.sslSocketFactory, result.sslSocketFactory)
        assertSame(base.dns, result.dns)
    }

    /** The fetch of every path that takes a supplied client, over `http://`. */
    private fun cleartextFetches(leaf: TestCertificate, port: Int, http: OkHttpClient): Map<String, suspend () -> Int> {
        val certificate = leaf.certificate
        return mapOf(
            "direct" to {
                directClient(port, http, "http").fetchWithMethod(BootstrapMethod.DIRECT).certificateCount
            },
            "SPKI" to {
                spkiClient(port, pinOf(certificate), http, "http").fetchWithMethod(BootstrapMethod.SPKI).certificateCount
            },
            "DANE" to {
                daneClient(port, certificate, http, "http").fetchWithMethod(BootstrapMethod.DANE).certificateCount
            },
            "fetcher" to { CABundleFetcher(http).fetchBundle("http://$host:$port").certificates.size }
        )
    }

    @Test(timeout = 30_000)
    fun aSuppliedClientWithoutACleartextSpecRefusesHttpOnEveryPath() {
        val leaf = leaf()
        val server = CleartextServer().also { closeables.add(it) }
        cleartextFetches(leaf, server.port, supplied(leaf, ConnectionSpec.MODERN_TLS)).forEach { (path, fetch) ->
            val failure = runCatching { runBlocking { fetch() } }.exceptionOrNull()
            assertTrue(
                "$path: $failure",
                generateSequence(failure) { it.cause }.any { it is UnknownServiceException }
            )
        }
        assertEquals("no connection may be made", 0, server.connections.get())
    }

    @Test(timeout = 30_000)
    fun aSuppliedClientWithACleartextSpecStillReachesHttpOnEveryPath() {
        val leaf = leaf()
        val server = CleartextServer().also { closeables.add(it) }
        val http = supplied(leaf, ConnectionSpec.MODERN_TLS, ConnectionSpec.CLEARTEXT)
        cleartextFetches(leaf, server.port, http).forEach { (path, fetch) ->
            assertEquals(path, 2, runBlocking { fetch() })
        }
        val default = loopback(CABundleFetcher.defaultHttpClient(), leaf)
        assertEquals(2, runBlocking { CABundleFetcher(default).fetchBundle("http://$host:${server.port}") }.certificates.size)
    }

    @Test(timeout = 30_000)
    fun theSpkiPinnedClientRefusesTls12AndAcceptsTls13() {
        val leaf = leaf()
        val pin = pinOf(leaf.certificate)

        val old = serve(leaf, "TLSv1.2")
        assertTrue(runCatching { runBlocking { spkiClient(old.port, pin).fetchWithMethod(BootstrapMethod.SPKI) } }.isFailure)
        assertEquals(0, old.handshakes)
        assertEquals(emptyList<String>(), old.requests)

        val modern = serve(leaf, "TLSv1.3")
        val result = runBlocking { spkiClient(modern.port, pin).fetchWithMethod(BootstrapMethod.SPKI) }
        assertEquals(2, result.certificateCount)
    }

    @Test(timeout = 30_000)
    fun theDaneClientRefusesTls12AndAcceptsTls13() {
        val leaf = leaf()

        val old = serve(leaf, "TLSv1.2")
        assertThrows(DANEException::class.java) {
            runBlocking { daneClient(old.port, leaf.certificate).fetchWithMethod(BootstrapMethod.DANE) }
        }
        assertEquals(0, old.handshakes)
        assertEquals(emptyList<String>(), old.requests)

        val modern = serve(leaf, "TLSv1.3")
        val result = runBlocking { daneClient(modern.port, leaf.certificate).fetchWithMethod(BootstrapMethod.DANE) }
        assertEquals(2, result.certificateCount)
    }

    @Test(timeout = 30_000)
    fun anOkHttpClientOnASocketWithoutTls13FailsClosed() {
        val leaf = leaf()
        val modern = serve(leaf, "TLSv1.3")
        val (_, trustManager) = trusting(leaf.certificate)
        val noTls13 = NoTls13SocketFactory()
        val client = loopback(BootstrapClient.defaultHttpClient(10), leaf).newBuilder()
            .sslSocketFactory(noTls13, trustManager)
            .build()

        assertThrows(UnknownServiceException::class.java) { get(client, modern.port) }
        assertEquals("no handshake may start on a socket without TLS 1.3", 0, noTls13.handshakes.get())
        assertEquals(0, modern.handshakes)
    }

    // ----------------------------------------------------- DNS-over-TLS resolver

    @Test(timeout = 30_000)
    fun theDotResolverRefusesTls12AndAcceptsTls13() {
        val identity = ipCertificate()
        val trust = trusting(identity.certificate).first

        val old = DotServer(identity, "TLSv1.2").also { closeables.add(it) }
        assertThrows(IOException::class.java) { resolver(old.port, trust).lookupTlsa(host, 443) }
        assertEquals(0, old.handshakes.get())

        val modern = DotServer(identity, "TLSv1.3").also { closeables.add(it) }
        val records = resolver(modern.port, trust).lookupTlsa(host, 443)
        assertEquals(1, records.size)
        assertEquals(1, modern.handshakes.get())
    }

    @Test(timeout = 30_000)
    fun theDotResolverOnASocketWithoutTls13FailsClosed() {
        val noTls13 = NoTls13SocketFactory()
        val failure = assertThrows(DaneTlsaException::class.java) {
            resolver(UNDIALLED_PORT, noTls13).lookupTlsa(host, 443)
        }
        assertNotNull(failure.message)
        assertTrue(failure.message!!, failure.message!!.contains("TLS 1.3"))
        assertEquals(0, noTls13.handshakes.get())
    }

    private fun resolver(port: Int, factory: SSLSocketFactory) = DnsTlsaResolver(
        "127.0.0.1:$port",
        dnsOverTls = true,
        requireDnssec = true,
        timeoutMs = 5_000,
        tlsSocketFactory = factory
    )

    /** A self-signed certificate for the loopback address, which the resolver dials. */
    private fun ipCertificate(): TestCertificate {
        val keyPair = TestPki.ecKeyPair()
        val subject = X500Name("CN=DoT Loopback")
        val now = System.currentTimeMillis()
        val holder = JcaX509v3CertificateBuilder(
            subject,
            BigInteger(64, SecureRandom()),
            Date(now - 86_400_000L),
            Date(now + 86_400_000L),
            subject,
            keyPair.public
        )
            .addExtension(
                Extension.subjectAlternativeName,
                false,
                GeneralNames(GeneralName(GeneralName.iPAddress, "127.0.0.1"))
            )
            .build(JcaContentSignerBuilder("SHA256withECDSA").build(keyPair.private))
        return TestCertificate(JcaX509CertificateConverter().getCertificate(holder), keyPair, subject)
    }

    private companion object {
        /** For tests whose sockets fail before they connect: this number is never dialled. */
        const val UNDIALLED_PORT = 8_853

        const val DNS_NAME = "dns.example.test"
    }

    /** A loopback `http://` server that answers every request with a bundle of two. */
    private class CleartextServer : AutoCloseable {
        val connections = AtomicInteger()
        private val body = TestPki.bundle(2).toByteArray(Charsets.UTF_8)
        private val server = ServerSocket(0, 8, InetAddress.getLoopbackAddress())
        val port: Int = server.localPort

        init {
            Thread({ serve() }, "cleartext-server").apply { isDaemon = true }.start()
        }

        private fun serve() {
            while (!server.isClosed) {
                val socket = try {
                    server.accept()
                } catch (_: Exception) {
                    return
                }
                connections.incrementAndGet()
                runCatching {
                    socket.use {
                        it.soTimeout = 10_000
                        val head = it.getInputStream().bufferedReader(Charsets.ISO_8859_1)
                        while (!head.readLine().isNullOrEmpty()) { /* skip the request head */ }
                        val output = it.getOutputStream()
                        output.write(
                            "HTTP/1.1 200 OK\r\nContent-Length: ${body.size}\r\nConnection: close\r\n\r\n"
                                .toByteArray(Charsets.ISO_8859_1)
                        )
                        output.write(body)
                        output.flush()
                    }
                }
            }
        }

        override fun close() {
            runCatching { server.close() }
        }
    }

    /** A loopback DNS-over-TLS server offering only [version], answering one TLSA record. */
    private class DotServer(identity: TestCertificate, version: String) : AutoCloseable {
        val handshakes = AtomicInteger()
        private val server: SSLServerSocket
        val port: Int

        init {
            val password = CharArray(0)
            val store = KeyStore.getInstance("PKCS12").apply {
                load(null, null)
                setKeyEntry("dot", identity.keyPair.private, password, arrayOf(identity.certificate))
            }
            val keys = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm())
            keys.init(store, password)
            val context = SSLContext.getInstance("TLS")
            context.init(keys.keyManagers, null, null)
            server = context.serverSocketFactory
                .createServerSocket(0, 4, InetAddress.getLoopbackAddress()) as SSLServerSocket
            server.enabledProtocols = arrayOf(version)
            port = server.localPort
            Thread({ serve() }, "dot-server").apply { isDaemon = true }.start()
        }

        private fun serve() {
            while (!server.isClosed) {
                val socket = try {
                    server.accept() as SSLSocket
                } catch (_: Exception) {
                    return
                }
                runCatching {
                    socket.use {
                        it.soTimeout = 10_000
                        it.startHandshake()
                        handshakes.incrementAndGet()
                        val input = DataInputStream(it.getInputStream())
                        val query = ByteArray(input.readUnsignedShort())
                        input.readFully(query)
                        val reply = DnsWire.replyTo(
                            query,
                            listOf(
                                DnsAnswer(
                                    owner = DnsWire.queriedName(query),
                                    type = DnsWire.TYPE_TLSA,
                                    rdata = DnsWire.tlsaRdata(3, 1, 1, ByteArray(32) { 7 })
                                )
                            ),
                            flags = DnsWire.FLAGS_OK
                        )
                        val output = DataOutputStream(it.getOutputStream())
                        output.writeShort(reply.size)
                        output.write(reply)
                        output.flush()
                    }
                }
            }
        }

        override fun close() {
            runCatching { server.close() }
        }
    }

    /**
     * Sockets of a provider that supports TLS 1.2 but not TLS 1.3. Any handshake attempt is counted so a test can prove none starts.
     */
    private class NoTls13SocketFactory : SSLSocketFactory() {
        val handshakes = AtomicInteger()
        private val ciphers: Array<String> =
            (SSLContext.getDefault().socketFactory as SSLSocketFactory).supportedCipherSuites

        override fun getDefaultCipherSuites(): Array<String> = ciphers
        override fun getSupportedCipherSuites(): Array<String> = ciphers
        override fun createSocket(): Socket = NoTls13Socket(null)
        override fun createSocket(s: Socket?, host: String?, port: Int, autoClose: Boolean): Socket =
            NoTls13Socket(if (autoClose) s else null)
        override fun createSocket(host: String?, port: Int): Socket = NoTls13Socket(null)
        override fun createSocket(host: String?, port: Int, localHost: InetAddress?, localPort: Int): Socket =
            NoTls13Socket(null)
        override fun createSocket(host: InetAddress?, port: Int): Socket = NoTls13Socket(null)
        override fun createSocket(address: InetAddress?, port: Int, localAddress: InetAddress?, localPort: Int): Socket =
            NoTls13Socket(null)

        private inner class NoTls13Socket(private val underlying: Socket?) : SSLSocket() {
            private val protocols = arrayOf("TLSv1.2")
            private var enabledProtocols: Array<String> = protocols
            private var enabledCiphers: Array<String> = ciphers
            private var clientMode = true
            private var needAuth = false
            private var wantAuth = false
            private var sessionCreation = true

            override fun getSupportedCipherSuites(): Array<String> = ciphers
            override fun getEnabledCipherSuites(): Array<String> = enabledCiphers
            override fun setEnabledCipherSuites(suites: Array<String>) { enabledCiphers = suites }
            override fun getSupportedProtocols(): Array<String> = protocols
            override fun getEnabledProtocols(): Array<String> = enabledProtocols
            override fun setEnabledProtocols(protocols: Array<String>) {
                require(protocols.all { it in this.protocols }) { "unsupported protocol" }
                enabledProtocols = protocols
            }
            override fun getSession(): SSLSession = throw UnsupportedOperationException("no session")
            override fun addHandshakeCompletedListener(listener: HandshakeCompletedListener?) {}
            override fun removeHandshakeCompletedListener(listener: HandshakeCompletedListener?) {}
            override fun startHandshake() {
                handshakes.incrementAndGet()
                throw IOException("handshake on a socket without TLS 1.3")
            }
            override fun setUseClientMode(mode: Boolean) { clientMode = mode }
            override fun getUseClientMode(): Boolean = clientMode
            override fun setNeedClientAuth(need: Boolean) { needAuth = need }
            override fun getNeedClientAuth(): Boolean = needAuth
            override fun setWantClientAuth(want: Boolean) { wantAuth = want }
            override fun getWantClientAuth(): Boolean = wantAuth
            override fun setEnableSessionCreation(flag: Boolean) { sessionCreation = flag }
            override fun getEnableSessionCreation(): Boolean = sessionCreation
            override fun close() {
                underlying?.close()
                super.close()
            }
        }
    }
}
