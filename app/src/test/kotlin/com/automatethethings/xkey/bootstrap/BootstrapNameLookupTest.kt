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

import android.util.Log
import com.automatethethings.xkey.settings.BootstrapMethod
import com.automatethethings.xkey.settings.BootstrapSettingsData
import com.automatethethings.xkey.settings.NameLookupChoice
import com.automatethethings.xkey.testing.ReleaseMocks
import io.mockk.every
import io.mockk.mockk
import io.mockk.mockkStatic
import java.io.IOException
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.ServerSocket
import java.net.Socket
import java.net.UnknownHostException
import java.security.KeyStore
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLParameters
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager
import kotlinx.coroutines.runBlocking
import okhttp3.Dns
import okhttp3.OkHttpClient
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.Timeout

/**
 * [BootstrapClient] with a [NameLookup]. Over TLS, which is most of the tests here,
 * every name of every method is asked of the DNS-over-TLS server. The names end in `.test`, which no other resolver
 * knows, and the HTTP client that is passed in has a `Dns` that fails the test.
 */
class BootstrapNameLookupTest {

    @get:Rule
    val releaseMocks = ReleaseMocks()

    @get:Rule
    val timeout: Timeout = Timeout(120, TimeUnit.SECONDS)

    private val closeables = mutableListOf<AutoCloseable>()
    private val dnsIdentity = TestPki.selfSigned(DNS_NAME, dnsNames = listOf(DNS_NAME))
    private val leaf = TestPki.selfSigned("Name Lookup Leaf", dnsNames = listOf(HOST, SECOND_HOST))

    @Before
    fun setUp() {
        mockkStatic(Log::class)
        every { Log.i(any(), any()) } returns 0
        every { Log.w(any(), any<String>()) } returns 0
    }

    @After
    fun tearDown() {
        closeables.forEach { runCatching { it.close() } }
    }

    // ---------------------------------------------------------- every method

    @Test
    fun everyMethodLooksUpThroughTheEncryptedServer() {
        val ca = caServer()
        val noise = noiseServer()
        val expected = mapOf(
            BootstrapMethod.DANE to listOf("_${ca.port}._tcp.$HOST.", "$HOST.", "$HOST."),
            BootstrapMethod.NOISE to listOf("$NOISE_HOST.", "$NOISE_HOST."),
            BootstrapMethod.SPKI to listOf("$HOST.", "$HOST."),
            BootstrapMethod.DIRECT to listOf("$HOST.", "$HOST.")
        )
        assertEquals(BootstrapMethod.entries.toSet(), expected.keys)
        expected.forEach { (method, names) ->
            val dns = dnsServer()
            val result = fetch(method, settings("https://$HOST:${ca.port}", noise), lookup(dns))
            assertEquals("$method", 2, result.certificates.size)
            assertEquals("$method", names, dns.queriedNames)
        }
        assertEquals("one request for each HTTPS method", 3, ca.requests.size)
    }

    @Test
    fun redirectHostIsLookedUpThroughTheEncryptedServer() {
        val ca = caServer()
        val first = PlainServer("302 Found", "Location: https://$SECOND_HOST:${ca.port}/v1/ca/bootstrap\r\n")
        HTTPS_METHODS.forEach { method ->
            val dns = dnsServer()
            val result = fetch(method, settings("http://$HOST:${first.port}"), lookup(dns))
            assertEquals("$method", 2, result.certificates.size)
            val addressQueries = dns.queriedNames.filterNot { it.startsWith("_") }
            assertEquals("$method", listOf("$HOST.", "$HOST.", "$SECOND_HOST.", "$SECOND_HOST."), addressQueries)
        }
    }

    @Test
    fun anUnknownRedirectHostIsTheMethodsFailure() {
        val first = PlainServer("302 Found", "Location: https://absent.example.test/v1/ca/bootstrap\r\n")
        HTTPS_METHODS.forEach { method ->
            val dns = dnsServer()
            assertSays("knows no address", failure(method, settings("http://$HOST:${first.port}"), lookup(dns)))
            assertEquals("absent.example.test.", dns.queriedNames.last())
        }
    }

    /** With a proxy, OkHttp looks up the proxy and leaves the server's name to it. */
    @Test
    fun theNameOfAProxyIsLookedUpThroughTheEncryptedServer() {
        val proxy = PlainServer("200 OK", body = TestPki.bundle(2))
        val dns = dnsServer()
        val address = InetSocketAddress.createUnresolved(PROXY_HOST, proxy.port)
        val client = BootstrapClient(
            settings("http://$HOST"),
            http().newBuilder().proxy(Proxy(Proxy.Type.HTTP, address)).build(),
            lookup(dns)
        )
        val result = runBlocking { client.fetchWithMethod(BootstrapMethod.DIRECT) }
        assertEquals(2, result.certificates.size)
        assertEquals(listOf("$PROXY_HOST.", "$PROXY_HOST."), dns.queriedNames)
    }

    /** Each form of the lookup, with the names it was asked for; the phone's resolver notes each once. */
    private fun formsKnowingTheProxy(): Map<String, Pair<NameLookup, () -> Set<String>>> {
        val encrypted = dnsServer()
        val plainNames = CopyOnWriteArrayList<String>()
        val known = DnsTlsStubServer.answering(mapOf(PROXY_HOST to listOf("127.0.0.1")))
        val plain = plainServer { query -> plainNames.add(DnsWire.queriedName(query)); known(query) }
        val phone = RecordingResolver()
        return mapOf(
            "TLS" to (lookup(encrypted) to { encrypted.queriedNames.toSet() }),
            "PLAIN" to (NameLookup.plain(listOf(DnsTlsServer.parse(plain.address))) to { plainNames.toSet() }),
            "PHONE" to (NameLookup.phone(phone) to { phone.names.map { "$it." }.toSet() })
        )
    }

    @Test
    fun behindAProxy_onlyTheProxysNameIsLookedUp() {
        val ca = caServer()
        val settings = settings("https://$HOST:${ca.port}")
        formsKnowingTheProxy().forEach { (form, lookup) ->
            val proxy = TunnelProxy(ca.port)
            val client = BootstrapClient(settings, http().through(proxy), lookup.first)
            listOf(BootstrapMethod.SPKI, BootstrapMethod.DIRECT).forEach { method ->
                assertEquals("$form, $method", 2, runBlocking { client.fetchWithMethod(method) }.certificates.size)
            }
            assertEquals(form, setOf("$PROXY_HOST."), lookup.second())
            assertEquals("$form: the proxy gets the name", setOf("$HOST:${ca.port}"), proxy.targets.toSet())
        }

        // DANE asks for the records of the server itself, and not through the proxy.
        val dns = dnsServer()
        val proxy = TunnelProxy(ca.port)
        val client = BootstrapClient(settings, http().through(proxy), lookup(dns))
        assertEquals(2, runBlocking { client.fetchWithMethod(BootstrapMethod.DANE) }.certificates.size)
        assertEquals(setOf("_${ca.port}._tcp.$HOST.", "$PROXY_HOST."), dns.queriedNames.toSet())
        assertEquals(setOf("$HOST:${ca.port}"), proxy.targets.toSet())
    }

    /** The proxy leads to a server with another certificate for the same name. */
    @Test
    fun behindAProxy_theServersCertificateIsStillChecked() {
        val other = TestPki.selfSigned("Another Leaf", dnsNames = listOf(HOST))
        val impostor = TlsBootstrapServer(
            listOf(other.certificate), other.keyPair.private, 200, TestPki.bundle(2).toByteArray()
        ).also { closeables.add(it) }
        val settings = settings("https://$HOST:${impostor.port}")
        HTTPS_METHODS.forEach { method ->
            val proxy = TunnelProxy(impostor.port)
            val client = BootstrapClient(settings, http().through(proxy), lookup(dnsServer()))
            assertThrows("$method", BootstrapException::class.java) { runBlocking { client.fetchWithMethod(method) } }
            assertEquals("$method: the proxy was used", listOf("$HOST:${impostor.port}"), proxy.targets.distinct())
        }
        assertEquals("no request is sent", 0, impostor.requests.size)
    }

    // ------------------------------------------------------ the chosen form only

    @Test
    fun plainOrPhoneLookup_daneRefusedNamingTheSetting() {
        val ca = caServer()
        val queries = AtomicInteger()
        val plain = plainServer { queries.incrementAndGet(); null }
        val phone = RecordingResolver()
        val settings = settings("https://$HOST:${ca.port}")
        listOf(NameLookupChoice.PLAIN, NameLookupChoice.PHONE).forEach { choice ->
            val chosen = settings.copy(nameLookup = choice, dnsServers = listOf(plain.address))
            val failure = assertThrows("$choice", DANEException::class.java) {
                fetch(BootstrapMethod.DANE, chosen, NameLookup.of(chosen, { null }, NameLookup.phone(phone)))
            }
            assertSays("the setting \"Name lookup\"", failure.message!!)
        }
        // A client that came with a lookup of its own has no answer to trust either.
        assertThrows(DANEException::class.java) {
            runBlocking { BootstrapClient(settings, http()).fetchWithMethod(BootstrapMethod.DANE) }
        }
        assertEquals("no query", 0, queries.get())
        assertEquals("no lookup by the phone", emptyList<String>(), phone.names)
        assertEquals("no connection", 0, ca.connections)
    }

    @Test
    fun phoneLookup_onlyWhenChosen() {
        mockkStatic(SSLSocketFactory::class)
        every { SSLSocketFactory.getDefault() } returns DnsTlsStubServer.trusting(dnsIdentity.certificate)
        val phone = RecordingResolver()
        val ca = PlainServer("200 OK", body = TestPki.bundle(2))
        val settings = settings("http://$HOST:${ca.port}").only(BootstrapMethod.DIRECT)
        fun chosen(choice: NameLookupChoice, server: String): NameLookup {
            val stored = settings.copy(nameLookup = choice, dnsServers = listOf(server))
            return NameLookup.of(stored, { null }, NameLookup.phone(phone))
        }
        fun encrypted(server: DnsTlsStubServer) =
            chosen(NameLookupChoice.TLS, "127.0.0.1:${server.port}#$DNS_NAME")

        val known = DnsTlsStubServer.answering(mapOf(HOST to listOf("127.0.0.1")))
        val unknown = DnsTlsStubServer.answering(emptyMap())
        val other = TestPki.selfSigned("other.example.test", dnsNames = listOf("other.example.test"))
        listOf(
            encrypted(stub(respond = known)),
            chosen(NameLookupChoice.PLAIN, plainServer(known).address)
        ).forEach { assertEquals(2, fetch(BootstrapMethod.DIRECT, settings, it).certificates.size) }
        listOf(
            encrypted(stub(respond = unknown)),
            encrypted(stub(other)),
            chosen(NameLookupChoice.TLS, "no address"),
            chosen(NameLookupChoice.PLAIN, plainServer(unknown).address),
            chosen(NameLookupChoice.PLAIN, DnsStubServer.unusedAddress()),
            chosen(NameLookupChoice.PLAIN, "no address")
        ).forEach { lookup ->
            assertSays("can be chosen in Settings", downloadFailure(settings, lookup).message!!)
        }
        assertEquals("the phone's resolver is not asked", emptyList<String>(), phone.names)

        val byPhone = chosen(NameLookupChoice.PHONE, DnsStubServer.unusedAddress())
        assertEquals(2, fetch(BootstrapMethod.DIRECT, settings, byPhone).certificates.size)
        assertEquals(listOf(HOST), phone.names)
    }

    @Test
    fun anAddressInTheSettingsNeedsNoLookup() {
        val ca = PlainServer("200 OK", body = TestPki.bundle(2))
        val noise = noiseServer()
        val dns = dnsServer()
        val settings = settings("http://127.0.0.1:${ca.port}", noise, noiseHost = "127.0.0.1")
        listOf(BootstrapMethod.DIRECT, BootstrapMethod.SPKI, BootstrapMethod.NOISE).forEach { method ->
            assertEquals("$method", 2, fetch(method, settings, lookup(dns)).certificates.size)
        }
        assertEquals(0, dns.connections)
    }

    @Test
    fun theTlsaQueryHidesTheSubnetAndAsksForDnssec() {
        val ca = caServer()
        val dns = dnsServer()
        fetch(BootstrapMethod.DANE, settings("https://$HOST:${ca.port}"), lookup(dns))
        // Root name, type 41, payload size 4096, the DO flag; then the empty client subnet option.
        val expected = byteArrayOf(0, 0, 41, 0x10, 0, 0, 0, 0x80.toByte(), 0, 0, 8, 0, 8, 0, 4, 0, 1, 0, 0)
        assertEquals(DnsWire.TYPE_TLSA, DnsWire.queriedType(dns.queries.first()))
        assertArrayEquals(expected, DnsWire.additionalOf(dns.queries.first()))
    }

    @Test
    fun tlsaRecordsStillNeedTheAuthenticatedDataFlag() {
        val ca = caServer()
        val dns = dnsServer(tlsaFlags = DnsWire.FLAGS_OK and DnsWire.FLAG_AD.inv())
        val settings = settings("https://$HOST:${ca.port}")
        assertSays("TLSA lookup failed", failure(BootstrapMethod.DANE, settings, lookup(dns)))
        assertEquals(1, dns.queries.size)
        assertEquals(0, ca.connections)

        val withoutDnssec = settings.copy(daneRequireDnssec = false)
        assertEquals(2, fetch(BootstrapMethod.DANE, withoutDnssec, lookup(dns)).certificates.size)
    }

    // --------------------------------------------------- failures of the lookup

    /** Each way the lookup can fail, with the words that tell it. */
    private fun failingLookups(): Map<String, Pair<NameLookup, DnsTlsStubServer>> {
        val other = TestPki.selfSigned("other.example.test", dnsNames = listOf("other.example.test"))
        val wrongName = stub(other)
        val old = stub(version = "TLSv1.2")
        val unused = stub()
        val ignorant = stub(respond = DnsTlsStubServer.answering(emptyMap()))
        return mapOf(
            "its certificate is not trusted or is not for this server" to (lookup(wrongName, other) to wrongName),
            "does not offer TLS 1.3" to (lookup(old) to old),
            "this needs TLS 1.3, which this Android version does not support" to
                (lookup(unused, factory = withoutTls13()) to unused),
            "knows no address for this name" to (lookup(ignorant) to ignorant)
        )
    }

    @Test
    fun aFailedLookupIsToldAndNothingIsSentToTheServer() {
        val ca = caServer()
        val noise = noiseServer()
        val settings = settings("https://$HOST:${ca.port}", noise)
        BootstrapMethod.entries.forEach { method ->
            failingLookups().forEach { (words, lookup) ->
                val (encryptedDns, server) = lookup
                val message = failure(method, settings, encryptedDns)
                assertSays(nameOf(server), message)
                // The name DANE asks for first is that of the TLSA records.
                val isTlsaAnswer = method == BootstrapMethod.DANE && words.startsWith("knows")
                assertSays(if (isTlsaAnswer) "gave no usable TLSA record" else words, message)
                assertFalse("$method: $message", message.contains("the server does not offer"))
            }
        }
        assertEquals(0, ca.connections)
        assertEquals(null, noise.receivedRequest)
    }

    @Test
    fun aTlsaAnswerThatCannotBeUsedNamesTheDnsServer() {
        val ca = caServer()
        val settings = settings("https://$HOST:${ca.port}")
        fun tlsa(query: ByteArray, size: Int = 35, owner: String = DnsWire.queriedName(query)) =
            listOf(DnsAnswer(owner, DnsWire.TYPE_TLSA, ByteArray(size) { 1 }))

        val cases = mapOf<String, (ByteArray) -> ByteArray>(
            "rcode 2" to { q ->
                DnsWire.replyTo(q, emptyList(), flags = DnsWire.FLAGS_OK or DnsWire.RCODE_SERVER_FAILURE)
            },
            "rcode 16" to { q -> DnsWire.replyTo(q, tlsa(q), additional = listOf(DnsWire.opt(extendedRcode = 1))) },
            "rcode 3" to { q ->
                DnsWire.replyTo(q, emptyList(), flags = DnsWire.FLAGS_OK or DnsWire.RCODE_NAME_ERROR)
            },
            "AD flag not set" to { q ->
                DnsWire.replyTo(q, tlsa(q), flags = DnsWire.FLAGS_OK and DnsWire.FLAG_AD.inv())
            },
            "no TLSA records" to { q -> DnsWire.replyTo(q, emptyList()) },
            "malformed TLSA record" to { q -> DnsWire.replyTo(q, tlsa(q, size = 2)) },
            "cannot be used" to { q -> DnsWire.replyTo(q, tlsa(q, owner = "other.example.test.")) }
        )
        cases.forEach { (words, respond) ->
            val dns = stub(respond = respond)
            val failure = assertThrows(DANEException::class.java) {
                fetch(BootstrapMethod.DANE, settings, lookup(dns))
            }
            assertSays(nameOf(dns), failure.message!!)
            assertSays(words, failure.message!!)
            assertTrue("$words: a failed lookup", causesOf(failure).any { it is EncryptedDnsException })
            assertEquals(words, 1, dns.queries.size)
        }
        assertEquals(0, ca.connections)
    }

    /** Direct would succeed. The records are right for [leaf], except that the app cannot use them. */
    @Test
    fun anAnswerWithoutAUsableTlsaRecordEndsTheDownload() {
        val ca = caServer()
        val settings = settings("https://$HOST:${ca.port}").only(BootstrapMethod.DANE, BootstrapMethod.DIRECT)
        val cases = UNUSABLE_RECORDS.map { listOf(it) } + listOf(UNUSABLE_RECORDS)
        cases.forEach { records ->
            val dns = dnsServer(tlsa = records.map { (usage, selector, matching) -> leafRecord(usage, selector, matching) })
            val failure = downloadFailure(settings, lookup(dns))
            assertEquals("$records: Direct is not tried", listOf(BootstrapMethod.DANE), failure.attempts.map { it.method })
            assertSays("${nameOf(dns)} gave no usable TLSA record", failure.message!!)
            assertTrue("$records: a failed lookup", causesOf(failure.attempts.single().error).any { it is EncryptedDnsException })
            assertEquals("$records: no address is asked for", listOf("_${ca.port}._tcp.$HOST."), dns.queriedNames)
        }
        assertEquals("no connection is opened", 0, ca.connections)
    }

    @Test
    fun aUsableTlsaRecordBesideUnusableOnesDecides() {
        val ca = caServer()
        val settings = settings("https://$HOST:${ca.port}")
        val unusable = UNUSABLE_RECORDS.map { (usage, selector, matching) -> leafRecord(usage, selector, matching) }
        listOf(unusable + leafRecord(), listOf(leafRecord()) + unusable).forEach { records ->
            assertEquals(2, fetch(BootstrapMethod.DANE, settings, lookup(dnsServer(tlsa = records))).certificates.size)
        }
        assertEquals(2, ca.requests.size)

        // The usable record is for another certificate, and the others do not stand in for it.
        val other = DnsWire.tlsaRdata(
            TlsaRecord.USAGE_DANE_EE, TlsaRecord.SELECTOR_SPKI, TlsaRecord.MATCHING_SHA256, ByteArray(32)
        )
        assertSays(
            "Network error fetching",
            failure(BootstrapMethod.DANE, settings, lookup(dnsServer(tlsa = unusable + other)))
        )
        assertEquals("no request without a match", 2, ca.requests.size)
    }

    @Test
    fun aWrongDnsCertificateIsMetOnceAndNoQueryIsSent() {
        val ca = caServer()
        val settings = settings("https://$HOST:${ca.port}", noiseServer())
        val other = TestPki.selfSigned("other.example.test", dnsNames = listOf("other.example.test"))
        BootstrapMethod.entries.forEach { method ->
            val server = stub(other)
            failure(method, settings, lookup(server, other))
            assertEquals("$method", 1, server.connections)
            assertEquals("$method", emptyList<String>(), server.queriedNames)
        }
        assertEquals(0, ca.connections)
    }

    /**
     * The second method would succeed: by address it needs no lookup, and by name
     * it would ask once more.
     */
    @Test
    fun aFailedLookupEndsTheWholeDownload() {
        val ca = caServer()
        val noise = noiseServer()
        listOf(HOST, "127.0.0.1").forEach { secondHost ->
            val settings = settings("https://$HOST:${ca.port}", noise)
                .copy(directServerUrl = "https://$secondHost:${ca.port}")
            (BootstrapMethod.entries - BootstrapMethod.DIRECT).forEach { first ->
                val silent = stub()
                val lookups = failingLookups() + ("did not answer in time" to (lookup(silent) to silent))
                lookups.forEach { (words, lookup) ->
                    val (encryptedDns, server) = lookup
                    val limited = settings.only(first, BootstrapMethod.DIRECT)
                        .copy(perMethodTimeoutSeconds = if (server === silent) 1 else 20)
                    val failure = downloadFailure(limited, encryptedDns)
                    val case = "$first, then $secondHost: $words"
                    assertEquals(case, listOf(first), failure.attempts.map { it.method })
                    assertSays(nameOf(server), failure.message!!)
                    assertTrue(case, failure.lookupEndedDownload)
                    assertSays("a DNS lookup failed and the download stopped", failure.message!!)
                    assertFalse("$case: ${failure.message}", failure.message!!.contains("all methods failed"))
                    assertEquals(case, if (words.startsWith("this needs")) 0 else 1, server.connections)
                }
            }
        }
        assertEquals("no request of another method", 0, ca.connections)
        assertEquals(null, noise.receivedRequest)
    }

    /** In each form of the lookup. Direct would succeed, since it needs no lookup. */
    @Test
    fun failedLookup_endsTheDownloadAndTriesNoOtherMethod() {
        val ca = caServer()
        val settings = settings("https://$HOST:${ca.port}")
            .copy(directServerUrl = "https://127.0.0.1:${ca.port}")
            .only(BootstrapMethod.SPKI, BootstrapMethod.DIRECT)
        val unknown = DnsTlsStubServer.answering(emptyMap())
        mapOf(
            "TLS" to lookup(stub(respond = unknown)),
            "PLAIN" to NameLookup.plain(listOf(DnsTlsServer.parse(plainServer(unknown).address))),
            "PHONE" to NameLookup.phone(Dns { throw UnknownHostException(it) })
        ).forEach { (form, lookup) ->
            val failure = downloadFailure(settings, lookup)
            assertEquals(form, listOf(BootstrapMethod.SPKI), failure.attempts.map { it.method })
            assertTrue(form, failure.lookupEndedDownload)
            assertSays("can be chosen in Settings", failure.message!!)
        }
        assertEquals("no request of another method", 0, ca.connections)
    }

    /** Noise meets a closed port and SPKI an unknown name, so that Direct is left over. */
    @Test
    fun aFailedLookupAfterAnotherFailureKeepsBothAttempts() {
        val ca = caServer()
        val dns = dnsServer()
        val settings = settings("https://$HOST:${ca.port}", noiseServer())
            .copy(noiseServerAddr = DnsStubServer.unusedAddress(), spkiServerUrl = "https://absent.example.test")
            .only(BootstrapMethod.NOISE, BootstrapMethod.SPKI, BootstrapMethod.DIRECT)
        val failure = downloadFailure(settings, lookup(dns))
        assertEquals(listOf(BootstrapMethod.NOISE, BootstrapMethod.SPKI), failure.attempts.map { it.method })
        assertTrue(failure.message, failure.lookupEndedDownload)
        assertSays("a DNS lookup failed and the download stopped [NOISE: ", failure.message!!)
        assertSays(nameOf(dns), failure.message!!)
        assertEquals(0, ca.connections)
    }

    /** No method is left over, so nothing was stopped. */
    @Test
    fun aFailedLookupOfTheLastMethodSaysThatAllMethodsFailed() {
        val settings = settings("https://$HOST:${caServer().port}").copy(spkiPinSha256 = "0".repeat(64))
        val dns = dnsServer()
        listOf(
            settings.only(BootstrapMethod.DIRECT),
            settings.only(BootstrapMethod.SPKI, BootstrapMethod.DIRECT)
        ).forEach { case ->
            val failure = downloadFailure(case.copy(directServerUrl = "https://absent.example.test"), lookup(dns))
            assertEquals(case.getEnabledMethods(), failure.attempts.map { it.method })
            assertFalse(failure.message, failure.lookupEndedDownload)
            assertSays("Bootstrap failed: all methods failed [", failure.message!!)
            assertSays(nameOf(dns), failure.message!!)
        }
    }

    @Test
    fun aFailureThatIsNoLookupLeadsToTheNextMethod() {
        val ca = caServer()
        val dns = dnsServer()
        val settings = settings("https://$HOST:${ca.port}").copy(spkiPinSha256 = "0".repeat(64))
            .only(BootstrapMethod.SPKI, BootstrapMethod.DIRECT)
        val result = runBlocking { BootstrapClient(settings, http(), lookup(dns)).fetchCABundle() }
        assertEquals(BootstrapMethod.DIRECT, result.method)
        assertEquals(List(4) { "$HOST." }, dns.queriedNames)
    }

    @Test
    fun withoutAnEncryptedLookupAnUnknownNameLeadsToTheNextMethod() {
        val ca = PlainServer("200 OK", body = TestPki.bundle(2))
        val settings = settings("https://$HOST").copy(directServerUrl = "http://127.0.0.1:${ca.port}")
            .only(BootstrapMethod.SPKI, BootstrapMethod.DIRECT)
        val asked = mutableListOf<String>()
        val client = http().newBuilder().dns(object : Dns {
            override fun lookup(hostname: String): List<InetAddress> {
                asked.add(hostname)
                throw UnknownHostException(hostname)
            }
        }).build()
        assertEquals(BootstrapMethod.DIRECT, runBlocking { BootstrapClient(settings, client).fetchCABundle() }.method)
        assertEquals(listOf(HOST), asked)
    }

    @Test
    fun theLookupsOfOneMethodShareItsTimeLimit() {
        val ca = caServer()
        // Each answer alone is in time, the second one of the run is not.
        val dns = dnsServer(delayMs = 1_300)
        val settings = settings("https://$HOST:${ca.port}").copy(perMethodTimeoutSeconds = 2)
        assertSays("did not answer in time", failure(BootstrapMethod.DANE, settings, lookup(dns)))
        assertEquals(2, dns.queries.size)
        assertEquals(0, ca.connections)
    }

    // --------------------------------------------------------------- helpers

    private fun stub(
        identity: TestCertificate = dnsIdentity,
        version: String = "TLSv1.3",
        respond: (ByteArray) -> ByteArray? = { null }
    ) = DnsTlsStubServer(identity, version, 0, respond).also { closeables.add(it) }

    /** A DNS server in clear text. */
    private fun plainServer(respond: (ByteArray) -> ByteArray?) =
        DnsStubServer { query, _ -> respond(query) }.also { closeables.add(it) }

    /** Stands for the phone's resolver, finds each name at 127.0.0.1 and notes it. */
    private class RecordingResolver : Dns {
        val names = CopyOnWriteArrayList<String>()

        override fun lookup(hostname: String): List<InetAddress> {
            names.add(hostname)
            return listOf(InetAddress.getLoopbackAddress())
        }
    }

    private fun OkHttpClient.through(proxy: TunnelProxy): OkHttpClient {
        val address = InetSocketAddress.createUnresolved(PROXY_HOST, proxy.port)
        return newBuilder().proxy(Proxy(Proxy.Type.HTTP, address)).build()
    }

    /** The data of a TLSA record with the SHA-256 of [leaf]'s public key, whatever its three fields say. */
    private fun leafRecord(
        usage: Int = TlsaRecord.USAGE_DANE_EE,
        selector: Int = TlsaRecord.SELECTOR_SPKI,
        matching: Int = TlsaRecord.MATCHING_SHA256
    ): ByteArray = DnsWire.tlsaRdata(usage, selector, matching, sha256(leaf.certificate.publicKey.encoded))

    /** Knows the hosts of this test, and the records [tlsa] for each TLSA query. */
    private fun dnsServer(
        tlsaFlags: Int = DnsWire.FLAGS_OK,
        delayMs: Long = 0,
        tlsa: List<ByteArray> = listOf(leafRecord())
    ): DnsTlsStubServer {
        val addresses = DnsTlsStubServer.answering(
            mapOf(
                HOST to listOf("127.0.0.1"),
                SECOND_HOST to listOf("127.0.0.1"),
                PROXY_HOST to listOf("127.0.0.1"),
                // Nothing listens on the first address, so the second has to be tried.
                NOISE_HOST to listOf("127.0.0.2", "127.0.0.1")
            )
        )
        return stub { query ->
            Thread.sleep(delayMs)
            if (DnsWire.queriedType(query) != DnsWire.TYPE_TLSA) return@stub addresses(query)
            val answers = tlsa.map { DnsAnswer(DnsWire.queriedName(query), DnsWire.TYPE_TLSA, it) }
            DnsWire.replyTo(query, answers, flags = tlsaFlags)
        }
    }

    private fun lookup(
        server: DnsTlsStubServer,
        trusted: TestCertificate = dnsIdentity,
        factory: SSLSocketFactory = DnsTlsStubServer.trusting(trusted.certificate)
    ) = NameLookup.overTls(
        EncryptedDns(listOf(DnsTlsServer.parse("127.0.0.1:${server.port}#$DNS_NAME")), { null }, 20_000, factory)
    )

    private fun caServer() = TlsBootstrapServer(
        listOf(leaf.certificate), leaf.keyPair.private, 200, TestPki.bundle(2).toByteArray()
    ).also { closeables.add(it) }

    private fun noiseServer() = NoiseBootstrapResponder(
        reply = { """{"bundle_pem":"","certificates":["AQ==","Ag=="]}""" }
    ).also { closeables.add(it) }

    private fun settings(
        url: String,
        noise: NoiseBootstrapResponder? = null,
        noiseHost: String = NOISE_HOST
    ) = BootstrapSettingsData(
        perMethodTimeoutSeconds = 20,
        daneEnabled = true,
        daneServerUrl = url,
        daneRequireDnssec = true,
        noiseEnabled = noise != null,
        noiseServerAddr = noise?.let { noiseHost + ":" + it.address.substringAfter(':') }.orEmpty(),
        noiseServerStaticKey = noise?.staticPublicKeyHex.orEmpty(),
        spkiEnabled = true,
        spkiServerUrl = url,
        spkiPinSha256 = sha256(leaf.certificate.publicKey.encoded).joinToString("") { "%02x".format(it) },
        directEnabled = true,
        directServerUrl = url
    )

    /** These settings with no other method than [methods] enabled. */
    private fun BootstrapSettingsData.only(vararg methods: BootstrapMethod) = copy(
        daneEnabled = BootstrapMethod.DANE in methods,
        noiseEnabled = BootstrapMethod.NOISE in methods,
        spkiEnabled = BootstrapMethod.SPKI in methods,
        directEnabled = BootstrapMethod.DIRECT in methods
    )

    /** A client that trusts [leaf] and whose own lookup must not be used. */
    private fun http(): OkHttpClient {
        val store = KeyStore.getInstance(KeyStore.getDefaultType()).apply {
            load(null, null)
            setCertificateEntry("anchor", leaf.certificate)
        }
        val trustManagers = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm())
            .apply { init(store) }.trustManagers
        val context = SSLContext.getInstance("TLS").apply { init(null, trustManagers, SecureRandom()) }
        return BootstrapClient.defaultHttpClient(20).newBuilder()
            .sslSocketFactory(context.socketFactory, trustManagers.single() as X509TrustManager)
            .dns(object : Dns {
                override fun lookup(hostname: String): List<InetAddress> =
                    throw AssertionError("the client's own lookup was asked for $hostname")
            })
            .build()
    }

    private fun fetch(method: BootstrapMethod, settings: BootstrapSettingsData, dns: NameLookup) =
        runBlocking { BootstrapClient(settings, http(), dns).fetchWithMethod(method) }

    private fun failure(method: BootstrapMethod, settings: BootstrapSettingsData, dns: NameLookup): String =
        assertThrows(BootstrapException::class.java) { fetch(method, settings, dns) }.message!!

    private fun downloadFailure(settings: BootstrapSettingsData, dns: NameLookup): BootstrapFailedException =
        assertThrows(BootstrapFailedException::class.java) {
            runBlocking { BootstrapClient(settings, http(), dns).fetchCABundle() }
        }

    /** How a message names [server]. */
    private fun nameOf(server: DnsTlsStubServer): String = "DNS server 127.0.0.1:${server.port}#$DNS_NAME"

    private fun causesOf(failure: Throwable): List<Throwable> =
        generateSequence(failure) { it.cause }.take(16).toList()

    private fun assertSays(text: String, message: String) =
        assertTrue("'$message' says '$text'", message.contains(text))

    private fun sha256(data: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(data)

    /** Sockets that, like those of some platform providers, have no TLS 1.3. */
    private fun withoutTls13(): SSLSocketFactory {
        val socket = mockk<SSLSocket>()
        every { socket.sslParameters } returns SSLParameters()
        every { socket.sslParameters = any() } returns Unit
        every { socket.supportedProtocols } returns arrayOf("TLSv1.2")
        every { socket.close() } returns Unit
        return mockk { every { createSocket() } returns socket }
    }

    /** An HTTP proxy that notes each `CONNECT` and leads all of them to [serverPort] of 127.0.0.1. */
    private inner class TunnelProxy(private val serverPort: Int) {
        private val server = ServerSocket(0, 16, InetAddress.getLoopbackAddress()).also { closeables.add(it) }
        val port: Int = server.localPort

        /** `host:port` of each `CONNECT`. */
        val targets = CopyOnWriteArrayList<String>()

        init {
            inBackground {
                while (true) {
                    val client = server.accept()
                    inBackground { client.use(::tunnel) }
                }
            }
        }

        private fun tunnel(client: Socket) {
            val input = client.getInputStream()
            val head = StringBuilder()
            while (!head.endsWith("\r\n\r\n")) head.append(input.read().also { check(it >= 0) }.toChar())
            val (method, target) = head.split(' ')
            check(method == "CONNECT") { "$method is not a tunnel" }
            targets.add(target)
            Socket(InetAddress.getLoopbackAddress(), serverPort).use { upstream ->
                client.getOutputStream().write("HTTP/1.1 200 OK\r\n\r\n".toByteArray())
                inBackground { upstream.use { it.getInputStream().copyTo(client.getOutputStream()) } }
                input.copyTo(upstream.getOutputStream())
            }
        }

        private fun inBackground(block: () -> Unit) {
            Thread { runCatching(block) }.apply { isDaemon = true }.start()
        }
    }

    /** An HTTP server without TLS that gives every request the same answer. */
    private inner class PlainServer(status: String, headers: String = "", body: String = "") {
        private val response =
            "HTTP/1.1 $status\r\n${headers}Content-Length: ${body.length}\r\nConnection: close\r\n\r\n$body"
        private val server = ServerSocket(0, 16, InetAddress.getLoopbackAddress()).also { closeables.add(it) }
        val port: Int = server.localPort

        init {
            Thread { serve() }.apply { isDaemon = true }.start()
        }

        private fun serve() {
            while (true) {
                val socket = try {
                    server.accept()
                } catch (_: IOException) {
                    return
                }
                runCatching {
                    socket.use {
                        val lines = it.getInputStream().bufferedReader()
                        while (!lines.readLine().isNullOrEmpty()) Unit
                        it.getOutputStream().write(response.toByteArray())
                    }
                }
            }
        }
    }

    private companion object {
        const val DNS_NAME = "dns.example.test"
        const val HOST = "kms.example.test"
        const val SECOND_HOST = "second.example.test"
        const val NOISE_HOST = "noise.example.test"
        const val PROXY_HOST = "proxy.example.test"
        val HTTPS_METHODS = BootstrapMethod.entries - BootstrapMethod.NOISE

        /** Usage, selector and matching type of records of which one field is none the app can use. */
        val UNUSABLE_RECORDS = listOf(
            Triple(0, 1, 1), Triple(1, 1, 1), Triple(4, 1, 1), Triple(255, 1, 1),
            Triple(3, 2, 1), Triple(2, 255, 1), Triple(3, 1, 3), Triple(2, 1, 255)
        )
    }
}
