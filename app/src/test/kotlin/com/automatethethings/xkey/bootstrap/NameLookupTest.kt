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
import android.net.LinkProperties
import com.automatethethings.xkey.settings.BootstrapSettingsData
import com.automatethethings.xkey.settings.NameLookupChoice
import com.automatethethings.xkey.testing.ReleaseMocks
import io.mockk.every
import io.mockk.mockk
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.SocketTimeoutException
import java.net.UnknownHostException
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import okhttp3.Dns
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test

/**
 * The lookup in clear text against loopback DNS servers, the one by the phone's
 * resolver, and the choice between the forms by the settings. Each failure has
 * to be a [NameLookupException].
 */
class NameLookupTest {

    @get:Rule
    val releaseMocks = ReleaseMocks()

    private val open = mutableListOf<AutoCloseable>()

    /** The queries the stubs got, with whether each came over TCP. */
    private val asked = CopyOnWriteArrayList<Pair<ByteArray, Boolean>>()

    @After
    fun tearDown() = open.forEach { it.close() }

    private val zoneAnswer = DnsTlsStubServer.answering(mapOf(HOST to listOf("192.0.2.10", "2001:db8::10")))

    private fun stub(respond: (ByteArray, Boolean) -> ByteArray?): DnsStubServer =
        DnsStubServer { query, overTcp ->
            asked.add(query to overTcp)
            respond(query, overTcp)
        }.also(open::add)

    private fun plain(vararg entries: String, limitMs: Long = 20_000): Dns =
        NameLookup.plain(entries.map(DnsTlsServer::parse)).forOneRun(limitMs)

    private fun Dns.find(name: String = HOST): List<String> = lookup(name).map { it.hostAddress!! }

    private fun assertFails(dns: Dns, vararg texts: String, name: String = HOST): NameLookupException {
        val failure = assertThrows(NameLookupException::class.java) { dns.lookup(name) }
        texts.forEach { assertTrue("'${failure.message}' says '$it'", failure.message!!.contains(it)) }
        assertFalse(failure.message!!, failure.message!!.contains(name))
        return failure
    }

    private fun truncated(query: ByteArray) =
        DnsWire.replyTo(query, emptyList(), flags = DnsWire.FLAGS_OK or DnsWire.FLAG_TC)

    @Test
    fun plainLookupAsksOverUdp() {
        val server = stub { query, _ -> zoneAnswer(query) }
        assertEquals(listOf("192.0.2.10", "2001:db8:0:0:0:0:0:10"), plain("${server.address}#dns.example").find())
        assertEquals(listOf(DnsWire.TYPE_A, DnsWire.TYPE_AAAA), asked.map { DnsWire.queriedType(it.first) })
        assertTrue("only UDP is used", asked.none { it.second })
    }

    @Test
    fun plainLookupAsksForNoClientSubnet() {
        val server = stub { query, _ -> zoneAnswer(query) }
        plain(server.address).find()
        // The query ends with option 8 (RFC 7871): four bytes, the address family, prefix length 0.
        asked.forEachIndexed { index, (query, _) ->
            val additional = DnsWire.additionalOf(query)
            val family = if (index == 0) 1 else 2
            assertArrayEquals(
                byteArrayOf(0, 8, 0, 4, 0, family.toByte(), 0, 0),
                additional.copyOfRange(additional.size - 8, additional.size)
            )
        }
    }

    @Test
    fun truncatedAnswer_isAskedForOverTcp() {
        val server = stub { query, overTcp -> if (overTcp) zoneAnswer(query) else truncated(query) }
        assertEquals(listOf("192.0.2.10", "2001:db8:0:0:0:0:0:10"), plain(server.address).find())
        assertEquals(listOf(false, true, false, true), asked.map { it.second })
    }

    @Test
    fun answerTruncatedOverTcpToo_isRefused() {
        val server = stub { query, _ -> truncated(query) }
        assertFails(plain(server.address), server.address, "cannot be used")
    }

    @Test
    fun unknownName_failsNamingTheServerAndTheSetting() {
        val server = stub { query, _ -> zoneAnswer(query) }
        assertFails(
            plain(server.address), server.address, "private network", "proxy", "can be chosen in Settings",
            name = "absent.example.test"
        )
        assertEquals("AAAA is not asked for a name that does not exist", 1, asked.size)
    }

    @Test
    fun errorCode_endsTheLookupAtTheFirstServer() {
        val failing = stub { query, _ ->
            DnsWire.replyTo(query, emptyList(), flags = DnsWire.FLAGS_OK or DnsWire.RCODE_SERVER_FAILURE)
        }
        val second = stub { query, _ -> zoneAnswer(query) }
        assertFails(plain(failing.address, second.address), failing.address, "error code 2")
        assertEquals(1, asked.size)
    }

    @Test
    fun noAnswer_failsWithinTheLimit() {
        val server = stub { _, _ -> null }
        val start = System.nanoTime()
        assertFails(plain(server.address, limitMs = 400), server.address, "did not answer")
        val tookMs = (System.nanoTime() - start) / 1_000_000
        assertTrue("took $tookMs ms", tookMs in 300..5_000)
    }

    @Test
    fun noAnswerOverTcp_failsWithinTheLimit() {
        val server = stub { query, overTcp -> if (overTcp) { Thread.sleep(3_000); null } else truncated(query) }
        val start = System.nanoTime()
        assertFails(plain(server.address, limitMs = 400), server.address, "over TCP")
        assertTrue((System.nanoTime() - start) / 1_000_000 < 2_500)
    }

    @Test
    fun serverWithoutAnAnswer_theNextOneIsAsked() {
        val silent = stub { _, _ -> null }
        val second = stub { query, _ -> zoneAnswer(query) }
        // The share of the silent server ends before the query would be sent again.
        val dns = plain(silent.address, second.address, limitMs = 1_800)
        assertEquals(listOf("192.0.2.10", "2001:db8:0:0:0:0:0:10"), dns.find())
        assertEquals("the silent server is asked once", 3, asked.size)
    }

    @Test
    fun lostDatagram_isSentAgain() {
        val server = stub { query, _ -> if (asked.size == 1) null else zoneAnswer(query) }
        assertEquals(listOf("192.0.2.10", "2001:db8:0:0:0:0:0:10"), plain(server.address).find())
        assertEquals(3, asked.size)
        assertArrayEquals("the same bytes", asked[0].first, asked[1].first)
        assertTrue("only UDP is used", asked.none { it.second })
    }

    @Test
    fun serverThatNeverAnswers_isAskedAgainBeforeTheNextOne() {
        val order = CopyOnWriteArrayList<String>()
        val silent = stub { _, _ -> order.add("silent"); null }
        val second = stub { query, _ -> order.add("second"); zoneAnswer(query) }
        val dns = plain(silent.address, second.address, limitMs = 5_000)
        assertEquals(listOf("192.0.2.10", "2001:db8:0:0:0:0:0:10"), dns.find())
        assertEquals(listOf("silent", "silent", "second", "second"), order)
        assertArrayEquals("the same bytes", asked[0].first, asked[1].first)
    }

    @Test
    fun queryIsSentAgainFromTheSameSocketUntilTheDeadline() {
        val server = DatagramSocket(0, InetAddress.getLoopbackAddress()).also(open::add)
        val other = DatagramSocket(0, InetAddress.getLoopbackAddress()).also(open::add)
        val received = CopyOnWriteArrayList<Pair<Int, ByteArray>>()
        Thread {
            runCatching {
                while (true) {
                    val packet = DatagramPacket(ByteArray(4096), 4096)
                    server.receive(packet)
                    received.add(packet.port to packet.data.copyOf(packet.length))
                    if (received.size == 1) keepSending(other, packet.port)
                }
            }
        }.apply { isDaemon = true }.start()

        val query = byteArrayOf(1, 2, 3)
        val address = InetSocketAddress(InetAddress.getLoopbackAddress(), server.localPort)
        val start = System.nanoTime()
        assertThrows(SocketTimeoutException::class.java) {
            PlainDnsExchange.overUdp(address, query, Deadline.after(1_500), firstWaitMs = 200, laterWaitMs = 400)
        }
        val tookMs = (System.nanoTime() - start) / 1_000_000
        assertTrue("took $tookMs ms", tookMs in 1_400..5_000)
        // Sent at 0, 200, 600, 1000 and 1400 ms; a slow machine may miss the last ones.
        assertTrue("sent ${received.size} times", received.size in 3..5)
        assertEquals("one socket", 1, received.map { it.first }.distinct().size)
        received.forEach { assertArrayEquals(query, it.second) }
    }

    @Test
    fun datagramsFromAnotherSender_doNotMoveTheEndOfTheWait() {
        // Not connected, so that the datagrams of the other sender get past the kernel.
        val socket = DatagramSocket(0, InetAddress.getLoopbackAddress()).also(open::add)
        val server = DatagramSocket(0, InetAddress.getLoopbackAddress()).also(open::add)
        val other = DatagramSocket(0, InetAddress.getLoopbackAddress()).also(open::add)
        val address = InetSocketAddress(InetAddress.getLoopbackAddress(), server.localPort)
        keepSending(other, socket.localPort)

        val start = System.nanoTime()
        assertNull(PlainDnsExchange.receiveFrom(address, socket, Deadline.after(500)))
        val tookMs = (System.nanoTime() - start) / 1_000_000
        assertTrue("took $tookMs ms", tookMs in 450..3_000)

        server.send(DatagramPacket(byteArrayOf(7), 1, InetAddress.getLoopbackAddress(), socket.localPort))
        assertArrayEquals(byteArrayOf(7), PlainDnsExchange.receiveFrom(address, socket, Deadline.after(20_000)))
    }

    /** Sends a datagram from [socket] to [port] every 20 ms until the end of the test. */
    private fun keepSending(socket: DatagramSocket, port: Int) {
        Thread {
            runCatching {
                while (true) {
                    socket.send(DatagramPacket(byteArrayOf(6, 6), 2, InetAddress.getLoopbackAddress(), port))
                    Thread.sleep(20)
                }
            }
        }.apply { isDaemon = true }.start()
    }

    @Test
    fun datagramFromAnotherPort_isNotRead() {
        val server = DatagramSocket(0, InetAddress.getLoopbackAddress()).also(open::add)
        val other = DatagramSocket(0, InetAddress.getLoopbackAddress()).also(open::add)
        val forged = DnsTlsStubServer.answering(mapOf(HOST to listOf("192.0.2.66")))
        Thread {
            runCatching {
                while (true) {
                    val packet = DatagramPacket(ByteArray(4096), 4096)
                    server.receive(packet)
                    val query = packet.data.copyOf(packet.length)
                    for ((socket, reply) in listOf(other to forged(query)!!, server to zoneAnswer(query)!!)) {
                        socket.send(DatagramPacket(reply, reply.size, packet.socketAddress))
                    }
                }
            }
        }.apply { isDaemon = true }.start()
        assertEquals(
            listOf("192.0.2.10", "2001:db8:0:0:0:0:0:10"),
            plain("127.0.0.1:${server.localPort}").find()
        )
    }

    @Test
    fun plainLookup_defaultPortIs53AndAGivenPortIsKept() {
        fun endpoint(entry: String) = DnsTlsServer.parse(entry).run { plainSocketAddress().port to plainText() }
        assertEquals(53 to "192.0.2.1", endpoint("192.0.2.1#dns.example"))
        assertEquals(853 to "192.0.2.1:853", endpoint("192.0.2.1:853"))
        assertEquals(5353 to "[2001:db8::1]:5353", endpoint("[2001:db8::1]:5353"))
    }

    @Test
    fun literalAddress_sendsNoQuery() {
        val server = stub { query, _ -> zoneAnswer(query) }
        assertEquals(listOf("192.0.2.7"), plain(server.address).find("192.0.2.7"))
        assertTrue(asked.isEmpty())
    }

    @Test
    fun phoneLookup_asksThePhonesResolverOnly() {
        val names = CopyOnWriteArrayList<String>()
        val dns = NameLookup.phone(Dns { name ->
            names.add(name)
            if (name != HOST) throw UnknownHostException(name)
            listOf(InetAddress.getByName("192.0.2.10"))
        }).forOneRun(5_000)
        assertEquals(listOf("192.0.2.10"), dns.find())
        assertFails(dns, "phone's resolver", "can be chosen in Settings", name = "absent.example.test")
        assertEquals(listOf(HOST, "absent.example.test"), names)
    }

    @Test
    fun phoneLookupThatDoesNotEnd_isLeftAtTheLimit() {
        val release = CountDownLatch(1)
        open.add(AutoCloseable { release.countDown() })
        val dns = NameLookup.phone(Dns { release.await(); emptyList() }).forOneRun(300)
        assertFails(dns, "phone's resolver did not answer in time")
    }

    // ------------------------------------------------- the lookup of the settings

    private val connectivity = mockk<ConnectivityManager>()
    private val context = mockk<Context> {
        every { getSystemService(ConnectivityManager::class.java) } returns connectivity
    }

    private fun privateDns(host: String?) = mockk<LinkProperties> { every { privateDnsServerName } returns host }

    /** A server over TLS that the platform does not trust, so that a connection to it shows that it was asked. */
    private fun untrustedServer(): DnsTlsStubServer {
        val identity = TestPki.selfSigned("dns.example.test", dnsNames = listOf("dns.example.test"))
        return DnsTlsStubServer(identity, respond = zoneAnswer).also(open::add)
    }

    private fun DnsTlsStubServer.entry() = "127.0.0.1:$port#dns.example.test"

    @Test
    fun privateDnsServer_isReadFromTheActiveNetworkAtEachLookup() {
        val server = untrustedServer()
        val settings = BootstrapSettingsData(dnsServers = listOf(server.entry()))
        val dns = NameLookup.of(settings, context).forOneRun(20_000)

        // A host that is none shows that it was read: the lookup stops there.
        every { connectivity.activeNetwork } returns mockk()
        every { connectivity.getLinkProperties(any()) } returns privateDns("first host")
        assertFails(dns, "Private DNS server 'first host'")
        every { connectivity.getLinkProperties(any()) } returns privateDns("second host")
        assertFails(dns, "Private DNS server 'second host'")
        assertEquals("the server of the setting is not asked", 0, server.connections)
    }

    @Test
    fun withoutAPrivateDnsServer_theServersOfTheSettingAreAsked() {
        val server = untrustedServer()
        val dns = NameLookup.of(BootstrapSettingsData(dnsServers = listOf(server.entry())), context).forOneRun(20_000)

        every { connectivity.activeNetwork } returns mockk()
        every { connectivity.getLinkProperties(any()) } returns privateDns(null)
        assertFails(dns, server.entry(), "not trusted")
        assertEquals(1, server.connections)
    }

    @Test
    fun privateDnsServerThatCannotBeRead_failsTheLookup() {
        val server = untrustedServer()
        val dns = NameLookup.of(BootstrapSettingsData(dnsServers = listOf(server.entry())), context).forOneRun(20_000)
        every { connectivity.activeNetwork } throws SecurityException("not allowed")
        assertFails(dns, "Private DNS server could not be read")
        every { connectivity.activeNetwork } returns null
        assertFails(dns, "Private DNS server could not be read")
        every { connectivity.activeNetwork } returns mockk()
        every { connectivity.getLinkProperties(any()) } returns null
        assertFails(dns, "Private DNS server could not be read")
        assertEquals(0, server.connections)
    }

    @Test
    fun unreadableStoredServer_failsNamingTheSettingAndAsksNobody() {
        val server = stub { query, _ -> zoneAnswer(query) }
        val phone = NameLookup.phone(Dns { throw AssertionError("the phone's resolver was asked") })
        listOf(NameLookupChoice.TLS, NameLookupChoice.PLAIN).forEach { choice ->
            val settings = BootstrapSettingsData(nameLookup = choice, dnsServers = listOf(server.address, "no address"))
            val noPrivateDns = { throw AssertionError("Private DNS was read") }
            val lookup = NameLookup.of(settings, noPrivateDns, phone)
            val failure = assertThrows(NameLookupException::class.java) { lookup.forOneRun(5_000).lookup(HOST) }
            assertTrue(failure.message, failure.message!!.contains("the setting \"DNS servers\""))
        }
        assertTrue(asked.isEmpty())
    }

    @Test
    fun plainChoice_asksTheServersOfTheSetting() {
        val server = stub { query, _ -> zoneAnswer(query) }
        val settings = BootstrapSettingsData(nameLookup = NameLookupChoice.PLAIN, dnsServers = listOf(server.address))
        assertEquals(listOf("192.0.2.10", "2001:db8:0:0:0:0:0:10"), NameLookup.of(settings, context).forOneRun(5_000).find())
        assertEquals(2, asked.size)
    }

    private companion object {
        const val HOST = "ca.example.test"
    }
}
