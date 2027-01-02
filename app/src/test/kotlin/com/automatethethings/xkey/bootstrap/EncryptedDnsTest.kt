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

import com.automatethethings.xkey.testing.ReleaseMocks
import io.mockk.every
import io.mockk.mockk
import io.mockk.verify
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.math.BigInteger
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.net.SocketTimeoutException
import java.net.UnknownHostException
import java.security.SecureRandom
import java.util.Date
import java.util.Random
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import javax.net.ssl.SSLParameters
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.GeneralName
import org.bouncycastle.asn1.x509.GeneralNames
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertSame
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.Timeout

/**
 * [EncryptedDns] against loopback DNS-over-TLS servers that complete a real
 * handshake. Each failure has to be an [EncryptedDnsException] that names the
 * server, with nothing sent to another one.
 */
class EncryptedDnsTest {

    @get:Rule
    val releaseMocks = ReleaseMocks()

    @get:Rule
    val timeout: Timeout = Timeout(120, TimeUnit.SECONDS)

    private val closeables = mutableListOf<AutoCloseable>()

    @After
    fun tearDown() {
        closeables.forEach { runCatching { it.close() } }
    }

    private val identity = TestPki.selfSigned(DNS_NAME, dnsNames = listOf(DNS_NAME))
    private val zone = DnsTlsStubServer.answering(
        mapOf(
            HOST to listOf("2001:db8::10", "192.0.2.10", "192.0.2.11"),
            "v6.example.test" to listOf("2001:db8::20"),
            "empty.example.test" to emptyList()
        )
    )

    private fun stub(
        identity: TestCertificate = this.identity,
        version: String = "TLSv1.3",
        bytePauseMs: Long = 0,
        respond: (ByteArray) -> ByteArray? = zone
    ) = DnsTlsStubServer(identity, version, bytePauseMs, respond).also { closeables.add(it) }

    private fun entry(port: Int, address: String = "127.0.0.1", name: String? = DNS_NAME): String =
        "$address:$port" + if (name == null) "" else "#$name"

    private fun dns(
        vararg entries: String,
        trusted: List<TestCertificate> = listOf(identity),
        factory: SSLSocketFactory = DnsTlsStubServer.trusting(*trusted.map { it.certificate }.toTypedArray()),
        limitMs: Long = 20_000,
        privateDnsHost: () -> String? = { null },
        privateDnsPort: Int = 853,
        findPrivateDnsHost: (String) -> List<InetAddress> = { throw AssertionError("looked up $it") }
    ) = EncryptedDns(
        entries.map(DnsTlsServer::parse), privateDnsHost, limitMs, factory, privateDnsPort,
        PlatformLookups(resolve = findPrivateDnsHost)
    )

    private fun addresses(vararg literals: String): List<InetAddress> = literals.map(InetAddress::getByName)

    /** Looks [name] up, which has to fail with a message that names [server]. */
    private fun assertFails(dns: EncryptedDns, server: String, name: String = HOST): EncryptedDnsException {
        val failure = assertThrows(UnknownHostException::class.java) { dns.lookup(name) }
        assertTrue("$failure", failure is EncryptedDnsException)
        assertTrue("'${failure.message}' names $server", failure.message!!.contains(server))
        return failure as EncryptedDnsException
    }

    private fun assertSays(text: String, failure: Exception) =
        assertTrue("'${failure.message}' says '$text'", failure.message!!.contains(text))

    // ------------------------------------------------------------- lookups

    @Test
    fun looksUpAddressesOverTls13() {
        val server = stub()
        assertEquals(
            addresses("192.0.2.10", "192.0.2.11", "2001:db8::10"),
            dns(entry(server.port)).lookup(HOST)
        )
        assertEquals(listOf("$HOST.", "$HOST."), server.queriedNames)
        assertEquals(listOf(DnsWire.TYPE_A, DnsWire.TYPE_AAAA), server.queries.map(DnsWire::queriedType))
        assertEquals("one connection for each query", 2, server.connections)
        assertEquals(listOf(DNS_NAME, DNS_NAME), server.serverNames)
    }

    @Test
    fun followsACnameToTheAddress() {
        val server = stub { query ->
            val type = DnsWire.queriedType(query)
            val address = if (type == DnsWire.TYPE_A) "192.0.2.30" else "2001:db8::30"
            DnsWire.replyTo(
                query,
                listOf(
                    DnsAnswer("$HOST.", DnsWire.TYPE_CNAME, DnsWire.encodeName("alias.example.test")),
                    DnsAnswer("alias.example.test.", type, InetAddress.getByName(address).address)
                )
            )
        }
        assertEquals(addresses("192.0.2.30", "2001:db8::30"), dns(entry(server.port)).lookup(HOST))
    }

    @Test
    fun aNameWithOneKindOfAddressIsFound() {
        val server = stub()
        assertEquals(addresses("2001:db8::20"), dns(entry(server.port)).lookup("V6.example.test."))
    }

    @Test
    fun anAddressGivenTwiceIsReturnedOnce() {
        val server = stub(
            respond = DnsTlsStubServer.answering(mapOf(HOST to listOf("192.0.2.1", "192.0.2.1")))
        )
        assertEquals(addresses("192.0.2.1"), dns(entry(server.port)).lookup(HOST))
    }

    @Test
    fun literalAddress_sendsNoQuery() {
        val server = stub()
        val dns = dns(entry(server.port), privateDnsHost = { throw AssertionError("not needed") })
        assertEquals(addresses("192.0.2.77"), dns.lookup("192.0.2.77"))
        assertEquals(addresses("2001:db8::77"), dns.lookup("2001:db8::77"))
        assertEquals(0, server.connections)
    }

    @Test
    fun queryAsksForNoClientSubnet() {
        val server = stub()
        dns(entry(server.port)).lookup(HOST)
        // The OPT record: root name, type 41, payload size 4096, no extended code, version 0, no
        // flags; then option 8 with length 4: the family, source prefix length 0, scope 0, no address.
        fun opt(family: Int) = byteArrayOf(0, 0, 41, 0x10, 0, 0, 0, 0, 0, 0, 8, 0, 8, 0, 4, 0, family.toByte(), 0, 0)
        val (a, aaaa) = server.queries
        assertArrayEquals(opt(family = 1), DnsWire.additionalOf(a))
        assertArrayEquals(opt(family = 2), DnsWire.additionalOf(aaaa))
    }

    @Test
    fun withoutServersTheDefaultOnesAreNamed() {
        assertEquals(
            listOf("8.8.8.8", "8.8.4.4", "2001:4860:4860::8888", "2001:4860:4860::8844").map { "$it#dns.google" },
            EncryptedDns.DEFAULT_SERVERS.map { it.toString() }
        )
        assertFails(dns(factory = noTls13Factory(mockk())), "8.8.8.8#dns.google")
    }

    // ---------------------------------------------- the server's identity and TLS

    @Test
    fun wrongCertificateName_refusedAndNothingElseSent() {
        val other = TestPki.selfSigned("other.example.test", dnsNames = listOf("other.example.test"))
        val wrong = stub(other)
        val right = stub()
        val dns = dns(entry(wrong.port), entry(right.port), trusted = listOf(other, identity))

        assertSays("certificate", assertFails(dns, entry(wrong.port)))
        assertEquals(1, wrong.connections)
        assertEquals(emptyList<String>(), wrong.queriedNames)
        assertEquals("the next address is not asked", 0, right.connections)
    }

    @Test
    fun anUntrustedCertificateIsRefused() {
        val server = stub()
        val dns = dns(entry(server.port), trusted = listOf(TestPki.selfSigned(DNS_NAME, listOf(DNS_NAME))))
        assertSays("certificate", assertFails(dns, entry(server.port)))
        assertEquals(emptyList<String>(), server.queriedNames)
    }

    @Test
    fun withoutANameTheCertificateMustCarryTheAddress() {
        val withAddress = addressCertificate("127.0.0.1")
        val server = stub(withAddress)
        assertEquals(3, dns(entry(server.port, name = null), trusted = listOf(withAddress)).lookup(HOST).size)
        assertEquals("an address is not sent as server name", emptyList<String>(), server.serverNames)

        val named = stub()
        assertSays("certificate", assertFails(dns(entry(named.port, name = null)), entry(named.port, name = null)))
        val otherAddress = addressCertificate("127.0.0.9")
        val moved = stub(otherAddress)
        assertFails(
            dns(entry(moved.port, name = null), trusted = listOf(otherAddress)),
            entry(moved.port, name = null)
        )
        assertEquals(emptyList<String>(), named.queriedNames + moved.queriedNames)
    }

    @Test
    fun aCertificateForTheAddressDoesNotStandInForTheName() {
        val withAddress = addressCertificate("127.0.0.1")
        val server = stub(withAddress)
        assertSays("certificate", assertFails(dns(entry(server.port), trusted = listOf(withAddress)), entry(server.port)))
        assertEquals(emptyList<String>(), server.queriedNames)
    }

    @Test
    fun tls12OnlyServer_refused() {
        val old = stub(version = "TLSv1.2")
        val right = stub()
        assertSays("TLS 1.3", assertFails(dns(entry(old.port), entry(right.port)), entry(old.port)))
        assertEquals(1, old.connections)
        assertEquals(emptyList<String>(), old.queriedNames)
        assertEquals(0, right.connections)
    }

    @Test
    fun aPhoneWithoutTls13DoesNotConnect() {
        val socket = mockk<SSLSocket>()
        val server = stub()
        val failure = assertFails(dns(entry(server.port), factory = noTls13Factory(socket)), entry(server.port))
        assertSays("this Android version does not support", failure)
        verify(exactly = 0) { socket.connect(any()) }
        verify(exactly = 0) { socket.connect(any(), any()) }
        verify(exactly = 0) { socket.startHandshake() }
        assertEquals(0, server.connections)
    }

    // ---------------------------------------------------- reaching the server

    @Test
    fun unreachableServer_failsNamingTheServer() {
        val first = entry(unusedPort())
        val second = entry(unusedPort(), address = "127.0.0.2")
        val failure = assertFails(dns(first, second), first)
        assertSays(second, failure)
        assertSays("cannot be reached", failure)
    }

    @Test
    fun triesTheNextAddressOfTheSameServer() {
        val server = stub()
        // The stub listens on 127.0.0.1 only, so its port is closed on the first address.
        val dns = dns(entry(server.port, address = "127.0.0.2"), entry(server.port))
        assertEquals(3, dns.lookup(HOST).size)
        assertEquals(2, server.connections)
    }

    // ------------------------------------------------------------ time limit

    @Test
    fun aServerThatSendsSlowlyEndsAtTheLimit() {
        val slow = stub(bytePauseMs = 400)
        val right = stub()
        assertEndsInTime { assertSays("in time", assertFails(dns(entry(slow.port), entry(right.port), limitMs = 1_500), entry(slow.port))) }
        assertEquals(0, right.connections)
    }

    @Test
    fun aServerThatNeverAnswersEndsAtTheLimit() {
        val silent = stub { null }
        val right = stub()
        assertEndsInTime { assertSays("in time", assertFails(dns(entry(silent.port), entry(right.port), limitMs = 1_500), entry(silent.port))) }
        assertEquals(0, right.connections)
    }

    @Test
    fun aHandshakeThatDoesNotEndIsCutAtTheLimit() {
        // One server sends nothing, the other the start of a long record, a byte at a time.
        val recordHead = byteArrayOf(22, 3, 3, 0x40, 0)
        listOf<(Socket) -> Unit>(
            { it.getInputStream().readBytes() },
            { socket ->
                var sent = 0
                while (true) {
                    socket.getOutputStream().write(recordHead.getOrElse(sent++) { 2 }.toInt())
                    Thread.sleep(300)
                }
            }
        ).forEach { behaviour ->
            val port = rawServer(behaviour)
            assertEndsInTime { assertSays("in time", assertFails(dns(entry(port), limitMs = 1_000), entry(port))) }
        }
    }

    @Test
    fun oneDeadlineBoundsTheLookupsOfARun() {
        val server = stub()
        val dns = dns(entry(server.port))
        val run = dns.forOneRun(50)
        Thread.sleep(100)
        assertFails(run, entry(server.port))
        assertEquals("nothing is sent after the deadline", 0, server.connections)

        assertEquals("a new run has its own deadline", 3, dns.forOneRun().lookup(HOST).size)
    }

    // --------------------------------------------------------------- answers

    @Test
    fun unknownName_failsNamingTheServer() {
        val server = stub()
        val dns = dns(entry(server.port))
        val failure = assertFails(dns, entry(server.port), "absent.example.test")
        assertSays("private network", failure)
        assertFalse(failure.message!!, failure.message!!.contains("absent"))
        assertEquals("AAAA is not asked for a name that does not exist", 1, server.queries.size)

        assertSays("private network", assertFails(dns, entry(server.port), "empty.example.test"))
        assertEquals(3, server.queries.size)
    }

    @Test
    fun anAnswerThatDoesNotFitTheQueryIsRefused() {
        val right = stub()
        fun address(owner: String = "$HOST.", size: Int = 4, rrClass: Int = DnsWire.CLASS_IN) =
            listOf(DnsAnswer(owner, DnsWire.TYPE_A, ByteArray(size) { 9 }, rrClass))

        val cases = mapOf<String, (ByteArray) -> ByteArray>(
            "another ID" to { q -> DnsWire.replyTo(q, address()).also { it[0] = (it[0] + 1).toByte() } },
            "no response flag" to { q -> DnsWire.replyTo(q, address(), flags = DnsWire.FLAG_RD) },
            "another question" to { q -> DnsWire.replyTo(q, address()).also { it[13] = 'x'.code.toByte() } },
            "two questions" to { q -> DnsWire.replyTo(q, address(), questionCount = 2) },
            "no question" to { q -> DnsWire.replyTo(q, address(), questionCount = 0) },
            "another owner" to { q -> DnsWire.replyTo(q, address(owner = "other.example.test.")) },
            "class CH" to { q -> DnsWire.replyTo(q, address(rrClass = DnsWire.CLASS_CH)) },
            "3 bytes" to { q -> DnsWire.replyTo(q, address(size = 3)) },
            "5 bytes" to { q -> DnsWire.replyTo(q, address(size = 5)) },
            "a record too few" to { q -> DnsWire.replyTo(q, address(), answerCount = 2) },
            "cut short" to { q -> DnsWire.replyTo(q, address()).let { it.copyOf(it.size - 2) } },
            "header only in part" to { q -> DnsWire.replyTo(q, address()).copyOf(7) },
            "empty" to { ByteArray(0) },
            "truncation flag" to { q -> DnsWire.replyTo(q, address(), flags = DnsWire.FLAGS_OK or DnsWire.FLAG_TC) },
            "an unknown name of another question" to { q ->
                DnsWire.replyTo(q, emptyList(), flags = DnsWire.FLAGS_OK or DnsWire.RCODE_NAME_ERROR)
                    .also { it[13] = 'x'.code.toByte() }
            }
        )
        cases.forEach { (case, respond) ->
            val server = stub(respond = respond)
            val failure = assertFails(dns(entry(server.port), entry(right.port)), entry(server.port))
            assertTrue("$case: ${failure.message}", failure.message!!.contains("cannot be used"))
            assertEquals(case, 1, server.connections)
        }
        assertEquals(0, right.connections)
    }

    @Test
    fun anErrorCodeInEitherAnswerFailsTheLookup() {
        listOf(DnsWire.TYPE_A, DnsWire.TYPE_AAAA).forEach { failing ->
            val server = stub { query ->
                if (DnsWire.queriedType(query) == failing) {
                    DnsWire.replyTo(query, emptyList(), flags = DnsWire.FLAGS_OK or DnsWire.RCODE_SERVER_FAILURE)
                } else {
                    zone(query)
                }
            }
            assertSays("error code 2", assertFails(dns(entry(server.port)), entry(server.port)))
        }
    }

    /** The upper eight bits of the code stand in the OPT record: 1 and 0 make 16 (BADVERS). */
    @Test
    fun anExtendedErrorCodeInEitherAnswerFailsTheLookup() {
        val address = mapOf(DnsWire.TYPE_A to ByteArray(4) { 9 }, DnsWire.TYPE_AAAA to ByteArray(16) { 9 })
        fun respond(failing: Int, flags: Int) = { query: ByteArray ->
            val type = DnsWire.queriedType(query)
            DnsWire.replyTo(
                query,
                listOf(DnsAnswer("$HOST.", type, address.getValue(type))),
                flags = if (type == failing) flags else DnsWire.FLAGS_OK,
                additional = listOf(DnsWire.opt(extendedRcode = if (type == failing) 1 else 0))
            )
        }
        address.keys.forEach { failing ->
            val server = stub(respond = respond(failing, DnsWire.FLAGS_OK))
            assertSays("error code 16", assertFails(dns(entry(server.port)), entry(server.port)))
        }
        val notAnUnknownName = stub(
            respond = respond(DnsWire.TYPE_A, DnsWire.FLAGS_OK or DnsWire.RCODE_NAME_ERROR)
        )
        assertSays("error code 19", assertFails(dns(entry(notAnUnknownName.port)), entry(notAnUnknownName.port)))
        val fine = stub(respond = respond(failing = 0, flags = 0))
        assertEquals(2, dns(entry(fine.port)).lookup(HOST).size)
    }

    @Test
    fun anAnswerWithAMisplacedOptRecordIsRefused() {
        fun reply(query: ByteArray, additional: List<ByteArray>, more: List<DnsAnswer> = emptyList()) =
            DnsWire.replyTo(
                query, listOf(DnsAnswer("$HOST.", DnsWire.TYPE_A, ByteArray(4) { 9 })) + more, additional = additional
            )

        val cases = mapOf<String, (ByteArray) -> ByteArray>(
            "two OPT records" to { q -> reply(q, listOf(DnsWire.opt(), DnsWire.opt())) },
            "two OPT records, one with a code" to { q -> reply(q, listOf(DnsWire.opt(), DnsWire.opt(1))) },
            "an OPT record in the answer section" to { q ->
                reply(q, emptyList(), listOf(DnsAnswer("$HOST.", DnsWire.TYPE_OPT, ByteArray(0))))
            },
            "an OPT record with a name" to { q -> reply(q, listOf(byteArrayOf(1, 'a'.code.toByte()) + DnsWire.opt())) },
            "an OPT record cut short" to { q -> reply(q, listOf(DnsWire.opt().copyOf(9))) }
        )
        cases.forEach { (case, respond) -> assertCannotBeUsed(case, respond) }
    }

    @Test
    fun aCnameThatDoesNotFillItsRecordIsRefused() {
        val alias = "alias.example.test"
        fun reply(query: ByteArray, cname: ByteArray, owner: String = HOST) = DnsWire.replyTo(
            query,
            listOf(
                DnsAnswer("$owner.", DnsWire.TYPE_CNAME, cname),
                DnsAnswer("$alias.", DnsWire.TYPE_A, ByteArray(4) { 9 }),
                DnsAnswer("$HOST.", DnsWire.TYPE_A, ByteArray(4) { 8 })
            ).filter { owner == HOST || it.owner != "$alias." }
        )

        val cases = mapOf<String, (ByteArray) -> ByteArray>(
            "two bytes after the name" to { q -> reply(q, DnsWire.encodeName(alias) + byteArrayOf(0, 0)) },
            // Without data of its own, the name is read from the record that follows.
            "no name" to { q -> reply(q, ByteArray(0)) },
            "a name of another owner" to { q ->
                reply(q, DnsWire.encodeName(alias) + byteArrayOf(0), owner = "other.example.test")
            }
        )
        cases.forEach { (case, respond) -> assertCannotBeUsed(case, respond) }
    }

    private enum class Section { ANSWER, AUTHORITY, ADDITIONAL }

    /** A reply with the address of [owner] in the answer, [cname] in [section] and an OPT record at the end. */
    private fun replyWithCname(query: ByteArray, section: Section, cname: DnsAnswer, owner: String): ByteArray {
        val type = DnsWire.queriedType(query)
        val address = DnsAnswer("$owner.", type, ByteArray(if (type == DnsWire.TYPE_A) 4 else 16) { 9 })
        if (section == Section.ANSWER) {
            return DnsWire.replyTo(query, listOf(cname, address), additional = listOf(DnsWire.opt()))
        }
        val record = ByteArrayOutputStream().apply {
            write(DnsWire.encodeName(cname.owner))
            writeU16(cname.type)
            writeU16(cname.rrClass)
            repeat(2) { writeU16(0) } // TTL
            writeU16(cname.rdata.size)
            write(cname.rdata)
        }.toByteArray()
        val reply = DnsWire.replyTo(query, listOf(address), additional = listOf(record, DnsWire.opt()))
        if (section == Section.AUTHORITY) {
            reply[AUTHORITY_COUNT] = 1
            reply[ADDITIONAL_COUNT] = 1
        }
        return reply
    }

    /** The answer has the address of the queried name itself, so the CNAME alone is wrong. */
    private fun assertCnameHasToFillItsRecord(section: Section) {
        val name = DnsWire.encodeName("alias.example.test")
        mapOf(
            "two bytes after the name" to name + byteArrayOf(0, 0),
            "one byte after the name" to name + byteArrayOf(0),
            "a name cut short" to name.copyOf(name.size - 1),
            "no name" to ByteArray(0)
        ).forEach { (case, rdata) ->
            assertCannotBeUsed("$section: $case") { query ->
                replyWithCname(query, section, DnsAnswer("other.example.test.", DnsWire.TYPE_CNAME, rdata), HOST)
            }
        }
        val server = stub { query ->
            replyWithCname(query, section, DnsAnswer("other.example.test.", DnsWire.TYPE_CNAME, name), HOST)
        }
        assertEquals("$section: a CNAME that fits", 2, dns(entry(server.port)).lookup(HOST).size)
    }

    @Test
    fun aCnameOfTheAnswerSectionHasToFillItsRecord() = assertCnameHasToFillItsRecord(Section.ANSWER)

    @Test
    fun aCnameOfTheAuthoritySectionHasToFillItsRecord() = assertCnameHasToFillItsRecord(Section.AUTHORITY)

    @Test
    fun aCnameOfTheAdditionalSectionHasToFillItsRecord() = assertCnameHasToFillItsRecord(Section.ADDITIONAL)

    @Test
    fun onlyACnameOfTheAnswerSectionGivesAnotherOwner() {
        val alias = "alias.example.test"
        fun reply(query: ByteArray, section: Section) = replyWithCname(
            query, section, DnsAnswer("$HOST.", DnsWire.TYPE_CNAME, DnsWire.encodeName(alias)), owner = alias
        )
        val server = stub { query -> reply(query, Section.ANSWER) }
        assertEquals(2, dns(entry(server.port)).lookup(HOST).size)
        listOf(Section.AUTHORITY, Section.ADDITIONAL).forEach { section ->
            assertCannotBeUsed("$section") { query -> reply(query, section) }
        }
    }

    // ------------------------------------------------------ the response code

    /** The bytes change after the first reading, so a second look at the records would show. */
    @Test
    fun theRecordsAreReadOnceForTheResponseCode() {
        val query = DnsMessage.query(HOST, DnsRecordType.A, dnssecOk = false, hideClientSubnet = true)
        val address = DnsAnswer("$HOST.", DnsWire.TYPE_A, ByteArray(4) { 9 })
        mapOf(0 to 0, 1 to 16).forEach { (extended, code) ->
            val response = DnsWire.replyTo(query, listOf(address), additional = listOf(DnsWire.opt(extended)))
            val message = DnsMessage.open(response, query)
            assertEquals(code, message.rcode)
            response.fill(0xFF.toByte(), fromIndex = DnsMessage.HEADER_SIZE)
            repeat(3) { assertEquals(code, message.rcode) }
        }
    }

    @Test
    fun aMalformedMessageFailsWhenItsResponseCodeIsRead() {
        val query = DnsMessage.query(HOST, DnsRecordType.A, dnssecOk = false, hideClientSubnet = true)
        val address = DnsAnswer("$HOST.", DnsWire.TYPE_A, ByteArray(4) { 9 })
        listOf(
            DnsWire.replyTo(query, listOf(address), answerCount = 2),
            DnsWire.replyTo(query, listOf(address), questionCount = 0),
            DnsWire.replyTo(query, listOf(address), additional = listOf(DnsWire.opt(), DnsWire.opt()))
        ).forEach { response ->
            val message = DnsMessage.open(response, query)
            assertFalse(message.isTruncated)
            repeat(2) { assertThrows(DnsMessageException::class.java) { message.rcode } }
        }
    }

    @Test
    fun aCnameWithoutAnAddressIsAnUnknownName() {
        val server = stub { query ->
            DnsWire.replyTo(
                query,
                listOf(DnsAnswer("$HOST.", DnsWire.TYPE_CNAME, DnsWire.encodeName("alias.example.test")))
            )
        }
        assertSays("knows no address", assertFails(dns(entry(server.port)), entry(server.port)))
        assertEquals("the target is not asked for", setOf("$HOST."), server.queriedNames.toSet())
    }

    @Test
    fun aNameThatIsNoDnsNameIsNotAsked() {
        val server = stub()
        val dns = dns(entry(server.port))
        listOf(
            "", ".", "a..b", ".kms.example", "kms example", "k\u00e9ms.example", "fe80::1%wlan0", "[::1]",
            "a".repeat(64) + ".example", "a.".repeat(127) + "a"
        ).forEach { assertFails(dns, entry(server.port), it) }
        assertEquals(0, server.connections)
    }

    @Test
    fun changedAnswersGiveAddressesOrALookupFailure() {
        val random = Random(SEED)
        var found = 0
        var refused = 0
        val server = stub { query ->
            val message = checkNotNull(zone(query))
            if (random.nextInt(4) == 0) {
                ByteArray(random.nextInt(80)) { random.nextInt(256).toByte() }
            } else {
                repeat(1 + random.nextInt(2)) {
                    message[random.nextInt(message.size)] = random.nextInt(256).toByte()
                }
                message
            }
        }
        val dns = dns(entry(server.port))
        repeat(CHANGED_ANSWERS) { iteration ->
            try {
                assertTrue(dns.lookup(HOST).isNotEmpty())
                found++
            } catch (_: EncryptedDnsException) {
                refused++
            } catch (t: Throwable) {
                throw AssertionError("seed $SEED, lookup $iteration: threw $t", t)
            }
        }
        assertTrue("some answers were read", found > 0)
        assertTrue("some answers were refused", refused > 0)
    }

    // ----------------------------------------------------------- Private DNS

    private val privateIdentity = TestPki.selfSigned(PRIVATE_HOST, dnsNames = listOf(PRIVATE_HOST))

    private fun withPrivateDns(
        given: DnsTlsStubServer,
        port: Int,
        limitMs: Long = 20_000,
        host: () -> String? = { PRIVATE_HOST },
        find: (String) -> List<InetAddress> = { addresses("127.0.0.1") }
    ) = dns(
        entry(given.port),
        trusted = listOf(identity, privateIdentity),
        limitMs = limitMs,
        privateDnsHost = host,
        privateDnsPort = port,
        findPrivateDnsHost = find
    )

    @Test
    fun privateDnsHost_isUsedBeforeTheSetting() {
        val given = stub()
        val private = stub(privateIdentity, respond = DnsTlsStubServer.answering(mapOf(HOST to listOf("192.0.2.99"))))
        val found = CopyOnWriteArrayList<String>()
        val dns = withPrivateDns(given, private.port) { found.add(it); addresses("127.0.0.2", "127.0.0.1") }

        assertEquals(addresses("192.0.2.99"), dns.lookup(HOST))
        assertEquals(listOf(PRIVATE_HOST, PRIVATE_HOST), private.serverNames)
        assertEquals("only the host's own name goes to the platform", listOf(PRIVATE_HOST), found)
        assertEquals(0, given.connections)
    }

    @Test
    fun automaticPrivateDns_doesNotReplaceTheSetting() {
        val given = stub()
        val dns = withPrivateDns(given, unusedPort(), host = { null }) { throw AssertionError("looked up $it") }
        assertEquals(3, dns.lookup(HOST).size)
        assertEquals(2, given.connections)
    }

    @Test
    fun aPrivateDnsHostThatFailsIsNotReplaced() {
        val given = stub()
        val never = CountDownLatch(1)
        closeables.add(AutoCloseable { never.countDown() })
        val asGiven = stub() // Presents the certificate of the given server, not of the private host.

        listOf(
            "certificate" to withPrivateDns(given, asGiven.port),
            "cannot be reached" to withPrivateDns(given, unusedPort()),
            "could not be found" to withPrivateDns(given, 853) { throw UnknownHostException(it) },
            "could not be found" to withPrivateDns(given, 853) { emptyList() },
            "could not be found" to withPrivateDns(given, 853, limitMs = 500) { never.await(); emptyList() },
            "certificate" to withPrivateDns(given, asGiven.port, host = { "$PRIVATE_HOST." })
        ).forEach { (text, dns) -> assertSays(text, assertFails(dns, PRIVATE_HOST)) }
        assertEquals(emptyList<String>(), asGiven.queriedNames)

        listOf("", " ", "private example", "192.0.2.1", "a..b").forEach { host ->
            val dns = withPrivateDns(given, 853, host = { host }) { throw AssertionError("looked up $it") }
            assertFails(dns, "Private DNS server '$host'")
        }
        val cause = SecurityException("not allowed")
        val failure = assertFails(withPrivateDns(given, 853, host = { throw cause }), "Private DNS server")
        assertSame(cause, failure.cause)
        assertEquals("the given server is not asked", 0, given.connections)
    }

    // ------------------------------------------- lookups by the platform

    /** A lookup by the platform that is held until [release]; it cannot be stopped from outside. */
    private inner class HeldLookup {
        val threads = CopyOnWriteArrayList<Thread>()
        private val held = CountDownLatch(1).also { latch -> closeables.add(AutoCloseable { latch.countDown() }) }

        fun find(host: String): List<InetAddress> {
            threads.add(Thread.currentThread())
            held.await(30, TimeUnit.SECONDS)
            return listOf(InetAddress.getByAddress(host, byteArrayOf(127, 0, 0, 1)))
        }

        fun release() {
            held.countDown()
            threads.forEach { it.join(10_000) }
        }
    }

    @Test
    fun heldLookupsOfThePrivateDnsHostStayWithinTheLimit() {
        val given = stub()
        val private = stub(privateIdentity)
        val lookup = HeldLookup()
        val dns = withPrivateDns(given, private.port, limitMs = 100, find = lookup::find)

        // Each download has a deadline of its own and shares the places.
        repeat(PlatformLookups.MAX_OUTSTANDING + 4) {
            assertEndsInTime { assertSays("could not be found", assertFails(dns.forOneRun(), PRIVATE_HOST)) }
        }
        assertEquals(PlatformLookups.MAX_OUTSTANDING, lookup.threads.size)
        assertTrue("no thread keeps the app alive", lookup.threads.all { it.isDaemon })
        assertEquals(0, given.connections + private.connections)

        lookup.release()
        assertEquals("a lookup that ended gives its place back", 3, dns.forOneRun(20_000).lookup(HOST).size)
        assertEquals(0, given.connections)
    }

    @Test
    fun aHeldLookupOfTheDaneSwitchsServerEndsAtItsTimeLimit() {
        val server = stub { query ->
            DnsWire.replyTo(query, listOf(DnsAnswer(DnsWire.queriedName(query), DnsWire.TYPE_TLSA, ByteArray(35) { 1 })))
        }
        val lookup = HeldLookup()
        val lookups = PlatformLookups(resolve = lookup::find)
        fun ask(timeoutMs: Int) = DnsTlsaResolver(
            dnsServer = "$DNS_NAME:${server.port}",
            dnsOverTls = true,
            requireDnssec = false,
            timeoutMs = timeoutMs,
            tlsSocketFactory = DnsTlsStubServer.trusting(identity.certificate),
            platformLookups = lookups
        ).lookupTlsa(HOST, 443)

        repeat(PlatformLookups.MAX_OUTSTANDING + 2) {
            val start = System.nanoTime()
            assertThrows(SocketTimeoutException::class.java) { ask(timeoutMs = 300) }
            val elapsedMs = (System.nanoTime() - start) / 1_000_000
            assertTrue("ended after $elapsedMs ms", elapsedMs in 250..5_000)
        }
        assertEquals(PlatformLookups.MAX_OUTSTANDING, lookup.threads.size)
        assertEquals("no connection without an address", 0, server.connections)

        lookup.release()
        assertEquals(1, ask(timeoutMs = 20_000).size)
        assertEquals(listOf(DNS_NAME), server.serverNames)
    }

    @Test
    fun aPlatformLookupThatFailsGivesItsPlaceBack() {
        val lookups = PlatformLookups(limit = 1) { throw UnknownHostException(it) }
        repeat(3) {
            val failure = assertThrows(UnknownHostException::class.java) { lookups.find(HOST, Deadline.after(20_000)) }
            assertEquals(HOST, failure.message)
        }
    }

    // --------------------------------------------------------------- helpers

    private fun assertCannotBeUsed(case: String, respond: (ByteArray) -> ByteArray) {
        val server = stub(respond = respond)
        val dns = dns(entry(server.port))
        val failure = assertThrows("$case is refused", EncryptedDnsException::class.java) { dns.lookup(HOST) }
        assertEquals(
            case,
            "DNS server ${entry(server.port)} sent an answer that cannot be used. " +
                "Another DNS server or the phone's resolver can be chosen in Settings",
            failure.message
        )
        assertEquals(case, 1, server.connections)
    }

    private fun assertEndsInTime(block: () -> Unit) {
        val start = System.nanoTime()
        block()
        val seconds = (System.nanoTime() - start) / 1_000_000_000
        assertTrue("ended after $seconds s", seconds < 15)
    }

    private fun unusedPort(): Int = DnsStubServer.unusedAddress().substringAfter(':').toInt()

    /** A TCP server that hands each connection to [behaviour] until the client is gone. */
    private fun rawServer(behaviour: (Socket) -> Unit): Int {
        val server = ServerSocket(0, 4, InetAddress.getLoopbackAddress()).also { closeables.add(it) }
        Thread {
            while (true) {
                val socket = try {
                    server.accept()
                } catch (_: IOException) {
                    break
                }
                runCatching { socket.use(behaviour) }
            }
        }.apply { isDaemon = true }.start()
        return server.localPort
    }

    /** Makes [socket] one that, like some platform providers, has no TLS 1.3. */
    private fun noTls13Factory(socket: SSLSocket): SSLSocketFactory {
        every { socket.sslParameters } returns SSLParameters()
        every { socket.sslParameters = any() } returns Unit
        every { socket.supportedProtocols } returns arrayOf("TLSv1.2")
        every { socket.close() } returns Unit
        return mockk { every { createSocket() } returns socket }
    }

    /** A self-signed certificate that carries [address] and no name. */
    private fun addressCertificate(address: String): TestCertificate {
        val keyPair = TestPki.ecKeyPair()
        val subject = X500Name("CN=DNS Loopback")
        val now = System.currentTimeMillis()
        val holder = JcaX509v3CertificateBuilder(
            subject, BigInteger(64, SecureRandom()), Date(now - 86_400_000L), Date(now + 86_400_000L), subject, keyPair.public
        )
            .addExtension(
                Extension.subjectAlternativeName, false, GeneralNames(GeneralName(GeneralName.iPAddress, address))
            )
            .build(JcaContentSignerBuilder("SHA256withECDSA").build(keyPair.private))
        return TestCertificate(JcaX509CertificateConverter().getCertificate(holder), keyPair, subject)
    }

    private companion object {
        const val DNS_NAME = "dns.example.test"
        const val PRIVATE_HOST = "private-dns.example.test"
        const val HOST = "kms.example.test"
        const val SEED = 860L
        const val CHANGED_ANSWERS = 150

        /** The low bytes of NSCOUNT and ARCOUNT in the header. */
        const val AUTHORITY_COUNT = 9
        const val ADDITIONAL_COUNT = 11
    }
}
