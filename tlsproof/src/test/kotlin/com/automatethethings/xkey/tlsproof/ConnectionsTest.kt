package com.automatethethings.xkey.tlsproof

import java.security.PrivateKey
import java.util.concurrent.TimeoutException
import javax.net.ssl.SSLEngine
import javax.net.ssl.SSLSocket
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

/** The engine loop, the certificates and what a run records, on the JDK's TLS 1.3. */
class ConnectionsTest {

    /** Stands for the platform's exporter: a hash of what is asked and of the session's cipher suite. */
    private class Hashes(private val socketSalt: String = "") : ExporterSource {
        override fun supports(engine: SSLEngine) = true
        override fun of(engine: SSLEngine): Exporter = { label, context, length ->
            if (engine.session.cipherSuite.contains("NULL_WITH")) null else value(label, context, length, "")
        }

        override fun of(socket: SSLSocket): Exporter = { label, context, length ->
            value(label, context, length, socketSalt)
        }

        private fun value(label: String, context: ByteArray?, length: Int, salt: String): ByteArray {
            val input = label.toByteArray() + (context ?: ByteArray(0)) + salt.toByteArray()
            return (Exporters.sha256(input) + Exporters.sha256(input)).copyOf(length)
        }
    }

    private val own = Identity.inMemory()
    private val peer = Identity.inMemory()

    private fun side(identity: Identity, expected: Identity) =
        Connections.Side(Tls.context(identity, Exporters.sha256(expected.spki)), identity)

    @Suppress("UNCHECKED_CAST")
    private fun exporters(found: Findings) = found.snapshot()["exporters"] as List<Map<String, Any>>

    @Test
    fun `engine to engine, in both roles and at every MTU`() {
        for (client in listOf(true, false)) for (mtu in FragmentCount.MTUS) {
            val found = Findings()
            val values = Connections.engineToEngine(side(own, peer), side(peer, own), client, mtu, Hashes(), found)
            val run = found.snapshot()
            assertEquals("TLSv1.3", run["protocol"])
            assertEquals("x25519", run["group_server_hello"])
            assertEquals(false, run["resumed"])
            assertEquals("null", run["exporter_before_handshake"])
            assertTrue((run["connect_to_finished_ms"] as Double) > 0)
            val sizes = run["flights_out"] as List<*>
            assertEquals(sizes.sumOf { FragmentCount.messages(it as Int, mtu) }, run["messages_out"])
            assertEquals(sizes.sumOf { it as Int }, run["bytes_out"])
            val fromServer = run[if (client) "flights_in" else "flights_out"] as List<*>
            assertEquals(fromServer[0], run["first_server_flight_bytes"])
            assertEquals(8, values.size)
            assertEquals(8, exporters(found).size)
            for (value in exporters(found)) {
                assertEquals("$value", true, value["present"])
                assertEquals("$value", true, value["equal_to_peer"])
            }
        }
    }

    @Test
    fun `engine to socket, in both roles`() {
        for (client in listOf(true, false)) {
            val found = Findings()
            Connections.engineToSocket(side(own, peer), side(peer, own), client, 20_000, Hashes(), found)
            val run = found.snapshot()
            assertEquals("TLSv1.3", run["protocol"])
            assertEquals("none", run["peer_error"])
            assertEquals(ResultFile.NOT_APPLICABLE, run["mtu"])
            assertEquals("x25519", run["group_server_hello"])
            assertTrue(exporters(found).all { it["equal_to_peer"] == true })
        }
    }

    @Test
    fun `values that differ between the ends are recorded as not equal`() {
        val found = Findings()
        Connections.engineToSocket(side(own, peer), side(peer, own), true, 20_000, Hashes("other"), found)
        assertTrue(exporters(found).all { it["present"] == true && it["equal_to_peer"] == false })
    }

    @Test
    fun `a peer with another key is refused in both roles`() {
        val stranger = Identity.inMemory()
        for (client in listOf(true, false)) {
            val found = Findings()
            val error = assertThrows(EndFailure::class.java) {
                Connections.engineToEngine(side(own, stranger), side(peer, own), client, 247, Hashes(), found)
            }
            assertTrue(ResultFile.errorText(error).contains("the peer's key is not the expected one"))
            assertEquals("own end", error.message)
            assertEquals(null, found.snapshot()["exporters"])
        }
    }

    @Test
    fun `a key that cannot sign fails the run at its own end and keeps what was read`() {
        val broken = Identity(object : PrivateKey {
            override fun getAlgorithm() = "EC"
            override fun getFormat(): String? = null
            override fun getEncoded(): ByteArray? = null
        }, own.chain)
        for (client in listOf(true, false)) {
            val found = Findings()
            val error = assertThrows(EndFailure::class.java) {
                Connections.engineToEngine(side(broken, peer), side(peer, own), client, 247, Hashes(), found)
            }
            assertEquals("own end", error.message)
            assertTrue(ResultFile.errorText(error).contains("own end <- SSL"))
            assertNotNull(found.snapshot()["bytes_out"])
            assertFalse(ResultFile.run(found.snapshot()).contains("\"exporters\":false"))
        }
        val found = Findings()
        assertThrows(EndFailure::class.java) {
            Connections.engineToSocket(side(broken, peer), side(peer, own), false, 20_000, Hashes(), found)
        }
        assertFalse(found.snapshot()["peer_error"] == "none")
    }

    @Test
    fun `resumption is seen with one context and not with a new one`() {
        for (client in listOf(true, false)) {
            val mine = side(own, peer)
            val theirs = side(peer, own)
            fun resumed(own: Connections.Side): Any? {
                val found = Findings()
                Connections.engineToEngine(own, theirs, client, 517, Hashes(), found)
                return found.snapshot()["resumed"]
            }
            assertEquals(false, resumed(mine))
            assertEquals(true, resumed(mine))
            assertEquals(false, resumed(side(own, peer)))
        }
    }

    @Test
    fun `what an end tells its peer comes back as it was`() {
        val value = byteArrayOf(0, -1, 0x7F)
        val sent = listOf(
            Exported(Exporters.CHANNEL, true, 3, value, null), Exported(Exporters.SAS, false, 32, null, "failed"),
        )
        val (group, read) = PeerLine.parse(PeerLine.write("x25519", sent))
        assertEquals("x25519", group)
        assertEquals(listOf(Exporters.CHANNEL, Exporters.SAS), read.map { it.label })
        assertEquals(listOf(true, false), read.map { it.withContext })
        assertEquals(listOf(3, 32), read.map { it.length })
        assertTrue(value.contentEquals(read[0].value))
        assertEquals(null, read[1].value)
        assertEquals(null, PeerLine.parse(PeerLine.write(null, sent)).first)
        for (line in listOf("", "g\tl\t0\t32", "g\tl\t2\t32\t00", "g\tl\t0\tx\t00", "g\tl\t0\t1\tzz", "g\tl\t0\t1\t0")) {
            assertThrows(line, IllegalArgumentException::class.java) { PeerLine.parse(line) }
        }
    }

    @Test
    fun `a run that hangs ends at its limit`() {
        assertThrows(TimeoutException::class.java) { Connections.limited(50) { Thread.sleep(60_000) } }
        assertEquals(3, Connections.limited(20_000) { 3 })
        assertThrows(IllegalStateException::class.java) { Connections.limited(20_000) { error("x") } }
    }

    @Test
    fun `values of two connections are compared label by label`() {
        fun values(first: Int, second: Int?) = listOf(
            Exported("a", false, 1, byteArrayOf(first.toByte()), null),
            Exported("b", false, 1, second?.let { byteArrayOf(it.toByte()) }, null),
        )
        assertEquals(true, Exporters.allDiffer(values(1, 2), values(3, 4)))
        assertEquals(false, Exporters.allDiffer(values(1, 2), values(3, 2)))
        assertEquals(true, Exporters.allDiffer(values(1, null), values(3, 2)))
        assertEquals(null, Exporters.allDiffer(values(1, 2).drop(2), values(3, 2)))
    }

    @Test
    fun `an exporter that throws or gives nothing is not a value`() {
        val nothing = Exporters.one({ _, _, _ -> null }, "a", null, 32)
        val broken = Exporters.one({ _, _, _ -> error("no") }, "a", null, 32)
        val value = Exporters.one({ _, _, _ -> ByteArray(32) }, "a", null, 32)
        val short = Exporters.one({ _, _, _ -> ByteArray(16) }, "a", null, 32)
        fun report(mine: Exported, theirs: Exported?) = Exporters.report(listOf(mine), listOfNotNull(theirs)).single()
        assertEquals(false, report(nothing, value)["present"])
        assertEquals(ResultFile.NOT_READ, report(nothing, nothing)["equal_to_peer"])
        assertEquals(ResultFile.NOT_READ, report(broken, value)["present"])
        assertEquals("IllegalStateException: no", report(broken, value)["error"])
        assertEquals(ResultFile.NOT_READ, report(value, null)["equal_to_peer"])
        assertEquals("peer: IllegalStateException: no", report(value, broken)["error"])
        assertEquals(false, report(short, short)["equal_to_peer"])
        assertEquals(true, report(value, value)["equal_to_peer"])
    }
}
