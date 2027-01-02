// SPDX-License-Identifier: AGPL-3.0-only
package com.automatethethings.xkey.tlsproof

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test
import java.security.MessageDigest

class ServerHelloGroupProbeTest {

    private val retryRandom = MessageDigest.getInstance("SHA-256").digest("HelloRetryRequest".toByteArray())
    private val changeCipherSpec = record(20, byteArrayOf(1))
    private val encrypted = record(23, ByteArray(40) { 7 })

    private fun u16(value: Int) = byteArrayOf((value shr 8).toByte(), value.toByte())

    private fun record(type: Int, body: ByteArray) = byteArrayOf(type.toByte(), 3, 3) + u16(body.size) + body

    private fun extension(type: Int, body: ByteArray) = u16(type) + u16(body.size) + body

    private fun keyShare(group: Int, key: Int = 32) = extension(51, u16(group) + u16(key) + ByteArray(key) { 9 })

    private val versions = extension(43, u16(0x0304))

    private fun hello(extensions: ByteArray, random: ByteArray = ByteArray(32) { 5 }): ByteArray {
        val body = u16(0x0303) + random + byteArrayOf(2, 1, 2) + u16(0x1301) + byteArrayOf(0) +
            u16(extensions.size) + extensions
        return byteArrayOf(2, 0) + u16(body.size) + body
    }

    private fun probe(vararg calls: ByteArray) = ServerHelloGroupProbe().apply { calls.forEach(::feed) }

    @Test
    fun `reads the group of a ServerHello`() {
        val probe = probe(record(22, hello(versions + keyShare(0x001D))) + changeCipherSpec + encrypted)
        assertEquals(0x001D, probe.group)
        assertEquals(false, probe.resumed)
        assertEquals(false, probe.helloRetry)
    }

    @Test
    fun `reads a hybrid group`() {
        assertEquals(0x11EC, probe(record(22, hello(keyShare(0x11EC, 1120) + versions))).group)
        assertEquals("X25519MLKEM768", ServerHelloGroupProbe.groupName(0x11EC))
        assertEquals("SecP256r1MLKEM768", ServerHelloGroupProbe.groupName(0x11EB))
        assertEquals("x25519", ServerHelloGroupProbe.groupName(0x001D))
        assertEquals("0x1234", ServerHelloGroupProbe.groupName(0x1234))
    }

    @Test
    fun `skips a HelloRetryRequest`() {
        val retry = record(22, hello(versions + extension(51, u16(0x0018)), retryRandom)) + changeCipherSpec
        val waiting = probe(retry)
        assertNull(waiting.group)
        assertNull(waiting.resumed)
        assertEquals(true, waiting.helloRetry)
        waiting.feed(record(22, hello(versions + keyShare(0x0017, 65))))
        assertEquals(0x0017, waiting.group)
        assertEquals(true, waiting.helloRetry)
    }

    @Test
    fun `reads a ServerHello split over records and over calls`() {
        val message = hello(versions + keyShare(0x0018, 97))
        val split = record(22, message.copyOfRange(0, 3)) + record(22, message.copyOfRange(3, 60)) +
            record(22, message.copyOfRange(60, message.size))
        assertEquals(0x0018, probe(split).group)
        assertEquals(0x0018, probe(*split.map { byteArrayOf(it) }.toTypedArray()).group)
    }

    @Test
    fun `a selected pre-shared key is a resumed session`() {
        assertEquals(true, probe(record(22, hello(versions + keyShare(0x001D) + extension(41, u16(0))))).resumed)
    }

    @Test
    fun `no key_share is not read`() {
        val probe = probe(record(22, hello(versions)))
        assertNull(probe.group)
        assertEquals(false, probe.resumed)
    }

    @Test
    fun `wrong lengths are not read and throw nothing`() {
        val good = record(22, hello(versions + keyShare(0x001D)))
        for (end in 0 until good.size) {
            assertNull("cut at $end", probe(good.copyOf(end)).group)
        }
        val key = u16(0x001D) + u16(33) + ByteArray(32)
        val cases = mapOf(
            "key longer than its extension" to hello(versions + extension(51, key)),
            "key_share of one byte" to hello(extension(51, byteArrayOf(0))),
            "group without a key" to hello(extension(51, u16(0x001D))),
            "extension past the end" to hello(u16(51) + u16(500) + u16(0x001D) + u16(0)),
            "two key_share extensions" to hello(keyShare(0x001D) + keyShare(0x0017)),
            "empty message" to byteArrayOf(2, 0, 0, 0),
            "session id past the end" to byteArrayOf(2, 0, 0, 35) + ByteArray(34) + byteArrayOf(-1),
            "another message" to hello(versions + keyShare(0x001D)).also { it[0] = 1 },
            "an endless message" to byteArrayOf(2, -1, -1, -1),
        )
        for ((name, message) in cases) {
            assertNull(name, probe(record(22, message)).group)
        }
        // A handshake message that ends inside its extensions.
        val short = hello(versions + keyShare(0x001D)).also { it[3] = (it[3] - 1).toByte() }
        assertNull(probe(record(22, short)).group)
    }

    @Test
    fun `nothing after an encrypted or an unknown record is read`() {
        val good = record(22, hello(versions + keyShare(0x001D)))
        assertNull(probe(encrypted + good).group)
        assertNull(probe(record(21, byteArrayOf(2, 40)) + good).group)
        assertNull(probe(ByteArray(64) { 0x41 }, good).group)
        assertNull(probe(record(22, ByteArray(0)) + encrypted + good).group)
    }

    @Test
    fun `later bytes do not change the answer`() {
        val probe = probe(record(22, hello(versions + keyShare(0x001D))))
        probe.feed(record(22, hello(versions + keyShare(0x0017))))
        assertEquals(0x001D, probe.group)
    }
}
