// SPDX-License-Identifier: AGPL-3.0-only
package com.automatethethings.xkey.tlsproof

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class FragmentCountTest {

    private val payloads = mapOf(23 to 13, 185 to 175, 247 to 237, 517 to 505)

    private fun bytes(size: Int) = ByteArray(size) { it.toByte() }

    @Test
    fun `payload per message at each MTU`() {
        assertEquals(payloads.keys.toList(), FragmentCount.MTUS)
        for ((mtu, payload) in payloads) assertEquals("MTU $mtu", payload, FragmentCount.payload(mtu))
    }

    @Test
    fun `messages for a flight, edges included`() {
        for ((mtu, payload) in payloads) {
            assertEquals(0, FragmentCount.messages(0, mtu))
            assertEquals(1, FragmentCount.messages(1, mtu))
            assertEquals(1, FragmentCount.messages(payload, mtu))
            assertEquals(2, FragmentCount.messages(payload + 1, mtu))
            assertEquals(1000, FragmentCount.messages(payload * 1000, mtu))
            assertEquals(1001, FragmentCount.messages(payload * 1000 + 1, mtu))
        }
    }

    @Test
    fun `whether one message can carry the flight`() {
        assertTrue(FragmentCount.fits(13_000, 23))
        assertEquals(false, FragmentCount.fits(13_001, 23))
    }

    @Test
    fun `an MTU without room for a byte is refused`() {
        assertEquals(1, FragmentCount.payload(11))
        assertThrows(IllegalArgumentException::class.java) { FragmentCount.payload(10) }
    }

    @Test
    fun `cut gives as many fragments as counted, and join gives the bytes back`() {
        for ((mtu, payload) in payloads) for (size in listOf(1, payload, payload + 1, 2900)) {
            val fragments = FragmentCount.cut(bytes(size), mtu, id = 3)
            assertEquals(FragmentCount.messages(size, mtu), fragments.size)
            assertTrue(fragments.all { it.size <= minOf(mtu - 3, 512) })
            val join = FragmentJoin()
            fragments.dropLast(1).forEach { assertNull(join.add(it)) }
            assertArrayEquals(bytes(size), join.add(fragments.last()))
        }
    }

    @Test
    fun `join refuses what is not the next fragment`() {
        val two = FragmentCount.cut(bytes(20), 23, id = 1)
        val other = FragmentCount.cut(bytes(20), 23, id = 2)
        val wrong = listOf(
            listOf(two[1]),
            listOf(two[0], two[0]),
            listOf(two[0], other[1]),
            listOf(two[0].copyOf(6)),
            listOf(two[0].copyOf(two[0].size - 1)),
            listOf(two[0].copyOf(two[0].size + 1)),
        )
        for (messages in wrong) {
            val join = FragmentJoin()
            assertThrows(IllegalArgumentException::class.java) { messages.forEach(join::add) }
        }
    }
}
