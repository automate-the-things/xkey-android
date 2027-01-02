// SPDX-License-Identifier: AGPL-3.0-only
package com.automatethethings.xkey.tlsproof

import java.nio.ByteBuffer

/**
 * How many Bluetooth LE messages carry a flight of TLS bytes. The sizes are the
 * app's own, stated again because this module does not depend on :app:
 * the 7-byte header and the 1000 fragments of ble/FragmentReassembler.kt
 * (HEADER_SIZE, MAX_FRAGMENTS), and the payload of ble/GattServer.kt,
 * min(MTU - 3, 512) less the header.
 */
object FragmentCount {
    const val HEADER_SIZE = 7
    const val MAX_FRAGMENTS = 1000
    val MTUS = listOf(23, 185, 247, 517)

    /** TLS bytes in one message at [mtu]. */
    fun payload(mtu: Int): Int {
        val payload = minOf(mtu - 3, 512) - HEADER_SIZE
        require(payload > 0) { "MTU $mtu leaves no room for a fragment" }
        return payload
    }

    /** Messages for a flight of [bytes] bytes. */
    fun messages(bytes: Int, mtu: Int): Int = (bytes + payload(mtu) - 1) / payload(mtu)

    /** Whether the app's framing can carry a flight of [bytes] bytes as one message. */
    fun fits(bytes: Int, mtu: Int): Boolean = messages(bytes, mtu) <= MAX_FRAGMENTS

    /** [flight] cut into fragments, each: id (1 byte), index, total and length (2 bytes each), payload. */
    fun cut(flight: ByteArray, mtu: Int, id: Int): List<ByteArray> {
        val size = payload(mtu)
        val total = messages(flight.size, mtu)
        require(total <= 0xFFFF) { "a flight of ${flight.size} bytes needs $total fragments" }
        return List(total) { index ->
            val from = index * size
            val length = minOf(size, flight.size - from)
            ByteBuffer.allocate(HEADER_SIZE + length)
                .put(id.toByte()).putShort(index.toShort()).putShort(total.toShort()).putShort(length.toShort())
                .put(flight, from, length).array()
        }
    }
}

/** Puts the fragments of [FragmentCount.cut] together again, in the order they were sent. */
class FragmentJoin {
    private var id: Byte = 0
    private var total = 0
    private var parts = mutableListOf<ByteArray>()

    /** The whole flight once [fragment] was its last one, else null. */
    fun add(fragment: ByteArray): ByteArray? {
        require(fragment.size > FragmentCount.HEADER_SIZE) { "fragment of ${fragment.size} bytes" }
        val header = ByteBuffer.wrap(fragment)
        val fragmentId = header.get()
        val index = header.short.toInt() and 0xFFFF
        val fragmentTotal = header.short.toInt() and 0xFFFF
        val length = header.short.toInt() and 0xFFFF
        if (parts.isEmpty()) {
            id = fragmentId
            total = fragmentTotal
        }
        require(fragmentId == id && fragmentTotal == total && index == parts.size && index < total) {
            "fragment $index of $fragmentTotal (id $fragmentId) where ${parts.size} of $total (id $id) was next"
        }
        require(length == header.remaining()) { "fragment length $length, ${header.remaining()} bytes present" }
        parts += fragment.copyOfRange(FragmentCount.HEADER_SIZE, fragment.size)
        if (parts.size < total) return null
        return parts.reduce(ByteArray::plus).also { parts = mutableListOf() }
    }
}
