// SPDX-License-Identifier: AGPL-3.0-only
package com.automatethethings.xkey.tlsproof

import android.content.Context
import java.nio.ByteBuffer
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException

/**
 * Two phones with this app, over the radio: time over the air for each MTU. The
 * phone that is the GATT client is the TLS client and leads; the other one takes
 * runs until none comes any more. Each run is a Bluetooth connection of its own.
 * Nobody pinned the other phone's key, so any phone with this app is taken, and
 * nothing but test lines goes over the connection.
 */
class PartC(
    private val context: Context, private val out: Recorder, private val repeats: Int,
    private val status: (String) -> Unit
) {
    private val keys = KeyRuns(out)

    fun server() = keys.withKey(KeySetting.PLAIN) { key ->
        GattServerCarrier.Listener(context).use { listener ->
            status("waiting")
            runs(key, false, FragmentCount.MTUS.size * repeats, { listener.accept(WAIT_MILLIS) }) { it }
        }
    }

    fun client() = keys.withKey(KeySetting.PLAIN) { key ->
        status("looking for the other phone")
        val device = GattClientCarrier.find(context, WAIT_MILLIS)
        for (mtu in FragmentCount.MTUS) {
            status("MTU $mtu")
            runs(key, true, repeats, {}) { GattClientCarrier.connect(context, device, mtu) }
        }
    }

    private fun <T> runs(
        key: TestKey, client: Boolean, count: Int, open: () -> T, carrier: (T) -> GattCarrier
    ) = keys.withCertificates(KeySetting.PLAIN, key, listOf(TestKey.ONE_CERTIFICATE)) { form, own ->
        val peer = "the same app on another phone"
        out.repeats(KeyRuns.fields(KeySetting.PLAIN, key, form, own, client, "Bluetooth LE", peer), count, open) {
            with, _, found ->
            carrier(with).use {
                found["mtu_granted"] = it.granted
                it.agree(client)
                val end = EngineEnd(Tls.engine(Tls.context(own, null), client))
                Connections.withPeer(end, it, it.mtu, own, PlatformExporters, tell = true, found)
            }
        }
    }

    private companion object {
        const val WAIT_MILLIS = 120_000L
    }
}

/** Flights in fragments over one Bluetooth connection. */
abstract class GattCarrier(mtu: Int) : Carrier {
    /** The MTU the two phones agreed on. A phone may give more than was asked. */
    @Volatile var granted = DEFAULT_MTU

    /** The MTU the fragments are cut for: what the run asked, and never more than was granted. */
    var mtu = mtu
        private set

    private val received = LinkedBlockingQueue<ByteArray>()
    private val join = FragmentJoin()
    private var sent = 0

    /** Sends one message and returns once the radio took it. */
    protected abstract fun message(bytes: ByteArray)

    protected fun arrived(bytes: ByteArray) {
        received.put(bytes)
    }

    /** The client tells the size it cuts for, so the server cuts for the same one. */
    fun agree(client: Boolean) {
        if (client) {
            mtu = minOf(mtu, granted)
            message(ByteBuffer.allocate(Short.SIZE_BYTES).putShort(mtu.toShort()).array())
        } else {
            val asked = next()
            require(asked.size == Short.SIZE_BYTES) { "expected an MTU, received ${asked.size} bytes" }
            mtu = minOf(ByteBuffer.wrap(asked).short.toInt(), granted)
        }
    }

    override fun send(flight: ByteArray) = FragmentCount.cut(flight, mtu, sent++).forEach(::message)

    override fun receive(): ByteArray {
        while (true) join.add(next())?.let { return it }
    }

    private fun next(): ByteArray = received.poll(WAIT_SECONDS, TimeUnit.SECONDS)
        ?: throw TimeoutException("nothing from the other phone for $WAIT_SECONDS s")

    companion object {
        const val DEFAULT_MTU = 23
        const val WAIT_SECONDS = 20L
    }
}
