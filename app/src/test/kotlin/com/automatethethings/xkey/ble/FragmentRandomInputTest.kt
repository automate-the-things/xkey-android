// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Copyright (c) 2026 Jeremy Hahn
 * Copyright (c) 2026 Automate The Things, LLC
 *
 * This file is part of xkey-android.
 *
 * xkey-android is dual-licensed:
 *
 * 1. GNU Affero General Public License, version 3 only (AGPL-3.0-only)
 *    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
 *
 * 2. Commercial License
 *    Contact licensing@automatethethings.com for commercial licensing options.
 */

package com.automatethethings.xkey.ble

import android.util.Log
import com.automatethethings.xkey.testing.releaseMocks
import io.mockk.every
import io.mockk.mockkStatic
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.Random
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

/**
 * [FragmentReassembler.addFragment] against generated fragments: random
 * bytes, valid headers with random bodies, and the fragments of a real
 * message with one byte changed, in a changed order. Each gives no message, a
 * message within the size limit or a [FragmentException], and after a reset
 * the next message arrives unchanged. The input comes from a fixed seed.
 */
class FragmentRandomInputTest {

    private companion object {
        const val SEED = 7002L
        const val ROUNDS = 400
        const val LARGE_ROUNDS = 12
        const val MAX_MESSAGE_BYTES = 1_048_576
        const val MAX_FRAGMENT_BODY = 0xFFFF
        const val NOW_MS = 1_000_000L
    }

    private val random = Random(SEED)
    private val reassembler = FragmentReassembler(clock = { NOW_MS })

    private var added = 0
    private var incomplete = 0
    private var messages = 0
    private var refused = 0

    @Before
    fun setUp() {
        mockkStatic(Log::class)
        every { Log.d(any(), any<String>()) } returns 0
        every { Log.w(any(), any<String>()) } returns 0
    }

    @After
    fun tearDown() {
        releaseMocks()
    }

    @Test
    fun randomAndChangedFragmentsAreRefusedOrGiveABoundedMessage() {
        repeat(ROUNDS) { round ->
            val fragments = changedMessage() + List(2) { randomFragment() } + List(2) { randomBodyFragment() }
            fragments.shuffled(random).forEach { add(it, "round $round") }
            assertNextMessageArrives("round $round")
        }

        assertTrue("$added fragments were added", added >= 2000)
        assertTrue("some fragments gave no message yet", incomplete > 0)
        assertTrue("some fragments completed a message", messages > 0)
        assertTrue("some fragments were refused", refused > 0)
    }

    /** Messages of 15 to 18 of the largest fragments: some fit the limit, some are over it. */
    @Test
    fun aMessageOverTheSizeLimitIsRefused() {
        repeat(LARGE_ROUNDS) { round ->
            val total = 15 + round % 4
            val fragments = List(total) { sequence ->
                fragment(flagsOf(sequence, total), sequence, total, randomBytes(MAX_FRAGMENT_BODY))
            }
            // The first fragment starts a message, so only the others change places.
            val order = fragments.take(1) + fragments.drop(1).shuffled(random)
            order.forEach { add(it, "large round $round") }
            assertNextMessageArrives("large round $round")
        }

        assertTrue("some messages were within the limit", messages > 0)
        assertTrue("some messages were over the limit", refused > 0)
    }

    /** Adds [fragment] and fails on any outcome but the three allowed ones. */
    private fun add(fragment: ByteArray, round: String) {
        added++
        val message = try {
            reassembler.addFragment(fragment)
        } catch (e: FragmentException) {
            refused++
            return
        } catch (t: Throwable) {
            throw AssertionError("${case(round)}: threw $t for ${hex(fragment)}", t)
        }
        if (message == null) {
            incomplete++
        } else {
            messages++
            assertTrue(
                "${case(round)}: a message of ${message.size} bytes from ${hex(fragment)}",
                message.size <= MAX_MESSAGE_BYTES
            )
        }
    }

    /** After a reset, a valid message of several fragments comes back unchanged. */
    private fun assertNextMessageArrives(round: String) {
        reassembler.reset()
        val payloadSize = Fragmenter.MIN_PAYLOAD_SIZE + random.nextInt(50)
        val message = randomBytes(payloadSize + 1 + random.nextInt(4 * payloadSize))
        val fragments = Fragmenter(payloadSize).fragment(message)

        assertTrue("${case(round)}: several fragments", fragments.size > 1)
        fragments.dropLast(1).forEach {
            assertNull("${case(round)}: early message, sent ${hex(message)}", reassembler.addFragment(it))
        }
        assertArrayEquals(
            "${case(round)}: sent ${hex(message)}", message, reassembler.addFragment(fragments.last())
        )
    }

    /** The fragments of a message, one of them with one byte changed. */
    private fun changedMessage(): List<ByteArray> {
        val fragments = Fragmenter(Fragmenter.MIN_PAYLOAD_SIZE).fragment(randomBytes(1 + random.nextInt(120)))
        val changed = fragments[random.nextInt(fragments.size)]
        // Half of the changes hit the header, which is what the reassembler reads.
        val index = random.nextInt(if (random.nextBoolean()) FragmentReassembler.HEADER_SIZE else changed.size)
        changed[index] = (changed[index].toInt() xor (1 + random.nextInt(255))).toByte()
        return fragments
    }

    private fun randomFragment(): ByteArray = randomBytes(random.nextInt(64))

    private fun randomBodyFragment(): ByteArray {
        val total = 1 + random.nextInt(4)
        val sequence = random.nextInt(total)
        return fragment(flagsOf(sequence, total), sequence, total, randomBytes(random.nextInt(300)))
    }

    private fun flagsOf(sequence: Int, total: Int): Int {
        val first = if (sequence == 0) FragmentReassembler.FLAG_FIRST_FRAGMENT.toInt() else 0
        val last = if (sequence == total - 1) FragmentReassembler.FLAG_LAST_FRAGMENT.toInt() else 0
        return first or last
    }

    private fun fragment(flags: Int, sequence: Int, total: Int, body: ByteArray): ByteArray =
        ByteBuffer.allocate(FragmentReassembler.HEADER_SIZE + body.size)
            .order(ByteOrder.BIG_ENDIAN)
            .put(flags.toByte())
            .putShort(sequence.toShort())
            .putShort(total.toShort())
            .putShort(body.size.toShort())
            .put(body)
            .array()

    private fun randomBytes(size: Int): ByteArray = ByteArray(size).also { random.nextBytes(it) }

    private fun case(round: String): String = "seed $SEED, $round, fragment $added"

    private fun hex(bytes: ByteArray): String = bytes.joinToString("") { "%02x".format(it) }
}
