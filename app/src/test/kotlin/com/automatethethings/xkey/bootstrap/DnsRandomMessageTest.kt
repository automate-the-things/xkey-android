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

import java.util.Random
import java.util.concurrent.TimeUnit
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.ClassRule
import org.junit.Test
import org.junit.rules.Timeout

/**
 * [DnsTlsaResolver.parseResponse] against generated answers: valid ones with
 * a few bytes changed or cut short, and random bodies behind a valid header
 * and question. Each gives TLSA records or a [DaneTlsaException], and the
 * class timeout catches a message that never finishes parsing. The input
 * comes from a fixed seed; no socket is opened.
 */
class DnsRandomMessageTest {

    companion object {
        private const val SEED = 7003L
        private const val CHANGED_ANSWERS = 3000
        private const val RANDOM_BODIES = 3000
        private const val HEADER_SIZE = 12
        private const val QNAME = "_443._tcp.kms.example.test."
        private const val ALIAS = "tlsa.example.test."

        @JvmField
        @ClassRule
        val timeout: Timeout = Timeout(30, TimeUnit.SECONDS)
    }

    private val random = Random(SEED)
    private val resolver = DnsTlsaResolver("127.0.0.1")
    private val query = resolver.buildQuery(QNAME).also {
        // The resolver draws the id from a secure random: replace it with a seeded one.
        it[0] = random.nextInt(256).toByte()
        it[1] = random.nextInt(256).toByte()
    }

    private var parsed = 0
    private var refused = 0

    private val directAnswer = DnsWire.replyTo(query, listOf(tlsa(QNAME)))
    private val aliasedAnswer = DnsWire.replyTo(
        query,
        listOf(DnsAnswer(QNAME, DnsWire.TYPE_CNAME, DnsWire.encodeName(ALIAS)), tlsa(ALIAS), tlsa(ALIAS))
    )
    private val validAnswers = listOf(directAnswer, aliasedAnswer)

    private fun tlsa(owner: String) = DnsAnswer(
        owner = owner,
        type = DnsWire.TYPE_TLSA,
        rdata = DnsWire.tlsaRdata(
            TlsaRecord.USAGE_DANE_EE, TlsaRecord.SELECTOR_SPKI, TlsaRecord.MATCHING_SHA256, randomBytes(32)
        )
    )

    @Test
    fun anAnswerWithAFewBytesChangedIsParsedOrRefused() {
        assertValidAnswersParse()
        repeat(CHANGED_ANSWERS) { iteration ->
            val message = validAnswers[iteration % validAnswers.size].copyOf()
            repeat(1 + random.nextInt(4)) {
                // Two bytes in three are changed behind the header and question, where the records are.
                val from = if (random.nextInt(3) == 0) 0 else recordsStart()
                val index = from + random.nextInt(message.size - from)
                message[index] = randomByte()
            }
            parse(message, "changed answer $iteration")
        }
        assertBothOutcomes()
    }

    @Test
    fun anAnswerCutAtAnyLengthIsRefused() {
        assertValidAnswersParse()
        parsed = 0
        for (message in validAnswers) {
            for (length in message.indices) parse(message.copyOf(length), "answer cut to $length bytes")
        }
        assertEquals("answers cut short that were parsed", 0, parsed)
    }

    @Test
    fun aRandomBodyBehindAValidHeaderIsParsedOrRefused() {
        repeat(RANDOM_BODIES) { iteration ->
            val answerCount = if (random.nextInt(8) == 0) random.nextInt(0x10000) else 1 + random.nextInt(4)
            val head = DnsWire.replyTo(query, emptyList(), answerCount = answerCount)
            val body = if (iteration % 2 == 0) randomRecords() else ByteArray(random.nextInt(600)) { randomByte() }
            parse(head + body, "random body $iteration")
        }
        assertBothOutcomes()
    }

    private fun assertValidAnswersParse() {
        assertEquals(1, resolver.parseResponse(directAnswer, query).size)
        assertEquals(2, resolver.parseResponse(aliasedAnswer, query).size)
    }

    /** Parses [message] and fails on any outcome but records or a [DaneTlsaException]. */
    private fun parse(message: ByteArray, case: String) {
        val records = try {
            resolver.parseResponse(message, query)
        } catch (e: DaneTlsaException) {
            refused++
            return
        } catch (t: Throwable) {
            throw AssertionError("seed $SEED, $case: threw $t for ${hex(message)}", t)
        }
        parsed++
        assertTrue("seed $SEED, $case: an empty record list for ${hex(message)}", records.isNotEmpty())
    }

    /** The generated input reached both ends of the parser, not only its first check. */
    private fun assertBothOutcomes() {
        assertTrue("some messages were parsed", parsed > 0)
        assertTrue("some messages were refused", refused > 0)
    }

    private fun recordsStart(): Int = HEADER_SIZE + DnsWire.questionOf(query).size

    /** One to four records with a pointer or a random name as owner and random data. */
    private fun randomRecords(): ByteArray {
        var records = ByteArray(0)
        repeat(1 + random.nextInt(4)) {
            val owner = when (random.nextInt(4)) {
                0 -> byteArrayOf(0xC0.toByte(), randomByte())
                1 -> ByteArray(random.nextInt(20)) { randomByte() } + 0
                else -> byteArrayOf(0xC0.toByte(), HEADER_SIZE.toByte())
            }
            val type = if (random.nextBoolean()) DnsWire.TYPE_TLSA else DnsWire.TYPE_CNAME
            val data = ByteArray(random.nextInt(40)) { randomByte() }
            // One length in four does not match the data.
            val length = if (random.nextInt(4) == 0) random.nextInt(0x10000) else data.size
            records += owner + u16(type) + u16(DnsWire.CLASS_IN) + ByteArray(4) + u16(length) + data
        }
        return records
    }

    /** Any byte, with the ones that steer name parsing drawn more often. */
    private fun randomByte(): Byte = when (random.nextInt(4)) {
        0 -> 0xC0.toByte()
        1 -> random.nextInt(16).toByte()
        else -> random.nextInt(256).toByte()
    }

    private fun u16(value: Int): ByteArray = byteArrayOf((value shr 8).toByte(), value.toByte())

    private fun randomBytes(size: Int): ByteArray = ByteArray(size).also { random.nextBytes(it) }

    private fun hex(bytes: ByteArray): String = bytes.joinToString("") { "%02x".format(it) }
}
