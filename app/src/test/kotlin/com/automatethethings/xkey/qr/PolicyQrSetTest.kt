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
package com.automatethethings.xkey.qr

import com.automatethethings.xkey.qr.PolicyQrSet.Answer
import com.automatethethings.xkey.qr.PolicyQrSet.Refusal
import org.junit.Assert.assertEquals
import org.junit.Test

/** A set of codes becomes a file only when every code is read and the parity fits. */
class PolicyQrSetTest {

    private val set = PolicyQrSet()
    private val parts = listOf("first.", "second.", "third")
    private val file = parts.joinToString("")
    private val parity = parityOf(file)

    private fun parityOf(text: String) = text.toByteArray().fold(0) { sum, byte -> sum xor byte.toInt() }

    private fun add(position: Int) = set.add(position, parts.size, parity, parts[position])

    private fun assertRefused(reason: Refusal, answer: Answer) = assertEquals(Answer.Refused(reason), answer)

    /** Reads the codes that are left: the set was not changed by what came before. */
    private fun assertCompletesWith(vararg positions: Int) {
        val answers = positions.map { add(it) }
        assertEquals(Answer.Complete(file), answers.last())
        answers.dropLast(1).forEach { assertEquals(Answer.Added::class, it::class) }
    }

    @Test
    fun `the codes read in any order give the file`() {
        val orders = listOf(
            listOf(0, 1, 2), listOf(0, 2, 1), listOf(1, 0, 2), listOf(1, 2, 0), listOf(2, 0, 1), listOf(2, 1, 0)
        )
        orders.forEach { order ->
            assertEquals(
                "$order",
                listOf(Answer.Added(1, 3), Answer.Added(2, 3), Answer.Complete(file)),
                order.map { add(it) }
            )
        }
    }

    @Test
    fun `a set of 16 full codes gives the file`() {
        val full = List(16) { ('a' + it).toString().repeat(PolicyQrSet.MAX_PART_LENGTH) }
        val whole = full.joinToString("")

        val answers = full.indices.reversed().map { set.add(it, 16, parityOf(whole), full[it]) }

        assertEquals(Answer.Added(15, 16), answers[14])
        assertEquals(Answer.Complete(whole), answers[15])
    }

    @Test
    fun `a code read twice counts once`() {
        assertEquals(Answer.Added(1, 3), add(1))
        assertEquals(Answer.AlreadyRead, add(1))
        assertEquals(Answer.Added(2, 3), add(0))
        assertEquals(Answer.AlreadyRead, add(1))
        assertCompletesWith(2)
    }

    @Test
    fun `two codes with the same text at two positions both count`() {
        assertEquals(Answer.Added(1, 2), set.add(0, 2, 0, "same"))
        assertEquals(Answer.Complete("samesame"), set.add(1, 2, 0, "same"))
    }

    @Test
    fun `a code of another count or parity is refused and the set stays`() {
        add(0)

        assertRefused(Refusal.OTHER_SET, set.add(1, 4, parity, parts[1]))
        assertRefused(Refusal.OTHER_SET, set.add(1, 3, parity xor 1, parts[1]))
        assertRefused(Refusal.OTHER_SET, set.add(0, 2, parity, parts[0]))

        assertCompletesWith(1, 2)
    }

    @Test
    fun `other content at a position already read is refused and the set stays`() {
        add(0)

        assertRefused(Refusal.OTHER_CONTENT, set.add(0, 3, parity, "other."))

        assertCompletesWith(2, 1)
    }

    @Test
    fun `joined bytes with another parity are refused and the set starts again`() {
        val wrong = parity xor 0x40
        set.add(0, 3, wrong, parts[0])
        set.add(1, 3, wrong, parts[1])

        assertRefused(Refusal.WRONG_PARITY, set.add(2, 3, wrong, parts[2]))

        assertCompletesWith(2, 0, 1)
    }

    @Test
    fun `a set of more than 16 codes or a position outside the count is refused`() {
        val open = listOf(false, true)
        open.forEach { isOpen ->
            if (isOpen) add(0)
            assertRefused(Refusal.BAD_POSITION, set.add(0, 17, parity, parts[0]))
            assertRefused(Refusal.BAD_POSITION, set.add(0, 0, parity, parts[0]))
            assertRefused(Refusal.BAD_POSITION, set.add(3, 3, parity, parts[0]))
            assertRefused(Refusal.BAD_POSITION, set.add(-1, 3, parity, parts[0]))
        }
        assertCompletesWith(1, 2)
    }

    @Test
    fun `text outside ASCII or longer than one code is refused and the set stays`() {
        add(0)

        assertRefused(Refusal.BAD_CONTENT, set.add(1, 3, parity, "sécond"))
        assertRefused(Refusal.BAD_CONTENT, set.add(1, 3, parity, "\u0080"))
        assertRefused(Refusal.BAD_CONTENT, set.add(1, 3, parity, "x".repeat(PolicyQrSet.MAX_PART_LENGTH + 1)))

        assertCompletesWith(1, 2)
    }

    @Test
    fun `a set of one code is complete at once and its parity is checked`() {
        assertRefused(Refusal.WRONG_PARITY, set.add(0, 1, parity xor 1, file))
        assertEquals(Answer.Complete(file), set.add(0, 1, parity, file))
    }
}
