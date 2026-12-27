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

/**
 * Collects the codes of one structured-append set (ISO/IEC 18004) that carries a policy
 * file, in any order, and joins them when the last one arrives. Only [Answer.Complete]
 * holds text: a set that is not complete, or whose bytes do not match its parity, gives
 * nothing to pass on.
 *
 * Not thread-safe. The scanner screen owns it and calls it on the main thread.
 */
class PolicyQrSet {

    /** What became of one code. */
    sealed interface Answer {
        /** The code is new; [read] of [total] codes are read. */
        data class Added(val read: Int, val total: Int) : Answer

        /** The code was read before; the set is as it was. */
        data object AlreadyRead : Answer

        /** The code is not taken. The set is as it was, except after [Refusal.WRONG_PARITY]. */
        data class Refused(val reason: Refusal) : Answer

        /** Every code is read and the parity fits; [text] is the file. The set is empty again. */
        data class Complete(val text: String) : Answer
    }

    /** Why a code is refused. */
    enum class Refusal {
        /** It names more than [MAX_COUNT] codes, or a position outside its count. */
        BAD_POSITION,

        /** It holds a character outside ASCII, or more text than one code can hold. */
        BAD_CONTENT,

        /** Its count or parity is not the set's. */
        OTHER_SET,

        /** Another code with other content was read at its position. */
        OTHER_CONTENT,

        /** It was the last code, and the joined bytes do not have the set's parity. The set is empty again. */
        WRONG_PARITY
    }

    private var parity = 0

    /** The text read at each position; empty while no code is read. */
    private var parts = arrayOfNulls<String>(0)

    /**
     * Takes the code at [position] (from 0) of a set of [count] with the parity byte
     * [parity] and the text [part]. The first code sets the count and the parity.
     */
    fun add(position: Int, count: Int, parity: Int, part: String): Answer {
        val open = parts.isNotEmpty()
        val refusal = when {
            count !in 1..MAX_COUNT || position !in 0 until count -> Refusal.BAD_POSITION
            part.length > MAX_PART_LENGTH || part.any { it.code >= 0x80 } -> Refusal.BAD_CONTENT
            open && (count != parts.size || parity != this.parity) -> Refusal.OTHER_SET
            open && parts[position].let { it != null && it != part } -> Refusal.OTHER_CONTENT
            else -> null
        }
        if (refusal != null) return Answer.Refused(refusal)

        if (!open) {
            parts = arrayOfNulls(count)
            this.parity = parity
        } else if (parts[position] != null) {
            return Answer.AlreadyRead
        }
        parts[position] = part
        val read = parts.count { it != null }
        return if (read < count) Answer.Added(read, count) else join()
    }

    /** Joins the complete set and empties it. */
    private fun join(): Answer {
        val text = parts.joinToString("")
        val fits = text.fold(0) { sum, char -> sum xor char.code } == parity
        parts = arrayOfNulls(0)
        return if (fits) Answer.Complete(text) else Answer.Refused(Refusal.WRONG_PARITY)
    }

    companion object {
        /** The most codes the standard allows in one set. */
        const val MAX_COUNT = 16

        /**
         * The most bytes the standard lets one code hold (version 40, level L). With
         * [MAX_COUNT] it bounds the joined text at 47248 bytes.
         */
        const val MAX_PART_LENGTH = 2953
    }
}
