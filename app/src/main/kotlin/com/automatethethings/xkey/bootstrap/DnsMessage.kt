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

import java.io.ByteArrayOutputStream
import java.security.SecureRandom

/** Thrown for a DNS message that is malformed or that does not answer the query. */
internal class DnsMessageException(message: String) : Exception(message)

/** The record types the app asks for; [subnetFamily] is the address family of RFC 7871 Section 6. */
internal enum class DnsRecordType(val code: Int, val subnetFamily: Int) {
    A(1, 1),
    AAAA(28, 2),
    TLSA(52, 1)
}

/**
 * Builds DNS queries and reads the answers to them (RFC 1035, RFC 6891).
 *
 * An instance is a received message that carries the ID of its query and is
 * marked as a response; [records] checks the rest. Everything in a message
 * comes from the network: each offset is bounds-checked, and a message that is
 * malformed gives a [DnsMessageException] and nothing else.
 */
internal class DnsMessage private constructor(
    private val response: ByteArray,
    private val query: ByteArray
) {
    private val flags = readU16(response, 2)

    /**
     * The response code; 0 is "no error" and [RCODE_NAME_ERROR] an unknown name.
     * The header holds its lower four bits and the OPT record the upper eight
     * (RFC 6891 Section 6.1.3), so all records of the message are read for it,
     * once. A malformed message fails each time this is read.
     */
    val rcode: Int by lazy(LazyThreadSafetyMode.NONE) { (extendedRcode() shl 4) or (flags and 0x000F) }

    private val sections: Sections by lazy(LazyThreadSafetyMode.NONE) { readSections() }

    /** Whether the server states that it validated the answer with DNSSEC. */
    val isAuthenticated: Boolean get() = (flags and FLAG_AD) != 0

    val isTruncated: Boolean get() = (flags and FLAG_TC) != 0

    /**
     * A resource record located in a DNS message, with its RDATA left in place.
     * [cnameTarget] is the name a CNAME points at, null for any other type.
     */
    private data class ResourceRecord(
        val owner: String,
        val type: Int,
        val rrClass: Int,
        val ttlStart: Int,
        val rdataStart: Int,
        val rdLength: Int,
        val cnameTarget: String?
    )

    /** The records of a DNS message by section. */
    private class Sections(
        val answers: List<ResourceRecord>,
        val authority: List<ResourceRecord>,
        val additional: List<ResourceRecord>
    )

    /** The question section of a DNS message. */
    private data class Question(val qname: String, val qtype: Int, val qclass: Int)

    /** Checks that the response echoes the one question that was asked. */
    fun checkQuestion() {
        checkQuestionCount()
        if (readQuestion(response) != readQuestion(query)) {
            throw DnsMessageException("DNS response question does not match the query")
        }
    }

    private fun checkQuestionCount() {
        if (readU16(response, 4) != 1) throw DnsMessageException("DNS response must echo one question")
    }

    /**
     * Returns the data of every record of [type] in the answer section. The
     * response has to echo the exact question that was asked, and every record
     * of [type] has to be owned by the queried name (or by a canonical name a
     * CNAME in the same response points at) and be of class IN — otherwise a
     * hostile or compromised server could hand back data for a name that was
     * never queried.
     */
    fun records(type: DnsRecordType): List<ByteArray> {
        checkQuestion()
        val answers = sections.answers
        val owners = resolveOwnerNames(answers, readQuestion(query).qname)
        return answers.filter { it.type == type.code }.map { answer ->
            if (answer.rrClass != CLASS_IN) {
                throw DnsMessageException("$type record has unexpected class ${answer.rrClass}")
            }
            if (answer.owner !in owners) {
                throw DnsMessageException("$type record owner '${answer.owner}' was not queried")
            }
            response.copyOfRange(answer.rdataStart, answer.rdataStart + answer.rdLength)
        }
    }

    private fun readSections(): Sections {
        val (answers, authorityStart) = readRecords(answersStart(), readU16(response, 6))
        val (authority, additionalStart) = readRecords(authorityStart, readU16(response, 8))
        val (additional, _) = readRecords(additionalStart, readU16(response, 10))
        return Sections(answers, authority, additional)
    }

    private fun answersStart(): Int {
        var offset = HEADER_SIZE
        repeat(readU16(response, 4)) { offset = readName(response, offset).second + 4 }
        return offset
    }

    /** Reads [count] records from [start] on; returns them with the offset just past the last one. */
    private fun readRecords(start: Int, count: Int): Pair<List<ResourceRecord>, Int> {
        var offset = start
        val records = List(count) {
            val (owner, afterName) = readName(response, offset)
            val rdLength = readU16(response, afterName + 8)
            val rdataStart = afterName + 10
            if (rdataStart + rdLength > response.size) {
                throw DnsMessageException("truncated DNS answer record")
            }
            offset = rdataStart + rdLength
            val type = readU16(response, afterName)
            ResourceRecord(
                owner = owner,
                type = type,
                rrClass = readU16(response, afterName + 2),
                ttlStart = afterName + 4,
                rdataStart = rdataStart,
                rdLength = rdLength,
                cnameTarget = if (type == TYPE_CNAME) readCnameTarget(rdataStart, rdLength) else null
            )
        }
        return Pair(records, offset)
    }

    /**
     * Reads the name a CNAME points at. It must fill the record's data: a longer
     * name would take its rest from what follows the record.
     */
    private fun readCnameTarget(rdataStart: Int, rdLength: Int): String {
        val (target, end) = readName(response, rdataStart)
        if (end != rdataStart + rdLength) {
            throw DnsMessageException("CNAME does not end with its record data")
        }
        return target
    }

    /**
     * The upper eight bits of the response code, 0 without an OPT record. A
     * message has at most one of them, in the additional section and owned by the
     * root (RFC 6891 Sections 6.1.1 and 6.1.2).
     */
    private fun extendedRcode(): Int {
        // An error can come without the question; an answer cannot.
        if ((flags and 0x000F) == 0) checkQuestionCount()
        if ((sections.answers + sections.authority).any { it.type == TYPE_OPT }) {
            throw DnsMessageException("OPT record outside of the additional section")
        }
        val options = sections.additional.filter { it.type == TYPE_OPT }
        if (options.size > 1) throw DnsMessageException("more than one OPT record")
        val opt = options.singleOrNull() ?: return 0
        if (opt.owner.isNotEmpty()) throw DnsMessageException("OPT record with a name")
        return response[opt.ttlStart].toInt() and 0xFF
    }

    /**
     * Returns the owner names a record of the answer may legitimately carry:
     * the queried name plus any canonical name reachable from it through CNAMEs
     * in the same answer section (RFC 1034 Section 3.6.2). The chain is
     * depth-limited.
     */
    private fun resolveOwnerNames(answers: List<ResourceRecord>, qname: String): Set<String> {
        val owners = linkedSetOf(qname)
        var depth = 0
        var extended = true
        while (extended && depth++ < MAX_CNAME_DEPTH) {
            extended = false
            for (answer in answers) {
                val target = answer.cnameTarget ?: continue
                if (answer.rrClass != CLASS_IN || answer.owner !in owners) continue
                if (owners.add(target)) extended = true
            }
        }
        return owners
    }

    private fun readQuestion(message: ByteArray): Question {
        val (qname, afterName) = readName(message, HEADER_SIZE)
        return Question(qname, readU16(message, afterName), readU16(message, afterName + 2))
    }

    companion object {
        const val HEADER_SIZE = 12

        /** The payload size a query announces, and the largest datagram that is read. */
        const val UDP_PAYLOAD_SIZE = 4096

        /** RFC 1035 4.1.1: the queried name does not exist. */
        const val RCODE_NAME_ERROR = 3

        private const val TYPE_CNAME = 5
        private const val TYPE_OPT = 41
        private const val CLASS_IN = 1
        private const val FLAG_QR = 0x8000
        private const val FLAG_TC = 0x0200
        private const val FLAG_RD = 0x0100
        private const val FLAG_AD = 0x0020
        private const val EDNS_FLAG_DO = 0x8000
        private const val OPTION_CLIENT_SUBNET = 8

        /** RFC 1035 2.3.4: a DNS name is at most 255 octets on the wire. */
        private const val MAX_NAME_LENGTH = 255

        /** Compression pointers per name; bounds the work a hostile message can force. */
        private const val MAX_NAME_JUMPS = 16

        /** Longest CNAME chain followed when resolving the owner names. */
        private const val MAX_CNAME_DEPTH = 8

        /**
         * Builds a query for the records of [type] at [qname], with a random ID.
         * [dnssecOk] sets the DO bit. [hideClientSubnet] adds a client subnet
         * option with source prefix length 0 and no address, which asks the
         * server to pass no part of the phone's address on (RFC 7871 Section 7.1.2).
         */
        fun query(
            qname: String,
            type: DnsRecordType,
            dnssecOk: Boolean,
            hideClientSubnet: Boolean
        ): ByteArray {
            val out = ByteArrayOutputStream()
            writeU16(out, SecureRandom().nextInt(0x10000))
            writeU16(out, FLAG_RD)
            writeU16(out, 1)               // QDCOUNT
            writeU16(out, 0)               // ANCOUNT
            writeU16(out, 0)               // NSCOUNT
            writeU16(out, 1)               // ARCOUNT (EDNS0 OPT)
            for (label in qname.trimEnd('.').split('.')) {
                val bytes = label.toByteArray(Charsets.US_ASCII)
                require(bytes.size in 1..63) { "invalid DNS label: $label" }
                out.write(bytes.size)
                out.write(bytes)
            }
            out.write(0)                   // root label
            writeU16(out, type.code)
            writeU16(out, CLASS_IN)
            out.write(0)                   // EDNS0 OPT pseudo-record: empty name
            writeU16(out, TYPE_OPT)
            writeU16(out, UDP_PAYLOAD_SIZE)
            out.write(0)                   // extended RCODE
            out.write(0)                   // EDNS version
            writeU16(out, if (dnssecOk) EDNS_FLAG_DO else 0)
            if (hideClientSubnet) {
                writeU16(out, 8)           // RDLEN
                writeU16(out, OPTION_CLIENT_SUBNET)
                writeU16(out, 4)           // option length
                writeU16(out, type.subnetFamily)
                out.write(0)               // source prefix length
                out.write(0)               // scope prefix length
            } else {
                writeU16(out, 0)           // RDLEN
            }
            return out.toByteArray()
        }

        /** Opens [response], which must carry the ID of [query] and be marked as a response. */
        fun open(response: ByteArray, query: ByteArray): DnsMessage {
            if (response.size < HEADER_SIZE) throw DnsMessageException("DNS response too short")
            if (readU16(response, 0) != readU16(query, 0)) {
                throw DnsMessageException("DNS response ID mismatch")
            }
            if ((readU16(response, 2) and FLAG_QR) == 0) {
                throw DnsMessageException("DNS message is not a response")
            }
            return DnsMessage(response, query)
        }

        /** Whether a datagram of at least [HEADER_SIZE] bytes says that it was cut short. */
        fun isTruncated(response: ByteArray): Boolean = (readU16(response, 2) and FLAG_TC) != 0

        /**
         * Reads the DNS name starting at [start], following compression pointers
         * (RFC 1035 Section 4.1.4), and returns the lowercased dotted name together
         * with the offset just past the name in the enclosing record. Every offset
         * is bounds-checked, pointers must point strictly backwards (which makes a
         * pointer loop impossible), the number of jumps is capped, and the decoded
         * name may not exceed the protocol's 255-octet limit.
         */
        private fun readName(data: ByteArray, start: Int): Pair<String, Int> {
            val name = StringBuilder()
            var offset = start
            var next = -1
            var jumps = 0
            var encodedLength = 0
            while (true) {
                if (offset < 0 || offset >= data.size) {
                    throw DnsMessageException("malformed DNS name: offset out of bounds")
                }
                val label = data[offset].toInt() and 0xFF
                when {
                    (label and 0xC0) == 0xC0 -> {
                        if (offset + 1 >= data.size) {
                            throw DnsMessageException("malformed DNS name: truncated compression pointer")
                        }
                        val target = ((label and 0x3F) shl 8) or (data[offset + 1].toInt() and 0xFF)
                        if (target >= offset) {
                            throw DnsMessageException("malformed DNS name: non-backward compression pointer")
                        }
                        if (++jumps > MAX_NAME_JUMPS) {
                            throw DnsMessageException("malformed DNS name: too many compression pointers")
                        }
                        if (next < 0) next = offset + 2
                        offset = target
                    }
                    (label and 0xC0) != 0 ->
                        throw DnsMessageException("malformed DNS name: reserved label type")
                    label == 0 -> return Pair(name.toString(), if (next < 0) offset + 1 else next)
                    else -> {
                        val labelEnd = offset + 1 + label
                        if (labelEnd > data.size) {
                            throw DnsMessageException("malformed DNS name: label out of bounds")
                        }
                        encodedLength += label + 1
                        if (encodedLength > MAX_NAME_LENGTH) {
                            throw DnsMessageException("malformed DNS name: exceeds $MAX_NAME_LENGTH octets")
                        }
                        name.append(String(data, offset + 1, label, Charsets.US_ASCII).lowercase())
                        name.append('.')
                        offset = labelEnd
                    }
                }
            }
        }

        private fun writeU16(out: ByteArrayOutputStream, value: Int) {
            out.write((value shr 8) and 0xFF)
            out.write(value and 0xFF)
        }

        private fun readU16(data: ByteArray, offset: Int): Int {
            if (offset < 0 || offset + 1 >= data.size) {
                throw DnsMessageException("truncated DNS message")
            }
            return ((data[offset].toInt() and 0xFF) shl 8) or (data[offset + 1].toInt() and 0xFF)
        }
    }
}
