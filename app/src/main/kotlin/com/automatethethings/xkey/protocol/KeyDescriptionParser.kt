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
package com.automatethethings.xkey.protocol

/**
 * Reads the Android key attestation extension (`KeyDescription`, OID
 * 1.3.6.1.4.1.11129.2.1.17) far enough to report the attestation security
 * level and the `RootOfTrust`.
 *
 * ```
 * KeyDescription ::= SEQUENCE {
 *     attestationVersion         INTEGER,
 *     attestationSecurityLevel   SecurityLevel,      -- ENUMERATED
 *     keyMintVersion             INTEGER,
 *     keyMintSecurityLevel       SecurityLevel,
 *     attestationChallenge       OCTET STRING,
 *     uniqueId                   OCTET STRING,
 *     softwareEnforced           AuthorizationList,
 *     hardwareEnforced           AuthorizationList,
 * }
 * AuthorizationList ::= SEQUENCE { ... rootOfTrust [704] EXPLICIT RootOfTrust OPTIONAL, ... }
 * RootOfTrust ::= SEQUENCE {
 *     verifiedBootKey            OCTET STRING,
 *     deviceLocked               BOOLEAN,
 *     verifiedBootState          VerifiedBootState,  -- ENUMERATED
 *     verifiedBootHash           OCTET STRING,       -- absent in older versions
 * }
 * ```
 *
 * Every `AuthorizationList` field is a context tag, and most tag numbers are
 * above 30, so they are written in DER's high-tag-number form: `[704]` is the
 * three bytes `BF 85 40`. The walker here reads tags and lengths of any size.
 *
 * The parser never throws. A `RootOfTrust` that is absent or that cannot be
 * read is reported as `null`, and callers then use [UNKNOWN_ROOT_OF_TRUST],
 * which is never VERIFIED and never locked.
 */
internal object KeyDescriptionParser {

    const val BOOT_STATE_VERIFIED = 0
    const val BOOT_STATE_SELF_SIGNED = 1
    const val BOOT_STATE_UNVERIFIED = 2
    const val BOOT_STATE_FAILED = 3

    /** Context-specific tag number of `rootOfTrust` in an `AuthorizationList`. */
    const val TAG_ROOT_OF_TRUST = 704

    /** Fields of the attestation `RootOfTrust`. */
    class RootOfTrust(
        val bootState: Int,
        val deviceLocked: Boolean,
        val verifiedBootKey: ByteArray,
        val verifiedBootHash: ByteArray
    )

    /**
     * What is reported when the `RootOfTrust` is absent or unreadable:
     * UNVERIFIED (no assurance about the booted software), not locked, and no
     * boot measurements. It stays inside the `verifiedBootState` enumeration so
     * every reader of the response can decode it.
     */
    val UNKNOWN_ROOT_OF_TRUST = RootOfTrust(BOOT_STATE_UNVERIFIED, false, ByteArray(0), ByteArray(0))

    /**
     * The fields read from a `KeyDescription`.
     *
     * @property securityLevel `attestationSecurityLevel` (0 software, 1 TEE,
     *   2 StrongBox), or null when it cannot be read.
     * @property rootOfTrust The `RootOfTrust` from `hardwareEnforced`, or from
     *   `softwareEnforced` when the hardware list has none; null when it is
     *   absent from both or cannot be read.
     */
    class KeyDescription(val securityLevel: Int?, val rootOfTrust: RootOfTrust?)

    /**
     * Parses the value returned by `X509Certificate.getExtensionValue`: an
     * OCTET STRING wrapping the DER `KeyDescription`.
     */
    fun parseExtensionValue(extensionValue: ByteArray): KeyDescription {
        val outer = try {
            val reader = DerReader(extensionValue)
            val element = reader.next()
            if (!element.isUniversal(TAG_OCTET_STRING, constructed = false)) return EMPTY
            element
        } catch (e: DerException) {
            return EMPTY
        }
        return parseKeyDescription(outer.content())
    }

    /** Parses a DER `KeyDescription` SEQUENCE. */
    fun parseKeyDescription(der: ByteArray): KeyDescription {
        val fields = ArrayList<DerElement>(8)
        try {
            val sequence = DerReader(der).next()
            if (!sequence.isUniversal(TAG_SEQUENCE, constructed = true)) return EMPTY
            val reader = sequence.children()
            // Keep every field read before a malformed one: a list that ends
            // early still yields the security level it carried.
            while (reader.hasMore() && fields.size < 8) {
                fields.add(reader.next())
            }
        } catch (e: DerException) {
            // Fall through with the fields read so far.
        }

        val securityLevel = fields.getOrNull(1)?.let(::securityLevelOf)

        val hardware = fields.getOrNull(7)?.let(::findRootOfTrust) ?: Lookup.Unreadable
        val rootOfTrust = when (hardware) {
            is Lookup.Found -> hardware.rootOfTrust
            Lookup.Unreadable -> null
            Lookup.Absent -> when (val software = fields.getOrNull(6)?.let(::findRootOfTrust)) {
                is Lookup.Found -> software.rootOfTrust
                else -> null
            }
        }
        return KeyDescription(securityLevel, rootOfTrust)
    }

    private val EMPTY = KeyDescription(null, null)

    private fun securityLevelOf(element: DerElement): Int? {
        if (!element.isUniversal(TAG_ENUMERATED, false) && !element.isUniversal(TAG_INTEGER, false)) {
            return null
        }
        return smallInteger(element.content())
    }

    private sealed class Lookup {
        class Found(val rootOfTrust: RootOfTrust) : Lookup()
        object Absent : Lookup()
        object Unreadable : Lookup()
    }

    /**
     * Finds `[704]` in an `AuthorizationList`. The whole list must be well
     * formed: a list that cannot be walked to its end is [Lookup.Unreadable],
     * as is a `[704]` whose `RootOfTrust` cannot be read.
     */
    private fun findRootOfTrust(list: DerElement): Lookup {
        if (!list.isUniversal(TAG_SEQUENCE, constructed = true)) return Lookup.Unreadable
        return try {
            var found: DerElement? = null
            val reader = list.children()
            while (reader.hasMore()) {
                val element = reader.next()
                if (element.tagClass == CLASS_CONTEXT && element.tagNumber == TAG_ROOT_OF_TRUST) {
                    if (found != null) return Lookup.Unreadable
                    found = element
                }
            }
            when {
                found == null -> Lookup.Absent
                else -> readRootOfTrust(found)?.let { Lookup.Found(it) } ?: Lookup.Unreadable
            }
        } catch (e: DerException) {
            Lookup.Unreadable
        }
    }

    /** Reads the EXPLICIT `[704]` wrapper and the `RootOfTrust` SEQUENCE inside it. */
    private fun readRootOfTrust(tagged: DerElement): RootOfTrust? {
        if (!tagged.constructed) return null
        val outer = tagged.children()
        val sequence = outer.next()
        if (outer.hasMore() || !sequence.isUniversal(TAG_SEQUENCE, constructed = true)) return null

        val reader = sequence.children()
        if (!reader.hasMore()) return null
        val bootKey = reader.next()
        if (!bootKey.isUniversal(TAG_OCTET_STRING, false)) return null

        if (!reader.hasMore()) return null
        val locked = reader.next()
        if (!locked.isUniversal(TAG_BOOLEAN, false) || locked.length != 1) return null
        val deviceLocked = locked.content()[0].toInt() != 0

        if (!reader.hasMore()) return null
        val state = reader.next()
        if (!state.isUniversal(TAG_ENUMERATED, false)) return null
        val bootState = smallInteger(state.content()) ?: return null
        if (bootState !in BOOT_STATE_VERIFIED..BOOT_STATE_FAILED) return null

        var bootHash = ByteArray(0)
        if (reader.hasMore()) {
            val hash = reader.next()
            if (!hash.isUniversal(TAG_OCTET_STRING, false)) return null
            bootHash = hash.content()
        }
        if (reader.hasMore()) return null

        return RootOfTrust(bootState, deviceLocked, bootKey.content(), bootHash)
    }

    /** A signed big-endian INTEGER/ENUMERATED of one to four bytes. */
    private fun smallInteger(content: ByteArray): Int? {
        if (content.isEmpty() || content.size > 4) return null
        var value = content[0].toInt() // sign-extends the first byte
        for (i in 1 until content.size) {
            value = (value shl 8) or (content[i].toInt() and 0xFF)
        }
        return value
    }

    // ------------------------------------------------------------------
    // DER walker
    // ------------------------------------------------------------------

    private const val CLASS_UNIVERSAL = 0
    private const val CLASS_CONTEXT = 2

    private const val TAG_BOOLEAN = 1
    private const val TAG_INTEGER = 2
    private const val TAG_OCTET_STRING = 4
    private const val TAG_ENUMERATED = 10
    private const val TAG_SEQUENCE = 16

    /** Largest tag number the walker accepts (four base-128 digits). */
    private const val MAX_TAG_NUMBER = (1 shl 28) - 1

    private class DerException(message: String) : Exception(message)

    /** One TLV: its tag and the bounds of its content within [buffer]. */
    private class DerElement(
        val tagClass: Int,
        val constructed: Boolean,
        val tagNumber: Int,
        private val buffer: ByteArray,
        private val start: Int,
        private val end: Int
    ) {
        val length: Int get() = end - start

        fun isUniversal(number: Int, constructed: Boolean): Boolean =
            tagClass == CLASS_UNIVERSAL && tagNumber == number && this.constructed == constructed

        fun content(): ByteArray = buffer.copyOfRange(start, end)

        fun children(): DerReader = DerReader(buffer, start, end)
    }

    /** Reads consecutive TLVs from `buffer[start, end)`. */
    private class DerReader(
        private val buffer: ByteArray,
        private var position: Int = 0,
        private val end: Int = buffer.size
    ) {
        fun hasMore(): Boolean = position < end

        fun next(): DerElement {
            val first = readByte()
            val tagClass = first ushr 6
            val constructed = (first and 0x20) != 0
            var tagNumber = first and 0x1F
            if (tagNumber == 0x1F) {
                // High-tag-number form: base-128 digits, high bit set on all but the last.
                tagNumber = 0
                var digits = 0
                while (true) {
                    val b = readByte()
                    if (digits == 0 && b == 0x80) throw DerException("non-minimal tag number")
                    if (++digits > 4) throw DerException("tag number too large")
                    tagNumber = (tagNumber shl 7) or (b and 0x7F)
                    if ((b and 0x80) == 0) break
                }
                if (tagNumber > MAX_TAG_NUMBER) throw DerException("tag number too large")
            }

            val lengthByte = readByte()
            val length = when {
                lengthByte < 0x80 -> lengthByte
                lengthByte == 0x80 -> throw DerException("indefinite length")
                else -> {
                    val count = lengthByte and 0x7F
                    if (count > 4) throw DerException("length too large")
                    var value = 0L
                    repeat(count) { value = (value shl 8) or readByte().toLong() }
                    if (value > Int.MAX_VALUE) throw DerException("length too large")
                    value.toInt()
                }
            }
            if (length > end - position) throw DerException("length overruns its container")

            val start = position
            position += length
            return DerElement(tagClass, constructed, tagNumber, buffer, start, position)
        }

        private fun readByte(): Int {
            if (position >= end) throw DerException("truncated")
            return buffer[position++].toInt() and 0xFF
        }
    }
}
