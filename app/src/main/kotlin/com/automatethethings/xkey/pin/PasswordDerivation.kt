/*
 * Copyright (c) 2025 Jeremy Hahn
 * Copyright (c) 2025 Automate The Things, LLC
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
package com.automatethethings.xkey.pin

import org.json.JSONException
import org.json.JSONObject
import java.util.Base64

/**
 * How a value was derived from a PIN or a passphrase: the derivation's
 * version, its algorithm, the salt, the costs and the length of the result.
 *
 * It is stored beside what was derived, in the JSON text go-xkms writes for
 * its own `PasswordKeyParams`, member for member and byte for byte ([text]).
 * A version stands for one algorithm with one set of costs. Every member is
 * stored all the same, and a record in which one of them is not its version's
 * is refused ([requireKnown]) before anything is derived.
 *
 * The constructor checks nothing, so a record that is not known can be
 * described; [text] and [derive] refuse it.
 */
internal class PasswordKeyParams(
    val version: Int,
    val algorithm: String,
    val salt: ByteArray,
    val time: Int,
    val memoryKib: Int,
    val threads: Int,
    val keyLength: Int
) {

    /**
     * The one check of a record: its version is one the app knows, each member
     * is that version's, and the salt has [MIN_SALT_LENGTH] bytes or more.
     *
     * @return this record.
     * @throws UnknownDerivationException naming the member at fault.
     */
    fun requireKnown(): PasswordKeyParams {
        val known = versionOf(version)
        if (algorithm != known.algorithm) throw refused(ALGORITHM)
        if (salt.size < MIN_SALT_LENGTH) throw refused(SALT)
        if (time != known.time) throw refused(TIME)
        if (memoryKib != known.memoryKib) throw refused(MEMORY_KIB)
        if (threads != known.threads) throw refused(THREADS)
        if (keyLength != known.keyLength) throw refused(KEY_LENGTH)
        return this
    }

    /**
     * The record's JSON text: go-xkms's members in go-xkms's order, no spaces,
     * the salt in standard base64 with padding, `/` and `+` as they are. The
     * text is written here and not by a JSON library, because it is part of
     * the additional data of a vault's passphrase wrap, and libraries differ
     * in the order of members and in what they escape.
     *
     * @throws UnknownDerivationException if the record is not a known one.
     */
    fun text(): String {
        requireKnown()
        return "{\"$VERSION\":$version,\"$ALGORITHM\":\"$algorithm\"," +
            "\"$SALT\":\"${Base64.getEncoder().encodeToString(salt)}\"," +
            "\"$TIME\":$time,\"$MEMORY_KIB\":$memoryKib,\"$THREADS\":$threads,\"$KEY_LENGTH\":$keyLength}"
    }

    /** The values that belong to one version. */
    private class Version(
        val algorithm: String,
        val time: Int,
        val memoryKib: Int,
        val threads: Int,
        val keyLength: Int
    )

    companion object {
        /** The least number of salt bytes a record may have. */
        const val MIN_SALT_LENGTH = 16

        private const val VERSION = "version"
        private const val ALGORITHM = "algorithm"
        private const val SALT = "salt"
        private const val TIME = "time"
        private const val MEMORY_KIB = "memory_kib"
        private const val THREADS = "threads"
        private const val KEY_LENGTH = "key_length"

        private val MEMBERS = setOf(VERSION, ALGORITHM, SALT, TIME, MEMORY_KIB, THREADS, KEY_LENGTH)

        /** The version a new record gets. */
        private const val CURRENT_VERSION = 1

        /** Every version the app knows: 1 is Argon2id with [PinHasher]'s costs. */
        private val VERSIONS = mapOf(
            1 to Version(
                algorithm = "Argon2id",
                time = PinHasher.TIME_COST,
                memoryKib = PinHasher.MEMORY_COST_KIB,
                threads = PinHasher.PARALLELISM,
                keyLength = PinHasher.HASH_LENGTH
            )
        )

        /** A record for a new PIN or passphrase, with a new random salt of [PinHasher.generateSalt]. */
        fun create(): PasswordKeyParams = ofVersion(CURRENT_VERSION, PinHasher.generateSalt())

        /** The version 1 record with [salt]: the derivation of a PIN hash stored without a record. */
        fun version1(salt: ByteArray): PasswordKeyParams = ofVersion(1, salt)

        /**
         * Reads the text of a record.
         *
         * @throws UnknownDerivationException if it is not JSON or not a known record.
         */
        fun parse(text: String): PasswordKeyParams {
            val json = try {
                JSONObject(text)
            } catch (_: JSONException) {
                // The parser's message can quote the text, so it is not passed on.
                throw UnknownDerivationException("the record of a password derivation is not a JSON object")
            }
            return fromJson(json)
        }

        /**
         * Reads a record. Each member is there with its JSON type, and there
         * is no member besides those of the record's version.
         *
         * @throws UnknownDerivationException if it is not a known record.
         */
        fun fromJson(json: JSONObject): PasswordKeyParams {
            val version = json.int(VERSION)
            versionOf(version)
            if (json.keys().asSequence().any { it !in MEMBERS }) {
                throw UnknownDerivationException(
                    "the record of a password derivation has a member its version does not have"
                )
            }
            return PasswordKeyParams(
                version = version,
                algorithm = json.string(ALGORITHM),
                salt = decodeSalt(json.string(SALT)),
                time = json.int(TIME),
                memoryKib = json.int(MEMORY_KIB),
                threads = json.int(THREADS),
                keyLength = json.int(KEY_LENGTH)
            ).requireKnown()
        }

        /**
         * Derives [input]'s key as [params] says.
         *
         * @param what Names the derivation in an error, e.g. "vault passphrase".
         * @throws UnknownDerivationException if the record is not a known one; nothing is derived.
         */
        fun derive(params: PasswordKeyParams, input: ByteArray, what: String): ByteArray =
            PinHasher.derive(input, params.requireKnown().salt, what)

        private fun ofVersion(version: Int, salt: ByteArray): PasswordKeyParams {
            val known = versionOf(version)
            return PasswordKeyParams(
                version, known.algorithm, salt, known.time, known.memoryKib, known.threads, known.keyLength
            )
        }

        private fun versionOf(version: Int): Version = VERSIONS[version] ?: throw refused(VERSION)

        private fun JSONObject.int(name: String): Int = opt(name) as? Int ?: throw refused(name)

        private fun JSONObject.string(name: String): String = opt(name) as? String ?: throw refused(name)

        /** The salt's bytes; only the one spelling [text] gives them is accepted. */
        private fun decodeSalt(encoded: String): ByteArray {
            val salt = try {
                Base64.getDecoder().decode(encoded)
            } catch (_: IllegalArgumentException) {
                throw refused(SALT)
            }
            if (Base64.getEncoder().encodeToString(salt) != encoded) throw refused(SALT)
            return salt
        }

        private fun refused(member: String) = UnknownDerivationException(
            "the record of a password derivation is not one this app knows: member \"$member\""
        )
    }
}

/**
 * The record of a derivation is not one the app knows, so nothing was derived
 * and nothing compared. The message names the member at fault, never a value.
 */
internal class UnknownDerivationException(message: String) : IllegalArgumentException(message)
