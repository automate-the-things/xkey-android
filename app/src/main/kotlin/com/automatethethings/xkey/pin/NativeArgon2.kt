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

import org.bouncycastle.crypto.params.Argon2Parameters
import java.security.MessageDigest

/**
 * The Argon2 reference implementation that the app's own build compiles
 * (`app/src/main/cpp`). This is the only code of the app that loads a library
 * of its own or declares an external function, and [PinHasher] is its only
 * caller.
 *
 * The library computes one hash, with [PinHasher]'s costs, and takes no others.
 * It is used only after it gave a known answer in this process. When it does
 * not load, gives another answer or cannot run its threads, it is off for as
 * long as the process lives, and [compute] leaves the hash to its caller.
 *
 * [PinHasher.derive] calls this inside its lock, so one thread at a time loads
 * the library, checks it and uses it.
 */
internal object NativeArgon2 {

    private enum class State { NOT_TRIED, IN_USE, OFF }

    @Volatile
    private var state = State.NOT_TRIED

    /** Loads the library. Tests swap it and [call], and restore both afterwards. */
    @Volatile
    internal var load: () -> Unit = { System.loadLibrary("xkey_argon2") }

    /** The external function: input, salt, place for the hash. */
    @Volatile
    internal var call: (ByteArray, ByteArray, ByteArray) -> Int = { input, salt, out -> hash(input, salt, out) }

    /** Forgets what this process knows about the library. For tests. */
    internal fun reset() {
        state = State.NOT_TRIED
    }

    /**
     * Writes the Argon2id hash of [input] to [out], if the library can.
     *
     * An empty input and a salt under [PasswordKeyParams.MIN_SALT_LENGTH] bytes
     * are not for the library: they get `false` and change nothing.
     *
     * @param params The parameters of [PinHasher]; the salt is taken from here.
     * @return `false` when the library did not compute it; [out] holds zeros then.
     * @throws IllegalArgumentException if [params] or the length of [out] are
     *   not [PinHasher]'s.
     * @throws Argon2MemoryException if the memory could not be had. The library
     *   stays as it was, so the next call tries again.
     */
    fun compute(params: Argon2Parameters, input: ByteArray, out: ByteArray): Boolean {
        requireOwnParameters(params, out)
        val salt = params.salt
        if (input.isEmpty() || salt.size < PasswordKeyParams.MIN_SALT_LENGTH) return false
        if (state == State.NOT_TRIED) state = if (givesKnownAnswer()) State.IN_USE else State.OFF
        if (state == State.OFF) return false
        if (succeeds(input, salt, out)) return true
        state = State.OFF
        out.fill(0)
        return false
    }

    /** The library takes no costs, so any others would be answered with the wrong hash. */
    private fun requireOwnParameters(params: Argon2Parameters, out: ByteArray) {
        require(
            params.type == Argon2Parameters.ARGON2_id &&
                params.version == Argon2Parameters.ARGON2_VERSION_13 &&
                params.memory == PinHasher.MEMORY_COST_KIB &&
                params.iterations == PinHasher.TIME_COST &&
                params.lanes == PinHasher.PARALLELISM &&
                out.size == PinHasher.HASH_LENGTH
        ) { "the compiled Argon2 has the parameters of PinHasher and no others" }
        require(params.secret.isNullOrEmpty() && params.additional.isNullOrEmpty()) {
            "the compiled Argon2 takes no secret and no associated data"
        }
    }

    /** Loads the library and has it compute one hash that is known. */
    private fun givesKnownAnswer(): Boolean {
        try {
            load()
        } catch (_: LinkageError) {
            return false
        } catch (_: SecurityException) {
            return false
        }
        val out = ByteArray(PinHasher.HASH_LENGTH)
        return succeeds(KNOWN_INPUT.toByteArray(Charsets.UTF_8), hexToBytes(KNOWN_SALT_HEX), out) &&
            MessageDigest.isEqual(hexToBytes(KNOWN_HASH_HEX), out)
    }

    /**
     * One call of the library.
     *
     * @return `false` for every answer after which it is not to be used again.
     * @throws Argon2MemoryException if the memory could not be had.
     */
    private fun succeeds(input: ByteArray, salt: ByteArray, out: ByteArray): Boolean {
        val answer = try {
            call(input, salt, out)
        } catch (_: LinkageError) {
            return false
        }
        if (answer == MEMORY_ALLOCATION_ERROR) {
            throw Argon2MemoryException(
                "Argon2id: the system did not give the ${PinHasher.MEMORY_COST_KIB} KiB of working memory"
            )
        }
        return answer == OK
    }

    /**
     * `argon2_jni.c`: writes the hash and answers [OK], or answers another
     * number and leaves [out] as it was. The library finds it by the names of
     * this class and function, which `proguard-rules.pro` keeps.
     */
    @JvmStatic
    private external fun hash(input: ByteArray, salt: ByteArray, out: ByteArray): Int

    private fun ByteArray?.isNullOrEmpty(): Boolean = this == null || isEmpty()

    private fun hexToBytes(hex: String): ByteArray =
        ByteArray(hex.length / 2) { i -> hex.substring(2 * i, 2 * i + 2).toInt(16).toByte() }

    /** Numbers of `argon2.h`. */
    private const val OK = 0
    private const val MEMORY_ALLOCATION_ERROR = -22

    /** The published test vector `pin-6-ascii` of `argon2-kat/vectors.json`. */
    internal const val KNOWN_INPUT = "246810"
    internal const val KNOWN_SALT_HEX = "000102030405060708090a0b0c0d0e0f"
    internal const val KNOWN_HASH_HEX = "79b13e4a82ebbba314b30645a7b2c994fff6c26598937616d12eb87e118440ee"
}
