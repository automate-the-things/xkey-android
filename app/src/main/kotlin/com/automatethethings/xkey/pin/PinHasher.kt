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

import org.bouncycastle.crypto.generators.Argon2BytesGenerator
import org.bouncycastle.crypto.params.Argon2Parameters
import java.security.MessageDigest
import java.security.SecureRandom

/**
 * Argon2id password hashing utility for PIN management.
 *
 * Uses parameters matching the desktop xKey implementation:
 * - Memory: 64 MiB (65536 KiB)
 * - Time cost: 3 iterations
 * - Parallelism: 4 lanes
 * - Hash length: 32 bytes
 * - Salt length: 32 bytes for a new salt; a stored one of 16 bytes or more is used as it is
 *
 * These costs are version 1 of [PasswordKeyParams], the record stored beside
 * what was derived. A PIN whose record is version 2 is hashed by
 * [ApprovedPbkdf2] instead ([hashPinWith], [verifyPinWith]).
 *
 * Hashing runs Argon2id version 1.3, the recommended variant for password
 * hashing per RFC 9106, through the Argon2 reference implementation that the
 * app's build compiles ([NativeArgon2]). On a phone where that does not work,
 * Bouncy Castle's pure-Java [Argon2BytesGenerator] computes the same bytes, only
 * slower, so a stored hash verifies with either.
 */
object PinHasher {

    /** Memory cost in KiB (64 MiB). */
    internal const val MEMORY_COST_KIB = 65536

    /** Number of iterations (time cost). */
    internal const val TIME_COST = 3

    /** Degree of parallelism (number of lanes). */
    internal const val PARALLELISM = 4

    /** Output hash length in bytes. */
    internal const val HASH_LENGTH = 32

    /** Length of a new salt in bytes. */
    private const val SALT_LENGTH = 32

    /** Minimum PIN length in UTF-8 bytes. */
    const val MIN_PIN_LENGTH = 6

    /** Maximum PIN length in UTF-8 bytes. */
    const val MAX_PIN_LENGTH = 63

    /**
     * Generate a cryptographically secure random salt.
     *
     * @return A [SALT_LENGTH]-byte random salt suitable for Argon2id hashing.
     */
    fun generateSalt(): ByteArray {
        val salt = ByteArray(SALT_LENGTH)
        SecureRandom().nextBytes(salt)
        return salt
    }

    /**
     * Hash a PIN using Argon2id with the provided salt.
     *
     * The PIN is validated for length before hashing. The resulting hash
     * is deterministic for the same PIN and salt combination, enabling
     * verification without storing the plaintext PIN.
     *
     * @param pin The plaintext PIN string to hash.
     * @param salt The salt bytes to use: a new one from [generateSalt], or the stored one.
     * @return A [HASH_LENGTH]-byte Argon2id hash.
     * @throws IllegalArgumentException if the PIN length is outside the
     *         allowed range of [MIN_PIN_LENGTH]..[MAX_PIN_LENGTH] UTF-8 bytes.
     */
    fun hashPin(pin: String, salt: ByteArray): ByteArray {
        validatePinLength(pin)
        return withPinBytes(pin) { derive(it, salt, "PIN hash") }
    }

    /**
     * Runs [block] on the UTF-8 bytes of [pin] and clears them afterwards. The
     * [pin] itself is a string and cannot be cleared.
     */
    private inline fun <T> withPinBytes(pin: String, block: (ByteArray) -> T): T {
        val bytes = pin.toByteArray(Charsets.UTF_8)
        try {
            return block(bytes)
        } finally {
            bytes.fill(0)
        }
    }

    /** Serialises derivations: each one holds a [MEMORY_COST_KIB] matrix. */
    private val deriveLock = Any()

    /**
     * Argon2id version 1.3 of [input] under [salt] with the parameters above,
     * computed by [generator].
     *
     * Each derivation needs a matrix of [MEMORY_COST_KIB], in the system's
     * memory for the compiled library and on the managed heap for Bouncy
     * Castle. So derivations run one at a time, process-wide: a PIN check and a
     * vault unlock never need two matrices at once. The first derivation of a
     * process also computes the library's known answer, inside the same lock.
     * If the memory still cannot be had, this throws an [Argon2MemoryException]
     * and nothing is derived; a full heap is its cause, and it names [what].
     *
     * Callers block on the lock while another derivation runs, so they call
     * this off the main thread: [PinManager] moves PIN derivations to a
     * worker dispatcher.
     *
     * @param what Names the derivation in the error, e.g. "PIN hash".
     */
    internal fun derive(input: ByteArray, salt: ByteArray, what: String): ByteArray =
        derive(input, salt, what, generator)

    /**
     * The generator every [derive] without an explicit one calls, inside the
     * lock: the PIN hash and the vault passphrase verifier alike. It is the
     * compiled library with Bouncy Castle behind it. Tests swap it to hold a
     * derivation open and restore it afterwards.
     */
    @Volatile
    internal var generator: (Argon2Parameters, ByteArray, ByteArray) -> Unit = ::generate

    /**
     * Hears after each derivation which code computed it, [COMPILED] or
     * [BOUNCY_CASTLE], and nothing else. Only a test sets it.
     */
    @Volatile
    internal var observer: ((String) -> Unit)? = null

    /** The names [observer] gets. */
    internal const val COMPILED = "compiled"
    internal const val BOUNCY_CASTLE = "Bouncy Castle"

    /** [derive] with the generator call injectable, for tests. */
    internal fun derive(
        input: ByteArray,
        salt: ByteArray,
        what: String,
        generator: (Argon2Parameters, ByteArray, ByteArray) -> Unit
    ): ByteArray {
        val params = Argon2Parameters.Builder(Argon2Parameters.ARGON2_id)
            .withVersion(Argon2Parameters.ARGON2_VERSION_13)
            .withMemoryAsKB(MEMORY_COST_KIB)
            .withParallelism(PARALLELISM)
            .withIterations(TIME_COST)
            .withSalt(salt)
            .build()
        val out = ByteArray(HASH_LENGTH)
        synchronized(deriveLock) {
            try {
                generator(params, input, out)
            } catch (e: OutOfMemoryError) {
                throw Argon2MemoryException(
                    "Argon2id $what: the heap cannot hold the $MEMORY_COST_KIB KiB memory matrix",
                    e
                )
            }
        }
        return out
    }

    private fun generate(params: Argon2Parameters, input: ByteArray, out: ByteArray) {
        if (NativeArgon2.compute(params, input, out)) {
            observer?.invoke(COMPILED)
        } else {
            generateWithBouncyCastle(params, input, out)
        }
    }

    /** What [generate] does without the library. A test makes it the [generator] to leave the library out. */
    internal fun generateWithBouncyCastle(params: Argon2Parameters, input: ByteArray, out: ByteArray) {
        val generator = Argon2BytesGenerator()
        generator.init(params)
        generator.generateBytes(input, out)
        observer?.invoke(BOUNCY_CASTLE)
    }

    /**
     * Verify a PIN against a previously computed hash.
     *
     * Computes the Argon2id hash of the provided PIN with the given salt
     * and compares it to the expected hash in constant time with
     * [MessageDigest.isEqual], so the comparison leaks no timing about how
     * many leading bytes match.
     *
     * @param pin The plaintext PIN to verify.
     * @param salt The salt that was used when the hash was originally computed.
     * @param expectedHash The expected hash to compare against.
     * @return `true` if the PIN matches the expected hash, `false` otherwise.
     * @throws IllegalArgumentException if the PIN length is outside the allowed range.
     */
    fun verifyPin(pin: String, salt: ByteArray, expectedHash: ByteArray): Boolean {
        val hash = hashPin(pin, salt)
        return MessageDigest.isEqual(hash, expectedHash)
    }

    /**
     * Hash a PIN as [derivation] says: the algorithm of its version, its salt.
     *
     * Version 1 is [hashPin]. Every other version goes through
     * [PasswordKeyParams.derive], and none falls back to another one.
     *
     * @throws IllegalArgumentException if the PIN length is outside the allowed range.
     * @throws UnknownDerivationException if the app does not know the record.
     * @throws ApprovedDerivationException if version 2 cannot be derived.
     */
    internal fun hashPinWith(derivation: PasswordKeyParams, pin: String): ByteArray {
        if (derivation.version == PasswordKeyParams.ARGON2ID_VERSION) return hashPin(pin, derivation.salt)
        validatePinLength(pin)
        return withPinBytes(pin) { PasswordKeyParams.derive(derivation, it, "PIN hash") }
    }

    /**
     * Verify a PIN against a hash that was derived as [derivation] says. The
     * comparison is [verifyPin]'s, in constant time.
     *
     * @return `true` if the PIN matches; an algorithm that is refused gives no
     *         answer but the exception of [hashPinWith].
     */
    internal fun verifyPinWith(derivation: PasswordKeyParams, pin: String, expectedHash: ByteArray): Boolean {
        if (derivation.version == PasswordKeyParams.ARGON2ID_VERSION) {
            return verifyPin(pin, derivation.salt, expectedHash)
        }
        return MessageDigest.isEqual(hashPinWith(derivation, pin), expectedHash)
    }

    /**
     * Validate that a PIN's UTF-8 byte length is within the allowed range.
     *
     * @param pin The PIN string to validate.
     * @throws IllegalArgumentException if the PIN length is outside
     *         [MIN_PIN_LENGTH]..[MAX_PIN_LENGTH] UTF-8 bytes.
     */
    fun validatePinLength(pin: String) {
        val byteLength = withPinBytes(pin) { it.size }
        require(byteLength in MIN_PIN_LENGTH..MAX_PIN_LENGTH) {
            "PIN must be $MIN_PIN_LENGTH-$MAX_PIN_LENGTH UTF-8 bytes, got $byteLength"
        }
    }
}

/**
 * An Argon2id derivation could not get its memory matrix. Nothing was derived.
 * [cause] is the [OutOfMemoryError] when the heap could not hold it, and `null`
 * when the system did not give the compiled library its memory.
 */
internal class Argon2MemoryException(message: String, cause: Throwable? = null) : IllegalStateException(message, cause)
