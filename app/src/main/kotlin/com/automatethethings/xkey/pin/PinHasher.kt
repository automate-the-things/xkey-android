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
 * - Salt length: 16 bytes
 *
 * Hashing runs Argon2id version 1.3, the recommended variant for password
 * hashing per RFC 9106, through Bouncy Castle's pure-Java
 * [Argon2BytesGenerator]. Its output is byte-identical to the Argon2 reference
 * implementation for the same inputs, so hashes stored by earlier releases
 * verify unchanged.
 */
object PinHasher {

    /** Memory cost in KiB (64 MiB). */
    private const val MEMORY_COST_KIB = 65536

    /** Number of iterations (time cost). */
    private const val TIME_COST = 3

    /** Degree of parallelism (number of lanes). */
    private const val PARALLELISM = 4

    /** Output hash length in bytes. */
    private const val HASH_LENGTH = 32

    /** Salt length in bytes. */
    private const val SALT_LENGTH = 16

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
     * @param salt The salt bytes to use (must be [SALT_LENGTH] bytes).
     * @return A [HASH_LENGTH]-byte Argon2id hash.
     * @throws IllegalArgumentException if the PIN length is outside the
     *         allowed range of [MIN_PIN_LENGTH]..[MAX_PIN_LENGTH] UTF-8 bytes.
     */
    fun hashPin(pin: String, salt: ByteArray): ByteArray {
        validatePinLength(pin)
        val params = Argon2Parameters.Builder(Argon2Parameters.ARGON2_id)
            .withVersion(Argon2Parameters.ARGON2_VERSION_13)
            .withMemoryAsKB(MEMORY_COST_KIB)
            .withParallelism(PARALLELISM)
            .withIterations(TIME_COST)
            .withSalt(salt)
            .build()
        val hash = ByteArray(HASH_LENGTH)
        val generator = Argon2BytesGenerator()
        generator.init(params)
        generator.generateBytes(pin.toByteArray(Charsets.UTF_8), hash)
        return hash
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
     * Validate that a PIN's UTF-8 byte length is within the allowed range.
     *
     * @param pin The PIN string to validate.
     * @throws IllegalArgumentException if the PIN length is outside
     *         [MIN_PIN_LENGTH]..[MAX_PIN_LENGTH] UTF-8 bytes.
     */
    fun validatePinLength(pin: String) {
        val byteLength = pin.toByteArray(Charsets.UTF_8).size
        require(byteLength in MIN_PIN_LENGTH..MAX_PIN_LENGTH) {
            "PIN must be $MIN_PIN_LENGTH-$MAX_PIN_LENGTH UTF-8 bytes, got $byteLength"
        }
    }
}
