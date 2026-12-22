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
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger

/**
 * Unit tests for [PinHasher].
 *
 * PIN length validation and salt generation. Hashing and verification are
 * checked against committed known-answer vectors in [Argon2KnownAnswerTest].
 */
class PinHasherTest {

    // -------------------------------------------------------------------------
    // generateSalt tests
    // -------------------------------------------------------------------------

    @Test
    fun `generateSalt returns 16 bytes`() {
        val salt = PinHasher.generateSalt()

        assertEquals(
            "Salt must be 16 bytes (SALT_LENGTH)",
            16,
            salt.size
        )
    }

    @Test
    fun `generateSalt returns unique salts`() {
        val salt1 = PinHasher.generateSalt()
        val salt2 = PinHasher.generateSalt()

        assertFalse(
            "Two consecutive generateSalt calls must produce different values",
            salt1.contentEquals(salt2)
        )
    }

    // -------------------------------------------------------------------------
    // validatePinLength tests
    // -------------------------------------------------------------------------

    @Test(expected = IllegalArgumentException::class)
    fun `validatePinLength rejects too short pin`() {
        PinHasher.validatePinLength("12345") // 5 bytes -- below MIN_PIN_LENGTH (6)
    }

    @Test(expected = IllegalArgumentException::class)
    fun `validatePinLength rejects too long pin`() {
        // 64 ASCII characters = 64 UTF-8 bytes, exceeding MAX_PIN_LENGTH (63)
        val longPin = "a".repeat(64)
        PinHasher.validatePinLength(longPin)
    }

    @Test
    fun `validatePinLength accepts minimum length pin`() {
        // 6 ASCII characters = 6 UTF-8 bytes = MIN_PIN_LENGTH
        PinHasher.validatePinLength("123456")
        // No exception means pass
    }

    @Test
    fun `validatePinLength accepts maximum length pin`() {
        // 63 ASCII characters = 63 UTF-8 bytes = MAX_PIN_LENGTH
        val maxPin = "a".repeat(63)
        PinHasher.validatePinLength(maxPin)
        // No exception means pass
    }

    // -------------------------------------------------------------------------
    // derive tests
    // -------------------------------------------------------------------------

    @Test
    fun `derive hands the generator Argon2id v1_3 with the stored parameters`() {
        val salt = ByteArray(16) { it.toByte() }
        var seen: Argon2Parameters? = null
        val out = PinHasher.derive("123456".toByteArray(), salt, "PIN hash") { params, _, out ->
            seen = params
            out.fill(7)
        }

        val params = checkNotNull(seen) { "the generator was not called" }
        assertEquals(Argon2Parameters.ARGON2_id, params.type)
        assertEquals(Argon2Parameters.ARGON2_VERSION_13, params.version)
        assertEquals(65536, params.memory)
        assertEquals(3, params.iterations)
        assertEquals(4, params.lanes)
        assertArrayEquals(salt, params.salt)
        assertArrayEquals(ByteArray(32) { 7 }, out)
    }

    @Test
    fun `a heap that cannot hold the matrix fails as Argon2MemoryException naming the derivation`() {
        val oom = OutOfMemoryError("test heap")
        try {
            PinHasher.derive("123456".toByteArray(), ByteArray(16), "PIN hash") { _, _, _ -> throw oom }
            fail("derive returned without a matrix")
        } catch (e: Argon2MemoryException) {
            assertSame(oom, e.cause)
            assertTrue(e.message!!, e.message!!.contains("PIN hash"))
        }

        // The failed derivation released the lock.
        val out = PinHasher.derive("123456".toByteArray(), ByteArray(16), "PIN hash") { _, _, o -> o.fill(1) }
        assertArrayEquals(ByteArray(32) { 1 }, out)
    }

    @Test
    fun `derivations run one at a time so only one matrix is on the heap`() {
        val running = AtomicInteger()
        val most = AtomicInteger()
        val threads = 4
        val start = CountDownLatch(1)
        val pool = Executors.newFixedThreadPool(threads)
        try {
            val futures = (1..threads).map {
                pool.submit {
                    start.await(10, TimeUnit.SECONDS)
                    PinHasher.derive("123456".toByteArray(), ByteArray(16), "PIN hash") { _, _, _ ->
                        most.accumulateAndGet(running.incrementAndGet(), ::maxOf)
                        Thread.sleep(50)
                        running.decrementAndGet()
                    }
                }
            }
            start.countDown()
            futures.forEach { it.get(10, TimeUnit.SECONDS) }
        } finally {
            pool.shutdownNow()
            assertTrue("derive threads did not stop", pool.awaitTermination(10, TimeUnit.SECONDS))
        }

        assertEquals(1, most.get())
    }
}
