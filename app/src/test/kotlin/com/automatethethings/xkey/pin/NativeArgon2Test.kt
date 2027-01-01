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
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertSame
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.util.Collections
import java.util.concurrent.CyclicBarrier
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

/**
 * When [PinHasher] uses the compiled Argon2, and what it does when it cannot.
 *
 * The host JVM has no such library, so each case puts its own functions in the
 * place of loading and of the external call. The one that stands for a working
 * library computes with Bouncy Castle; `scripts/argon2-kat/reference-kat.sh`
 * checks the C code itself.
 */
class NativeArgon2Test {

    private val load = NativeArgon2.load
    private val call = NativeArgon2.call
    private val generator = PinHasher.generator

    /** What the stand-in for the library did, in order: `load`, or the input of a call. */
    private val used = Collections.synchronizedList(mutableListOf<String>())

    /** Which code computed each derivation, as the observer heard it. */
    private val computedBy = Collections.synchronizedList(mutableListOf<String>())

    private val vector = Argon2KatVectors.named("pin-63-utf8")

    @Before
    fun setUp() {
        NativeArgon2.reset()
        NativeArgon2.load = { used += LOAD }
        NativeArgon2.call = { input, salt, out -> answer(input, salt, out) }
        PinHasher.observer = { computedBy += it }
    }

    @After
    fun tearDown() {
        NativeArgon2.load = load
        NativeArgon2.call = call
        NativeArgon2.reset()
        PinHasher.generator = generator
        PinHasher.observer = null
    }

    @Test
    fun `the library is used once it gave the known answer, which is asked for once`() {
        assertVectorHashed()
        assertVectorHashed()

        assertEquals(listOf(LOAD, KNOWN_INPUT, VECTOR, VECTOR), used)
        assertEquals(listOf(PinHasher.COMPILED, PinHasher.COMPILED), computedBy)
    }

    @Test
    fun `a library that does not load leaves the hash to Bouncy Castle`() {
        for (failure in listOf(
            UnsatisfiedLinkError("no library"), NoClassDefFoundError("no class"), SecurityException("not allowed")
        )) {
            NativeArgon2.reset()
            used.clear()
            computedBy.clear()
            NativeArgon2.load = { used += LOAD; throw failure }

            assertVectorHashed()
            assertVectorHashed()

            assertEquals("$failure: tried once, never called", listOf(LOAD), used)
            assertEquals(listOf(PinHasher.BOUNCY_CASTLE, PinHasher.BOUNCY_CASTLE), computedBy)
        }
    }

    @Test
    fun `a library without the function leaves the hash to Bouncy Castle`() {
        NativeArgon2.call = { input, _, _ ->
            used += String(input)
            throw UnsatisfiedLinkError("no such function")
        }

        assertVectorHashed()
        assertVectorHashed()

        assertEquals(listOf(LOAD, KNOWN_INPUT), used)
        assertEquals(listOf(PinHasher.BOUNCY_CASTLE, PinHasher.BOUNCY_CASTLE), computedBy)
    }

    @Test
    fun `a library that fails its known answer is not used again`() {
        NativeArgon2.call = { input, salt, out ->
            answer(input, salt, out).also { out[out.size - 1] = (out.last() + 1).toByte() }
        }

        assertVectorHashed()
        assertVectorHashed()

        assertEquals(listOf(LOAD, KNOWN_INPUT), used)
        assertEquals(listOf(PinHasher.BOUNCY_CASTLE, PinHasher.BOUNCY_CASTLE), computedBy)
    }

    @Test
    fun `a thread failure or an unknown answer in the known answer leaves the hash to Bouncy Castle`() {
        for (code in listOf(THREAD_FAIL, UNKNOWN_ANSWER)) {
            NativeArgon2.reset()
            used.clear()
            NativeArgon2.call = { input, _, _ ->
                used += String(input)
                code
            }

            assertVectorHashed()
            assertVectorHashed()

            assertEquals("answer $code", listOf(LOAD, KNOWN_INPUT), used)
        }
        assertEquals(List(4) { PinHasher.BOUNCY_CASTLE }, computedBy)
    }

    @Test
    fun `a thread failure or an unknown answer in a later call gives the right hash and ends the use`() {
        for (code in listOf(THREAD_FAIL, UNKNOWN_ANSWER)) {
            NativeArgon2.reset()
            used.clear()
            computedBy.clear()
            var failing = false
            NativeArgon2.call = { input, salt, out ->
                if (failing) {
                    used += String(input)
                    // Half a hash, which nobody may get to see.
                    out.fill(0x5a, 0, out.size / 2)
                    code
                } else {
                    answer(input, salt, out)
                }
            }

            assertVectorHashed()
            failing = true
            assertVectorHashed()
            failing = false
            assertVectorHashed()

            assertEquals("answer $code", listOf(LOAD, KNOWN_INPUT, VECTOR, VECTOR), used)
            assertEquals(
                listOf(PinHasher.COMPILED, PinHasher.BOUNCY_CASTLE, PinHasher.BOUNCY_CASTLE), computedBy
            )
        }
    }

    @Test
    fun `what the library wrote before it failed is overwritten before Bouncy Castle is asked`() {
        NativeArgon2.compute(parameters(), "123456".toByteArray(), ByteArray(PinHasher.HASH_LENGTH))
        NativeArgon2.call = { _, _, out ->
            out.fill(0x5a)
            THREAD_FAIL
        }
        val out = ByteArray(PinHasher.HASH_LENGTH)

        assertFalse(NativeArgon2.compute(parameters(), "123456".toByteArray(), out))

        assertArrayEquals(ByteArray(PinHasher.HASH_LENGTH), out)
    }

    @Test
    fun `no memory is an Argon2MemoryException and is not tried elsewhere`() {
        assertVectorHashed()
        computedBy.clear()
        val working = NativeArgon2.call
        NativeArgon2.call = { _, _, _ -> NO_MEMORY }

        assertThrows(Argon2MemoryException::class.java) { hashVector() }
        assertEquals("nothing was computed", emptyList<String>(), computedBy)

        NativeArgon2.call = working
        assertVectorHashed()
        assertEquals("the library stays in use", listOf(PinHasher.COMPILED), computedBy)
    }

    @Test
    fun `no memory in the known answer refuses the entry, and the next one tries again`() {
        val working = NativeArgon2.call
        NativeArgon2.call = { input, _, _ ->
            used += String(input)
            NO_MEMORY
        }

        assertThrows(Argon2MemoryException::class.java) { hashVector() }
        assertEquals(listOf(LOAD, KNOWN_INPUT), used)
        assertEquals("nothing was computed", emptyList<String>(), computedBy)

        used.clear()
        NativeArgon2.call = working
        assertVectorHashed()
        assertEquals(listOf(LOAD, KNOWN_INPUT, VECTOR), used)
        assertEquals(listOf(PinHasher.COMPILED), computedBy)
    }

    @Test
    fun `a heap that is full on the way to the library is an Argon2MemoryException too`() {
        val heap = OutOfMemoryError("test heap")
        NativeArgon2.load = { throw heap }

        assertSame(heap, assertThrows(Argon2MemoryException::class.java) { hashVector() }.cause)
        assertEquals("nothing was computed", emptyList<String>(), computedBy)

        NativeArgon2.load = { used += LOAD }
        assertVectorHashed()
        assertEquals(listOf(PinHasher.COMPILED), computedBy)
    }

    @Test
    fun `the call carries version 1_3 and the parameters of PinHasher`() {
        val seen = mutableListOf<Argon2Parameters>()
        val real = PinHasher.generator
        PinHasher.generator = { params, input, out ->
            seen += params
            real(params, input, out)
        }
        val arrays = mutableListOf<List<ByteArray>>()
        NativeArgon2.call = { input, salt, out ->
            arrays += listOf(input.clone(), salt.clone(), out.clone())
            answer(input, salt, out)
        }

        assertVectorHashed()

        val params = seen.single()
        assertEquals(Argon2Parameters.ARGON2_id, params.type)
        assertEquals(0x13, params.version)
        assertEquals(65536, params.memory)
        assertEquals(3, params.iterations)
        assertEquals(4, params.lanes)
        val (input, salt, out) = arrays.last()
        assertArrayEquals(vector.password, input)
        assertArrayEquals(vector.salt, salt)
        assertEquals(32, out.size)
        assertEquals(listOf(PinHasher.COMPILED), computedBy)
    }

    @Test
    fun `other parameters are refused before the library is touched`() {
        val others = mapOf(
            "Argon2i" to parameters(type = Argon2Parameters.ARGON2_i),
            "Argon2d" to parameters(type = Argon2Parameters.ARGON2_d),
            "version 1.0" to parameters { withVersion(Argon2Parameters.ARGON2_VERSION_10) },
            "less memory" to parameters { withMemoryAsKB(PinHasher.MEMORY_COST_KIB - 1) },
            "more memory" to parameters { withMemoryAsKB(PinHasher.MEMORY_COST_KIB + 1) },
            "fewer passes" to parameters { withIterations(PinHasher.TIME_COST - 1) },
            "fewer lanes" to parameters { withParallelism(PinHasher.PARALLELISM - 1) },
            "a secret" to parameters { withSecret(byteArrayOf(1)) },
            "associated data" to parameters { withAdditional(byteArrayOf(1)) }
        )
        for ((name, params) in others) {
            assertThrows(name, IllegalArgumentException::class.java) {
                NativeArgon2.compute(params, "123456".toByteArray(), ByteArray(PinHasher.HASH_LENGTH))
            }
        }
        for (length in listOf(0, PinHasher.HASH_LENGTH - 1, PinHasher.HASH_LENGTH + 1)) {
            assertThrows("$length bytes", IllegalArgumentException::class.java) {
                NativeArgon2.compute(parameters(), "123456".toByteArray(), ByteArray(length))
            }
        }
        assertEquals("the library was not touched", emptyList<String>(), used)
    }

    @Test
    fun `an empty input and a short salt go to Bouncy Castle and change nothing`() {
        val short = ByteArray(PasswordKeyParams.MIN_SALT_LENGTH - 1) { it.toByte() }
        for ((input, salt) in listOf(ByteArray(0) to vector.salt, "123456".toByteArray() to short)) {
            assertArrayEquals(bouncyCastle(input, salt), PinHasher.derive(input, salt, "test"))
        }
        assertEquals("the library was not touched", emptyList<String>(), used)

        assertVectorHashed()
        assertArrayEquals(
            bouncyCastle(ByteArray(0), vector.salt), PinHasher.derive(ByteArray(0), vector.salt, "test")
        )
        assertVectorHashed()

        assertEquals(listOf(LOAD, KNOWN_INPUT, VECTOR, VECTOR), used)
        assertEquals(
            listOf(
                PinHasher.BOUNCY_CASTLE, PinHasher.BOUNCY_CASTLE,
                PinHasher.COMPILED, PinHasher.BOUNCY_CASTLE, PinHasher.COMPILED
            ),
            computedBy
        )
    }

    @Test
    fun `two threads at the first use ask for one known answer, one after the other`() {
        val inside = Collections.synchronizedList(mutableListOf<Int>())
        val running = java.util.concurrent.atomic.AtomicInteger()
        NativeArgon2.call = { input, salt, out ->
            inside += running.incrementAndGet()
            answer(input, salt, out).also { running.decrementAndGet() }
        }
        val together = CyclicBarrier(2)
        val pool = Executors.newFixedThreadPool(2)
        try {
            val hashes = List(2) {
                pool.submit<ByteArray> {
                    together.await(10, TimeUnit.SECONDS)
                    hashVector()
                }
            }
            hashes.forEach { assertArrayEquals(vector.tag, it.get(60, TimeUnit.SECONDS)) }
        } finally {
            pool.shutdownNow()
        }

        assertEquals(listOf(LOAD, KNOWN_INPUT, VECTOR, VECTOR), used)
        assertEquals("never two calls at once", listOf(1, 1, 1), inside)
    }

    @Test
    fun `the known answer is a vector of the reference implementation`() {
        val known = Argon2KatVectors.named("pin-6-ascii")

        assertArrayEquals(known.password, NativeArgon2.KNOWN_INPUT.toByteArray(Charsets.UTF_8))
        assertArrayEquals(known.salt, Argon2KatVectors.hex(NativeArgon2.KNOWN_SALT_HEX))
        assertArrayEquals(known.tag, Argon2KatVectors.hex(NativeArgon2.KNOWN_HASH_HEX))
    }

    @Test
    fun `the host has no library, so Bouncy Castle computes`() {
        NativeArgon2.load = load
        NativeArgon2.call = call

        assertVectorHashed()

        assertEquals(listOf(PinHasher.BOUNCY_CASTLE), computedBy)
        assertTrue(used.isEmpty())
    }

    private fun hashVector(): ByteArray = PinHasher.hashPin(checkNotNull(vector.input), vector.salt)

    private fun assertVectorHashed() = assertArrayEquals(vector.tag, hashVector())

    /** What the library does when nothing is wrong. */
    private fun answer(input: ByteArray, salt: ByteArray, out: ByteArray): Int {
        used += String(input)
        bouncyCastle(input, salt).copyInto(out)
        return 0
    }

    private fun bouncyCastle(input: ByteArray, salt: ByteArray): ByteArray {
        val out = ByteArray(PinHasher.HASH_LENGTH)
        Argon2BytesGenerator().apply { init(parameters { withSalt(salt) }) }.generateBytes(input, out)
        return out
    }

    private fun parameters(
        type: Int = Argon2Parameters.ARGON2_id,
        change: Argon2Parameters.Builder.() -> Unit = {}
    ): Argon2Parameters = Argon2Parameters.Builder(type)
        .withVersion(Argon2Parameters.ARGON2_VERSION_13)
        .withMemoryAsKB(PinHasher.MEMORY_COST_KIB)
        .withParallelism(PinHasher.PARALLELISM)
        .withIterations(PinHasher.TIME_COST)
        .withSalt(vector.salt)
        .apply(change)
        .build()

    private companion object {
        const val LOAD = "load"

        const val NO_MEMORY = -22
        const val THREAD_FAIL = -33
        const val UNKNOWN_ANSWER = -99

        val KNOWN_INPUT = NativeArgon2.KNOWN_INPUT
        val VECTOR = checkNotNull(Argon2KatVectors.named("pin-63-utf8").input)
    }
}
