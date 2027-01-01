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
package com.automatethethings.xkey.pin

import android.os.Build
import android.os.Bundle
import android.os.SystemClock
import android.util.Log
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.bouncycastle.crypto.generators.Argon2BytesGenerator
import org.bouncycastle.crypto.params.Argon2Parameters
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

/**
 * Instrumented tests for [PinHasher].
 *
 * [PinHasher] hashes through the Argon2 code that the app's build compiles, and
 * through Bouncy Castle where that does not work; the unit suite checks the
 * bytes on the host JVM, where only Bouncy Castle runs. These tests run the
 * hash and verify paths on a device: the hash/verify behaviours, known answers
 * for the stored-hash parameters, a cross-check against Bouncy Castle's
 * generator for a random salt, that the compiled code is what computes, and the
 * time a PIN hash, a check of a stored PIN and a vault passphrase verifier take.
 *
 * The known answer was computed with Bouncy Castle's [Argon2BytesGenerator],
 * after that generator reproduced the Argon2id v1.3 test vector of RFC 9106
 * section 5.3.
 *
 * The timing tests report `pinHashMs`, `pinCheckMs` and `vaultVerifierMs` (the
 * median of [TIMING_RUNS] runs, after one warm-up) as instrumentation status and
 * in logcat under [TIMING_TAG], so that the output can be copied into
 * docs/pin/architecture.md. The times that count are those of
 * `make argon2-timing`, which runs this class in a build shrunk as the release
 * and gives the instrumentation argument [TARGET_ARGUMENT]: only with it does a
 * time above [COMPILED_TARGET_MS] fail. Every run checks the results and that the
 * compiled code computed them.
 *
 * The tests reach the app through [Argon2TestEntry] and nothing else, so that
 * the shrunk build keeps that one class and treats the code behind it as the
 * release does.
 */
@RunWith(AndroidJUnit4::class)
class PinHasherInstrumentedTest {

    @Test
    fun hashPinIsDeterministicForSameInput() {
        val salt = Argon2TestEntry.generateSalt()
        val first = Argon2TestEntry.hashPin("123456", salt)
        val second = Argon2TestEntry.hashPin("123456", salt)

        assertEquals(HASH_LENGTH, first.size)
        assertArrayEquals(first, second)
    }

    @Test
    fun hashPinDiffersForDifferentPins() {
        val salt = Argon2TestEntry.generateSalt()

        assertFalse(Argon2TestEntry.hashPin("123456", salt).contentEquals(Argon2TestEntry.hashPin("654321", salt)))
    }

    @Test
    fun hashPinDiffersForDifferentSalts() {
        val first = Argon2TestEntry.hashPin("123456", Argon2TestEntry.generateSalt())
        val second = Argon2TestEntry.hashPin("123456", Argon2TestEntry.generateSalt())

        assertFalse(first.contentEquals(second))
    }

    @Test
    fun verifyPinAcceptsTheRightPin() {
        val salt = Argon2TestEntry.generateSalt()
        val hash = Argon2TestEntry.hashPin("123456", salt)

        assertTrue(Argon2TestEntry.verifyPin("123456", salt, hash))
    }

    @Test
    fun verifyPinRejectsAWrongPin() {
        val salt = Argon2TestEntry.generateSalt()
        val hash = Argon2TestEntry.hashPin("123456", salt)

        assertFalse(Argon2TestEntry.verifyPin("123457", salt, hash))
    }

    @Test
    fun hashPinMatchesTheKnownAnswer() {
        val hash = Argon2TestEntry.hashPin(KNOWN_PIN, hexToBytes(KNOWN_SALT_HEX))

        assertEquals(KNOWN_HASH_HEX, bytesToHex(hash))
    }

    @Test
    fun hashPinMatchesBouncyCastleArgon2id() {
        val pin = "Correct-Horse-9"
        val salt = Argon2TestEntry.generateSalt()

        assertEquals(SALT_LENGTH, salt.size)
        assertEquals(bytesToHex(bouncyCastleArgon2id(pin, salt)), bytesToHex(Argon2TestEntry.hashPin(pin, salt)))
    }

    @Test
    fun pinHashAndVaultVerifierTimingsOnThisDevice() {
        val salt = Argon2TestEntry.generateSalt()
        val pinMs = medianMillis { Argon2TestEntry.hashPin("123456", salt) }
        val vaultMs = medianMillis { Argon2TestEntry.vaultVerifier("correct horse battery staple", salt) }

        val status = Bundle().apply {
            putString("device", "${Build.MANUFACTURER} ${Build.MODEL} (API ${Build.VERSION.SDK_INT})")
            putLong("pinHashMs", pinMs)
            putLong("vaultVerifierMs", vaultMs)
        }
        InstrumentationRegistry.getInstrumentation().sendStatus(0, status)
        Log.i(TIMING_TAG, "device=${status.getString("device")} pinHashMs=$pinMs vaultVerifierMs=$vaultMs")

        assertTrue("PIN hash took $pinMs ms", pinMs in 0..TIMING_CEILING_MS)
        assertTrue("vault verifier took $vaultMs ms", vaultMs in 0..TIMING_CEILING_MS)
    }

    @Test
    fun theCompiledCodeIsInUse() {
        assertEquals(
            listOf(PinHasher.COMPILED),
            Argon2TestEntry.computedBy { Argon2TestEntry.hashPin(KNOWN_PIN, hexToBytes(KNOWN_SALT_HEX)) }
        )
    }

    @Test
    fun theCompiledCodeMatchesEveryPinAndVaultVector() {
        for (vector in VECTORS) {
            val salt = hexToBytes(vector.saltHex)
            var hash = ByteArray(0)
            val code = Argon2TestEntry.computedBy {
                hash = if (vector.isPin) {
                    Argon2TestEntry.hashPin(vector.input, salt)
                } else {
                    Argon2TestEntry.vaultVerifier(vector.input, salt)
                }
            }

            assertEquals(vector.name, vector.hashHex, bytesToHex(hash))
            assertEquals(vector.name, listOf(PinHasher.COMPILED), code)
        }
    }

    @Test
    fun theCompiledCodeMatchesBouncyCastleForARandomSalt() {
        val pin = "Correct-Horse-9"
        val salt = Argon2TestEntry.generateSalt()
        var hash = ByteArray(0)

        assertEquals(listOf(PinHasher.COMPILED), Argon2TestEntry.computedBy { hash = Argon2TestEntry.hashPin(pin, salt) })
        assertEquals(bytesToHex(bouncyCastleArgon2id(pin, salt)), bytesToHex(hash))
    }

    @Test
    fun storedPinCheckAndVaultVerifierTimingsWithTheCompiledCode() {
        val instrumentation = InstrumentationRegistry.getInstrumentation()
        var pinMs = 0L
        Argon2TestEntry.withStoredPin(instrumentation.targetContext.cacheDir, KNOWN_PIN) { check ->
            pinMs = medianMillisOfTheCompiledCode {
                assertTrue("the stored PIN was refused", check.test(KNOWN_PIN))
            }
            assertFalse("a wrong PIN was accepted", check.test(WRONG_PIN))
        }
        val vault = VECTORS.last()
        val salt = hexToBytes(vault.saltHex)
        val verifier = hexToBytes(vault.hashHex)
        val vaultMs = medianMillisOfTheCompiledCode {
            assertArrayEquals("the vault verifier", verifier, Argon2TestEntry.vaultVerifier(vault.input, salt))
        }

        val targetApplies = InstrumentationRegistry.getArguments().getString(TARGET_ARGUMENT) == "true"
        val status = Bundle().apply {
            putString("device", "${Build.MANUFACTURER} ${Build.MODEL} (API ${Build.VERSION.SDK_INT})")
            putLong("pinCheckMs", pinMs)
            putLong("vaultVerifierMs", vaultMs)
            putString(TARGET_ARGUMENT, targetApplies.toString())
        }
        instrumentation.sendStatus(0, status)
        Log.i(TIMING_TAG, "device=${status.getString("device")} pinCheckMs=$pinMs vaultVerifierMs=$vaultMs")

        if (targetApplies) {
            assertTrue("the check of a stored PIN took $pinMs ms", pinMs in 0..COMPILED_TARGET_MS)
            assertTrue("the vault verifier took $vaultMs ms", vaultMs in 0..COMPILED_TARGET_MS)
        }
    }

    /** One run in the middle is Bouncy Castle's: its time must not pass for the compiled code's. */
    @Test
    fun aTimedRunThatBouncyCastleComputedFailsTheTiming() {
        val salt = Argon2TestEntry.generateSalt()
        var run = 0
        val failure = assertThrows(AssertionError::class.java) {
            medianMillisOfTheCompiledCode {
                run++
                if (run == FORCED_RUN) {
                    Argon2TestEntry.withBouncyCastle { Argon2TestEntry.hashPin(KNOWN_PIN, salt) }
                } else {
                    Argon2TestEntry.hashPin(KNOWN_PIN, salt)
                }
            }
        }

        assertEquals("the runs before the forced one passed", FORCED_RUN, run)
        assertTrue("${failure.message}", failure.message.orEmpty().contains(PinHasher.BOUNCY_CASTLE))
    }

    /**
     * The median time of [run], after one warm-up. Each timed run must be exactly
     * one derivation, and the compiled code must have made it.
     */
    private fun medianMillisOfTheCompiledCode(run: () -> Unit): Long {
        run()
        val times = LongArray(TIMING_RUNS) {
            var millis = 0L
            val code = Argon2TestEntry.computedBy {
                val start = SystemClock.elapsedRealtime()
                run()
                millis = SystemClock.elapsedRealtime() - start
            }
            assertEquals("what computed the timed run", listOf(PinHasher.COMPILED), code)
            millis
        }
        times.sort()
        return times[TIMING_RUNS / 2]
    }

    private fun medianMillis(derivation: () -> ByteArray): Long {
        derivation()
        val runs = LongArray(TIMING_RUNS) {
            val start = SystemClock.elapsedRealtime()
            derivation()
            SystemClock.elapsedRealtime() - start
        }
        runs.sort()
        return runs[TIMING_RUNS / 2]
    }

    private fun bouncyCastleArgon2id(pin: String, salt: ByteArray): ByteArray {
        val parameters = Argon2Parameters.Builder(Argon2Parameters.ARGON2_id)
            .withVersion(Argon2Parameters.ARGON2_VERSION_13)
            .withMemoryAsKB(MEMORY_COST_KIB)
            .withIterations(TIME_COST)
            .withParallelism(PARALLELISM)
            .withSalt(salt)
            .build()
        val generator = Argon2BytesGenerator()
        generator.init(parameters)
        val out = ByteArray(HASH_LENGTH)
        generator.generateBytes(pin.toByteArray(Charsets.UTF_8), out)
        return out
    }

    private fun hexToBytes(hex: String): ByteArray =
        ByteArray(hex.length / 2) { i -> hex.substring(2 * i, 2 * i + 2).toInt(16).toByte() }

    private fun bytesToHex(bytes: ByteArray): String =
        bytes.joinToString("") { "%02x".format(it.toInt() and 0xff) }

    /** One record of the vectors file that the unit suite reads (argon2-kat/vectors.json), as stored PINs and vaults use it. */
    private class Vector(
        val name: String,
        val isPin: Boolean,
        val input: String,
        val saltHex: String,
        val hashHex: String
    )

    private companion object {
        // Argon2id v1.3 parameters of every stored PIN hash: a change to any of them breaks every stored PIN hash.
        const val MEMORY_COST_KIB = 65536
        const val TIME_COST = 3
        const val PARALLELISM = 4
        const val HASH_LENGTH = 32

        // The size of a new salt. A stored salt keeps its own size.
        const val SALT_LENGTH = 32

        const val KNOWN_PIN = "123456"
        const val WRONG_PIN = "123457"
        const val KNOWN_SALT_HEX = "000102030405060708090a0b0c0d0e0f"
        const val KNOWN_HASH_HEX = "f3d65df8ca135f936c3005aa8adec6d002e3bf2cf01e98052ae00385630b94af"

        const val TIMING_TAG = "XKeyArgon2Timing"
        const val TIMING_RUNS = 5

        // A ceiling that only catches a broken derivation (e.g. a heap that thrashes), not a slow device.
        const val TIMING_CEILING_MS = 30_000L

        // The instrumentation argument that `make argon2-timing` gives as "true": the target below then applies.
        const val TARGET_ARGUMENT = "argon2Target"

        // The target for one check of a stored PIN and one vault verifier with the compiled code.
        const val COMPILED_TARGET_MS = 1_000L

        // The run forced to Bouncy Castle: the warm-up is run 1.
        const val FORCED_RUN = 4

        val VECTORS = listOf(
            Vector(
                name = "a PIN",
                isPin = true,
                input = "246810",
                saltHex = "000102030405060708090a0b0c0d0e0f",
                hashHex = "79b13e4a82ebbba314b30645a7b2c994fff6c26598937616d12eb87e118440ee"
            ),
            Vector(
                name = "a PIN of 63 bytes in UTF-8",
                isPin = true,
                input = "Grüße-€-" + "7".repeat(51),
                saltHex = "f0efeeedecebeae9e8e7e6e5e4e3e2e1",
                hashHex = "b9b4dcb0323e8fb85ebc4b4046122854d4ea73dc2a1bb247d9a1a0676f0285d0"
            ),
            Vector(
                name = "a vault passphrase",
                isPin = false,
                input = "correct horse battery staple ✓ vault",
                saltHex = "a5a5a5a5a5a5a5a55a5a5a5a5a5a5a5a",
                hashHex = "f0e753968b612bf34041cbb0e7236773f1f6e9a9f2a10a1c172b3e6b79790a9d"
            )
        )
    }
}
