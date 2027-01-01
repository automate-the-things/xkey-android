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
import androidx.datastore.preferences.core.PreferenceDataStoreFactory
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.automatethethings.xkey.password.Argon2PassphraseHasher
import com.automatethethings.xkey.settings.PinSettingsRepository
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.runBlocking
import org.bouncycastle.crypto.generators.Argon2BytesGenerator
import org.bouncycastle.crypto.params.Argon2Parameters
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File
import java.util.concurrent.CopyOnWriteArrayList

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
 * `make argon2-timing`, which runs this class in a build shrunk as the release.
 */
@RunWith(AndroidJUnit4::class)
class PinHasherInstrumentedTest {

    @Test
    fun hashPinIsDeterministicForSameInput() {
        val salt = PinHasher.generateSalt()
        val first = PinHasher.hashPin("123456", salt)
        val second = PinHasher.hashPin("123456", salt)

        assertEquals(HASH_LENGTH, first.size)
        assertArrayEquals(first, second)
    }

    @Test
    fun hashPinDiffersForDifferentPins() {
        val salt = PinHasher.generateSalt()

        assertFalse(PinHasher.hashPin("123456", salt).contentEquals(PinHasher.hashPin("654321", salt)))
    }

    @Test
    fun hashPinDiffersForDifferentSalts() {
        val first = PinHasher.hashPin("123456", PinHasher.generateSalt())
        val second = PinHasher.hashPin("123456", PinHasher.generateSalt())

        assertFalse(first.contentEquals(second))
    }

    @Test
    fun verifyPinAcceptsTheRightPin() {
        val salt = PinHasher.generateSalt()
        val hash = PinHasher.hashPin("123456", salt)

        assertTrue(PinHasher.verifyPin("123456", salt, hash))
    }

    @Test
    fun verifyPinRejectsAWrongPin() {
        val salt = PinHasher.generateSalt()
        val hash = PinHasher.hashPin("123456", salt)

        assertFalse(PinHasher.verifyPin("123457", salt, hash))
    }

    @Test
    fun hashPinMatchesTheKnownAnswer() {
        val hash = PinHasher.hashPin(KNOWN_PIN, hexToBytes(KNOWN_SALT_HEX))

        assertEquals(KNOWN_HASH_HEX, bytesToHex(hash))
    }

    @Test
    fun hashPinMatchesBouncyCastleArgon2id() {
        val pin = "Correct-Horse-9"
        val salt = PinHasher.generateSalt()

        assertEquals(SALT_LENGTH, salt.size)
        assertEquals(bytesToHex(bouncyCastleArgon2id(pin, salt)), bytesToHex(PinHasher.hashPin(pin, salt)))
    }

    @Test
    fun pinHashAndVaultVerifierTimingsOnThisDevice() {
        val salt = PinHasher.generateSalt()
        val pinMs = medianMillis { PinHasher.hashPin("123456", salt) }
        val vaultMs = medianMillis { Argon2PassphraseHasher.hash("correct horse battery staple", salt) }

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
            computedBy { PinHasher.hashPin(KNOWN_PIN, hexToBytes(KNOWN_SALT_HEX)) }
        )
    }

    @Test
    fun theCompiledCodeMatchesEveryPinAndVaultVector() {
        for (vector in VECTORS) {
            val salt = hexToBytes(vector.saltHex)
            var hash = ByteArray(0)
            val code = computedBy {
                hash = if (vector.isPin) {
                    PinHasher.hashPin(vector.input, salt)
                } else {
                    Argon2PassphraseHasher.hash(vector.input, salt)
                }
            }

            assertEquals(vector.name, vector.hashHex, bytesToHex(hash))
            assertEquals(vector.name, listOf(PinHasher.COMPILED), code)
        }
    }

    @Test
    fun theCompiledCodeMatchesBouncyCastleForARandomSalt() {
        val pin = "Correct-Horse-9"
        val salt = PinHasher.generateSalt()
        var hash = ByteArray(0)

        assertEquals(listOf(PinHasher.COMPILED), computedBy { hash = PinHasher.hashPin(pin, salt) })
        assertEquals(bytesToHex(bouncyCastleArgon2id(pin, salt)), bytesToHex(hash))
    }

    @Test
    fun storedPinCheckAndVaultVerifierTimingsWithTheCompiledCode() {
        val salt = PinHasher.generateSalt()
        val pinMs = withPinManager { manager ->
            manager.setSOPIN(null, KNOWN_PIN)
            medianMillisOfTheCompiledCode {
                assertTrue("the stored PIN was refused", runBlocking { manager.verifySOPIN(KNOWN_PIN) })
            }
        }
        val vaultMs = medianMillisOfTheCompiledCode {
            Argon2PassphraseHasher.hash("correct horse battery staple", salt)
        }

        val status = Bundle().apply {
            putString("device", "${Build.MANUFACTURER} ${Build.MODEL} (API ${Build.VERSION.SDK_INT})")
            putLong("pinCheckMs", pinMs)
            putLong("vaultVerifierMs", vaultMs)
        }
        InstrumentationRegistry.getInstrumentation().sendStatus(0, status)
        Log.i(TIMING_TAG, "device=${status.getString("device")} pinCheckMs=$pinMs vaultVerifierMs=$vaultMs")

        assertTrue("the check of a stored PIN took $pinMs ms", pinMs in 0..COMPILED_TARGET_MS)
        assertTrue("the vault verifier took $vaultMs ms", vaultMs in 0..COMPILED_TARGET_MS)
    }

    /** One run in the middle is Bouncy Castle's: its time must not pass for the compiled code's. */
    @Test
    fun aTimedRunThatBouncyCastleComputedFailsTheTiming() {
        val salt = PinHasher.generateSalt()
        val present = PinHasher.generator
        var run = 0
        val failure = try {
            assertThrows(AssertionError::class.java) {
                medianMillisOfTheCompiledCode {
                    run++
                    PinHasher.generator = if (run == FORCED_RUN) PinHasher::generateWithBouncyCastle else present
                    PinHasher.hashPin(KNOWN_PIN, salt)
                }
            }
        } finally {
            PinHasher.generator = present
        }

        assertEquals("the runs before the forced one passed", FORCED_RUN, run)
        assertTrue("${failure.message}", failure.message.orEmpty().contains(PinHasher.BOUNCY_CASTLE))
    }

    /** The names of the code that computed each derivation of [block], in order. */
    private fun computedBy(block: () -> Unit): List<String> {
        val names = CopyOnWriteArrayList<String>()
        PinHasher.observer = { names.add(it) }
        try {
            block()
        } finally {
            PinHasher.observer = null
        }
        return names
    }

    /**
     * The median time of [run], after one warm-up. Each timed run must be exactly
     * one derivation, and the compiled code must have made it.
     */
    private fun medianMillisOfTheCompiledCode(run: () -> Unit): Long {
        run()
        val times = LongArray(TIMING_RUNS) {
            var millis = 0L
            val code = computedBy {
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

    /** A [PinManager] over a settings file of its own, which is deleted afterwards: the app's PINs stay as they are. */
    private fun <T> withPinManager(block: suspend (PinManager) -> T): T {
        val cache = InstrumentationRegistry.getInstrumentation().targetContext.cacheDir
        val file = File.createTempFile("argon2-timing", ".preferences_pb", cache)
        val scope = CoroutineScope(Dispatchers.IO + SupervisorJob())
        try {
            // DataStore reads an empty file as no settings.
            val settings = PreferenceDataStoreFactory.create(scope = scope) { file }
            val manager = PinManager(PinSettingsRepository(settings), { false })
            return runBlocking { block(manager) }
        } finally {
            scope.cancel()
            file.delete()
        }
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
        const val KNOWN_SALT_HEX = "000102030405060708090a0b0c0d0e0f"
        const val KNOWN_HASH_HEX = "f3d65df8ca135f936c3005aa8adec6d002e3bf2cf01e98052ae00385630b94af"

        const val TIMING_TAG = "XKeyArgon2Timing"
        const val TIMING_RUNS = 5

        // A ceiling that only catches a broken derivation (e.g. a heap that thrashes), not a slow device.
        const val TIMING_CEILING_MS = 30_000L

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
