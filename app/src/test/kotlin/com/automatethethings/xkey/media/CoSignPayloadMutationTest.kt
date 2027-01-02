// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Copyright (c) 2025 Jeremy Hahn
 * Copyright (c) 2025 Automate The Things, LLC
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
package com.automatethethings.xkey.media

import android.util.Log
import com.automatethethings.xkey.testing.ReleaseMocks
import io.mockk.every
import io.mockk.mockkStatic
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.SecureRandom
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.time.Clock
import java.time.Instant
import java.time.ZoneOffset
import java.util.Base64
import java.util.Random

/**
 * Generated changes to the co-sign QR payloads. Whatever a scanned text
 * holds, the parsers return a result and never throw, and no response whose
 * hash, signature, fingerprint or public key differs from the witness's own
 * is accepted.
 *
 * Values are compared decoded, the fingerprint without regard to case: hex
 * and base64 have several spellings of one value. The name is display text
 * and not signed. The inputs come from [SEED] alone: a failure names the
 * iteration and the input.
 */
class CoSignPayloadMutationTest {

    @get:Rule
    val releaseMocks = ReleaseMocks()

    private val random = Random(SEED)
    private val clock: Clock = Clock.fixed(Instant.parse("2026-11-13T08:15:30Z"), ZoneOffset.UTC)

    /** Key and signature drawn from [random], so a run repeats them. */
    private val seeded = object : SecureRandom() {
        override fun nextBytes(bytes: ByteArray) = random.nextBytes(bytes)
    }

    private val requestHash = MediaHasher.hashBytes("the shared media".toByteArray())
    private val witness: KeyPair = KeyPairGenerator.getInstance("EC").apply {
        initialize(ECGenParameterSpec("secp256r1"), seeded)
    }.generateKeyPair()
    private val validSignature: ByteArray = Signature.getInstance("SHA256withECDSA").apply {
        initSign(witness.private, seeded)
        update(SignatureVerifier.hexToBytes(requestHash))
    }.sign()

    private val request = CoSignRequest(requestHash, "SHA-256", "a1b2c3d4e5f6")
    private val response = CoSignResponse(
        signature = base64(validSignature),
        fingerprint = CoSignPayload.fingerprint(witness.public.encoded),
        signerName = "Bob \"B\" \u00e9",
        algorithm = "ES256",
        hash = requestHash,
        publicKey = base64(witness.public.encoded)
    )

    @Before
    fun setUp() {
        mockkStatic(Log::class)
        every { Log.w(any(), any<String>(), any()) } returns 0
    }

    private fun base64(bytes: ByteArray): String = Base64.getEncoder().encodeToString(bytes)

    private fun hex(bytes: ByteArray): String = bytes.joinToString("") { "%02x".format(it) }

    private fun printable(text: String): String =
        text.map { if (it in ' '..'~') it.toString() else "\\u%04x".format(it.code) }.joinToString("")

    private fun <T> guarded(what: String, block: () -> T): T = try {
        block()
    } catch (e: Throwable) {
        throw AssertionError("$what: threw $e", e)
    }

    /** [valid] with one to four characters changed, inserted or removed, or its end cut. */
    private fun changedCharacters(valid: String): String {
        while (true) {
            val text = StringBuilder(valid)
            repeat(1 + random.nextInt(4)) {
                if (text.isEmpty()) return@repeat
                val at = random.nextInt(text.length)
                val character = ALPHABET[random.nextInt(ALPHABET.length)]
                when (random.nextInt(10)) {
                    in 0..3 -> text.setCharAt(at, character)
                    in 4..6 -> text.insert(at, character)
                    in 7..8 -> text.deleteCharAt(at)
                    else -> text.setLength(at)
                }
            }
            if (text.toString() != valid) return text.toString()
        }
    }

    /** [valid] with one or two fields missing or of another type. */
    private fun changedFields(valid: String): String {
        val json = JSONObject(valid)
        val names = json.keys().asSequence().toList().sorted()
        repeat(1 + random.nextInt(2)) {
            val name = names[random.nextInt(names.size)]
            when (random.nextInt(10)) {
                0 -> json.remove(name)
                1 -> json.put(name, JSONObject.NULL)
                2 -> json.put(name, random.nextInt())
                3 -> json.put(name, random.nextLong())
                4 -> json.put(name, random.nextDouble())
                5 -> json.put(name, random.nextBoolean())
                6 -> json.put(name, JSONObject().put("hash", requestHash))
                7 -> json.put(name, JSONArray().put(requestHash))
                8 -> json.put(name, "")
                else -> json.put(name, "1")
            }
        }
        return json.toString()
    }

    private fun changedText(iteration: Int, valid: String): String =
        if (iteration % 2 == 0) changedCharacters(valid) else changedFields(valid)

    /** [original] with one byte changed, inserted or removed, several overwritten, or its end cut. */
    private fun changedBytes(original: ByteArray): ByteArray {
        while (true) {
            val at = random.nextInt(original.size)
            val result = when (random.nextInt(6)) {
                0 -> original.copyOf().also { it[at] = (it[at].toInt() xor (1 shl random.nextInt(8))).toByte() }
                1 -> original.copyOf().also { it[at] = random.nextInt(256).toByte() }
                2 -> original.copyOfRange(0, at) + random.nextInt(256).toByte() + original.copyOfRange(at, original.size)
                3 -> original.copyOfRange(0, at) + original.copyOfRange(at + 1, original.size)
                4 -> original.copyOf(at)
                else -> original.copyOf().also { bytes ->
                    repeat(1 + random.nextInt(8)) { bytes[random.nextInt(bytes.size)] = random.nextInt(256).toByte() }
                }
            }
            if (!result.contentEquals(original)) return result
        }
    }

    /** True when [other] names the witness's own hash, signature, fingerprint and key, however spelled. */
    private fun sameSignedValues(other: CoSignResponse): Boolean {
        fun decoded(value: String): ByteArray? = try {
            Base64.getDecoder().decode(value)
        } catch (_: IllegalArgumentException) {
            null
        }
        return other.hash.equals(response.hash, ignoreCase = true) &&
            other.fingerprint.equals(response.fingerprint, ignoreCase = true) &&
            decoded(other.signature).contentEquals(validSignature) &&
            decoded(other.publicKey).contentEquals(witness.public.encoded)
    }

    private fun accepts(what: String, candidate: CoSignResponse): Boolean = guarded(what) {
        CoSignPayload.acceptResponse(candidate, requestHash, clock) is CoSignAcceptance.Accepted
    }

    private fun assertValidPayloadsPass() {
        assertEquals(CoSignParseResult.Ok(request), CoSignPayload.parseRequest(request.toJsonString()))
        assertEquals(CoSignParseResult.Ok(response), CoSignPayload.parseResponse(response.toJsonString()))
        assertTrue("the unchanged response is accepted", accepts("unchanged", response))
        assertTrue("a changed name alone is accepted", accepts("name", response.copy(signerName = "Carol")))
    }

    @Test
    fun `no changed request text makes the parser throw`() {
        assertValidPayloadsPass()
        val valid = request.toJsonString()
        var refused = 0
        repeat(TEXTS) { iteration ->
            val input = changedText(iteration, valid)
            val result = guarded("seed $SEED, iteration $iteration, request ${printable(input)}") {
                CoSignPayload.parseRequest(input)
            }
            if (result is CoSignParseResult.Failed) refused++
        }
        assertTrue("$refused of $TEXTS refused", refused in 1 until TEXTS)
    }

    @Test
    fun `no changed response text makes the parser throw or is accepted with other signed values`() {
        assertValidPayloadsPass()
        val valid = response.toJsonString()
        var parsed = 0
        repeat(TEXTS) { iteration ->
            val input = changedText(iteration, valid)
            val what = "seed $SEED, iteration $iteration, response ${printable(input)}"
            val result = guarded(what) { CoSignPayload.parseResponse(input) }
            if (result is CoSignParseResult.Ok) {
                parsed++
                val accepted = accepts(what, result.value)
                assertFalse("$what: accepted", accepted && !sameSignedValues(result.value))
            }
        }
        assertTrue("$parsed of $TEXTS parsed", parsed in 1 until TEXTS)
    }

    private fun assertNeverAccepted(field: String, original: ByteArray, with: (ByteArray) -> CoSignResponse) {
        assertValidPayloadsPass()
        assertTrue("the unchanged $field, encoded again", accepts(field, with(original)))
        repeat(CHANGES_PER_FIELD) { iteration ->
            val bytes = changedBytes(original)
            val what = "seed $SEED, iteration $iteration, $field ${hex(bytes)}"
            // As the owner's screen does: scanned text, parsed, then checked.
            val result = guarded(what) { CoSignPayload.parseResponse(with(bytes).toJsonString()) }
            if (result is CoSignParseResult.Ok) assertFalse("$what: accepted", accepts(what, result.value))
        }
    }

    @Test
    fun `no response with a changed hash is accepted`() {
        assertNeverAccepted("hash", SignatureVerifier.hexToBytes(requestHash)) { response.copy(hash = hex(it)) }
    }

    @Test
    fun `no response with a changed signature is accepted`() {
        assertNeverAccepted("signature", validSignature) { response.copy(signature = base64(it)) }
    }

    @Test
    fun `no response with a changed fingerprint is accepted`() {
        assertNeverAccepted("fingerprint", SignatureVerifier.hexToBytes(response.fingerprint)) {
            response.copy(fingerprint = hex(it))
        }
    }

    @Test
    fun `no response with a changed public key is accepted`() {
        assertNeverAccepted("public key", witness.public.encoded) { response.copy(publicKey = base64(it)) }
    }

    @Test
    fun `no response with a changed public key and that key's fingerprint is accepted`() {
        assertNeverAccepted("public key with its fingerprint", witness.public.encoded) {
            response.copy(publicKey = base64(it), fingerprint = CoSignPayload.fingerprint(it))
        }
    }

    private companion object {
        const val SEED = 20261228L
        const val TEXTS = 2000
        const val CHANGES_PER_FIELD = 500
        const val ALPHABET = "\"\\:,'/#=; \n\t\u0000\u00e9\ud83d-+.eEuxntfalsr0123456789ABCDEF"
    }
}
