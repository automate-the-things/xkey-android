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
package com.automatethethings.xkey.media

import android.util.Base64
import android.util.Log
import com.automatethethings.xkey.testing.ReleaseMocks
import io.mockk.every
import io.mockk.mockkStatic
import org.json.JSONException
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.SecureRandom
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.util.Random

/**
 * Generated changes to a validly signed media entry and to its signature
 * block. No change to the signature, the content hash or the key fingerprint
 * verifies, and a broken block is read or refused with a [JSONException],
 * nothing else.
 *
 * The bytes a field decodes to are changed and encoded again, so every case
 * is a different value and not another spelling of the same one. The inputs
 * come from [SEED] alone: a failure names the iteration and the input.
 */
class SignatureMutationTest {

    @get:Rule
    val releaseMocks = ReleaseMocks()

    private val random = Random(SEED)

    @Before
    fun setUp() {
        mockkStatic(Base64::class)
        every { Base64.decode(any<String>(), any()) } answers {
            java.util.Base64.getDecoder().decode(firstArg<String>())
        }
        mockkStatic(Log::class)
        every { Log.w(any(), any<String>()) } returns 0
        every { Log.w(any(), any<String>(), any()) } returns 0
        every { Log.e(any(), any(), any()) } returns 0
    }

    /** Key and signature drawn from [random], so a run repeats them. */
    private val seeded = object : SecureRandom() {
        override fun nextBytes(bytes: ByteArray) = random.nextBytes(bytes)
    }

    private val contentHash = MediaHasher.hashBytes("the signed media".toByteArray())
    private val keyPair: KeyPair = KeyPairGenerator.getInstance("EC").apply {
        initialize(ECGenParameterSpec("secp256r1"), seeded)
    }.generateKeyPair()
    private val validSignature: ByteArray = Signature.getInstance("SHA256withECDSA").apply {
        initSign(keyPair.private, seeded)
        update(SignatureVerifier.hexToBytes(contentHash))
    }.sign()
    private val validEntry = SignatureEntry(
        keyFingerprint = MediaHasher.hashBytes(keyPair.public.encoded),
        signerName = null,
        algorithm = "ES256",
        value = base64(validSignature),
        timestamp = "2026-11-12T00:00:00Z"
    )

    private fun base64(bytes: ByteArray): String = java.util.Base64.getEncoder().encodeToString(bytes)

    private fun hex(bytes: ByteArray): String = bytes.joinToString("") { "%02x".format(it) }

    /**
     * The file's own hash is taken to match the stored one, so only the
     * signature is left to refuse a changed hash.
     */
    private fun verify(entry: SignatureEntry, storedHash: String): SignerVerification.Status =
        SignerVerification.verify(
            entry,
            storedHash,
            contentHashMatches = true,
            contact = null,
            localKeys = listOf(SignerVerification.LocalKey("k1", "My key", keyPair.public.encoded))
        ).status

    /** [original] with one byte changed, inserted or removed, several overwritten, or its end cut. */
    private fun changed(original: ByteArray): ByteArray {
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

    private fun assertNeverVerified(field: String, original: ByteArray, check: (ByteArray) -> SignerVerification.Status) {
        assertEquals("the unchanged entry", SignerVerification.Status.VERIFIED, verify(validEntry, contentHash))
        assertEquals("the unchanged $field, encoded again", SignerVerification.Status.VERIFIED, check(original))
        repeat(CHANGES_PER_FIELD) { iteration ->
            val input = changed(original)
            val what = "seed $SEED, iteration $iteration, $field ${hex(input)}"
            val status = try {
                check(input)
            } catch (e: Throwable) {
                throw AssertionError("$what: threw $e", e)
            }
            assertTrue("$what: $status", status != SignerVerification.Status.VERIFIED)
        }
    }

    @Test
    fun `no changed signature value verifies`() {
        assertNeverVerified("signature", validSignature) { verify(validEntry.copy(value = base64(it)), contentHash) }
    }

    @Test
    fun `no changed content hash verifies`() {
        assertNeverVerified("content hash", SignatureVerifier.hexToBytes(contentHash)) { verify(validEntry, hex(it)) }
    }

    @Test
    fun `no changed key fingerprint verifies`() {
        assertNeverVerified("fingerprint", SignatureVerifier.hexToBytes(validEntry.keyFingerprint)) {
            verify(validEntry.copy(keyFingerprint = hex(it)), contentHash)
        }
    }

    private fun printable(text: String): String =
        text.map { if (it in ' '..'~') it.toString() else "\\u%04x".format(it.code) }.joinToString("")

    /** [block] with one to four characters changed, inserted or removed, or its end cut; no bracket is added or taken out singly. */
    private fun broken(block: String): String {
        while (true) {
            val text = StringBuilder(block)
            repeat(1 + random.nextInt(4)) {
                if (text.isEmpty()) return@repeat
                val at = random.nextInt(text.length)
                val character = ALPHABET[random.nextInt(ALPHABET.length)]
                val bracket = text[at] in BRACKETS
                when (random.nextInt(10)) {
                    in 0..3 -> if (!bracket) text.setCharAt(at, character)
                    in 4..6 -> text.insert(at, character)
                    in 7..8 -> if (!bracket) text.deleteCharAt(at)
                    else -> text.setLength(at)
                }
            }
            if (text.toString() != block) return text.toString()
        }
    }

    @Test
    fun `a broken signature block is read or refused with a JSONException only`() {
        val data = ContentAuthenticityData(
            contentHash = contentHash,
            signatures = listOf(
                validEntry.copy(signerName = "Alice \"A\" \u00e9\\"),
                validEntry.copy(role = SignerRole.WITNESS)
            )
        )
        val block = data.toJsonString()
        assertEquals("the unchanged block", data, ContentAuthenticityData.fromJsonString(block))

        var read = 0
        var refused = 0
        repeat(BROKEN_BLOCKS) { iteration ->
            val input = broken(block)
            try {
                ContentAuthenticityData.fromJsonString(input)
                read++
            } catch (_: JSONException) {
                refused++
            } catch (e: Throwable) {
                throw AssertionError("seed $SEED, iteration $iteration: threw $e for ${printable(input)}", e)
            }
        }
        // Both outcomes occur, so the inputs reach past the JSON syntax.
        assertTrue("$read read, $refused refused", read > 0 && refused > 0)
    }

    private companion object {
        const val SEED = 20261227L
        const val CHANGES_PER_FIELD = 500
        const val BROKEN_BLOCKS = 2000
        const val BRACKETS = "[]{}"
        const val ALPHABET = "\"\\:,'/#=; \n\t\u0000\u00e9\ud83d-+.eEuxntfalsr0123456789ABCDEF"
    }
}
