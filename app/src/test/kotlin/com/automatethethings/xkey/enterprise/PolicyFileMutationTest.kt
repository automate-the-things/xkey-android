package com.automatethethings.xkey.enterprise

import com.automatethethings.xkey.enterprise.PolicyTestSigner.p256
import com.automatethethings.xkey.enterprise.PolicyTestSigner.payload
import com.automatethethings.xkey.enterprise.PolicyTestSigner.sign
import com.automatethethings.xkey.enterprise.PolicyTestSigner.spki
import com.automatethethings.xkey.policy.PolicyFile
import java.time.Instant
import java.util.Random
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * [PolicyFileVerifier.verify] against generated input: a signed policy
 * file with each byte changed, cut at each length, and random files. No input
 * makes it throw, and none is accepted unless it still says what was signed.
 *
 * The changes come from a fixed seed. The key and the signature differ per
 * run, so a failure message carries the whole input.
 */
class PolicyFileMutationTest {

    private companion object {
        const val SEED = 7001L
        const val RANDOM_INPUTS = 1000
        const val MAX_INPUT_BYTES = 4096
        const val APP_LOCK_FIELDS = "\"phone_max_idle_timeout\":\"5m\",\"phone_seal_timeout\":\"1h30m\""

        /** Pieces of a policy file, so that random files get past the first byte. */
        val PIECES = listOf(
            "{", "}", "[", "]", ":", ",", "\"", "\\", "\\u0000", "\\ud800", " ", "\n", "-", "0", "1e999", "1.5",
            "9223372036854775808", "true", "false", "null", "\"payload\":", "\"alg\":", "\"ES256\"", "\"kid\":",
            "\"sig\":", "\"policy_serial\":", "\"expires\":", "\"\"", "\"AA\"", "é", "{}", "[]",
            ".", "..", "=", "-_", "+/", "A", "AA", "AAA", "AAAA", "\r\n", "e30", // {}
            "eyJhbGciOiJFUzI1NiIs", // {"alg":"ES256",
            "ImtpZCI6IngiLCJ0eXAiOiJ4a2V5LXBvbGljeStqd3MifQ", // "kid":"x","typ":"xkey-policy+jws"}
            "eyJwb2xpY3lfdmVyc2lvbiI6MX0", // {"policy_version":1}
        )
    }

    private val now = Instant.parse("2026-06-01T00:00:00Z")
    private val soKey = p256()
    private val soPin = PinnedKey(spki(soKey))
    private val random = Random(SEED)

    private val plain = sign(payload(7), soKey)
    private val withAppLock = sign(payload(8, extra = APP_LOCK_FIELDS), soKey)

    private fun verify(input: ByteArray): VerifyResult = PolicyFileVerifier.verify(
        bytes = input,
        pin = soPin,
        managedPin = null,
        offeredKey = null,
        storedSerial = null,
        storedOrgId = null,
        requiredClass = null,
        now = now,
    )

    private fun hex(bytes: ByteArray): String = bytes.joinToString("") { "%02x".format(it) }

    /** Fails if [input] makes the verifier throw, or is accepted without saying what [original] says. */
    private fun check(input: ByteArray, original: ByteArray, case: String) {
        val result = try {
            verify(input)
        } catch (t: Throwable) {
            throw AssertionError("seed $SEED, $case: threw $t for input ${hex(input)}", t)
        }
        if (result is VerifyResult.Accepted) {
            assertTrue("seed $SEED, $case: accepted a changed policy, input ${hex(input)}", samePolicy(input, original))
        }
    }

    /** Whether two files are the same but for the line break at the end: the signed bytes, key id and signature. */
    private fun samePolicy(input: ByteArray, original: ByteArray): Boolean {
        val a = PolicyFile.read(input)
        val b = PolicyFile.read(original)
        return a.signedBytes().contentEquals(b.signedBytes()) &&
            a.kid == b.kid && a.signature.contentEquals(b.signature)
    }

    private fun assertAccepted(file: ByteArray) {
        val result = verify(file)
        assertTrue("the unchanged file is accepted, got $result: ${hex(file)}", result is VerifyResult.Accepted)
    }

    /**
     * Each byte is replaced twice: by any other byte, and by another printable
     * character, which more often leaves a file that still has its form.
     */
    private fun changeEveryByte(file: ByteArray) {
        assertAccepted(file)
        for (index in file.indices) {
            val anyByte = file.copyOf()
            anyByte[index] = (file[index].toInt() xor (1 + random.nextInt(255))).toByte()
            check(anyByte, file, "byte $index changed to any byte")

            val printable = file.copyOf()
            do {
                printable[index] = (0x20 + random.nextInt(0x5f)).toByte()
            } while (printable[index] == file[index])
            check(printable, file, "byte $index changed to a printable character")
        }
        assertAccepted(file)
    }

    private fun cutAtEveryLength(file: ByteArray) {
        for (length in file.indices) check(file.copyOf(length), file, "cut to $length bytes")
        assertAccepted(file)
    }

    @Test
    fun `a policy file with any one byte changed is not accepted as another policy`() = changeEveryByte(plain)

    @Test
    fun `a policy file with app lock fields and any one byte changed is not accepted as another policy`() =
        changeEveryByte(withAppLock)

    @Test
    fun `a policy file cut at any length is refused`() {
        cutAtEveryLength(plain)
        cutAtEveryLength(withAppLock)
    }

    @Test
    fun `random files are refused`() {
        repeat(RANDOM_INPUTS) { iteration ->
            val input = when (iteration % 4) {
                0 -> ByteArray(random.nextInt(MAX_INPUT_BYTES + 1)).also { random.nextBytes(it) }
                1 -> randomPieces()
                2 -> repeatedPiece()
                else -> splicedFile()
            }
            assertTrue("iteration $iteration: ${input.size} bytes", input.size <= MAX_INPUT_BYTES)
            check(input, plain, "random input $iteration")
        }
        assertAccepted(plain)
    }

    private fun randomPieces(): ByteArray {
        val text = buildString { repeat(random.nextInt(200)) { append(PIECES[random.nextInt(PIECES.size)]) } }
        return text.toByteArray(Charsets.UTF_8).let { it.copyOf(minOf(it.size, MAX_INPUT_BYTES)) }
    }

    /** One piece over and over, such as thousands of nested arrays, up to the size limit. */
    private fun repeatedPiece(): ByteArray {
        val piece = PIECES[random.nextInt(PIECES.size)].toByteArray(Charsets.UTF_8)
        val size = random.nextInt(MAX_INPUT_BYTES + 1)
        return ByteArray(size) { piece[it % piece.size] }
    }

    /** The signed file with a random range of it replaced by random pieces. */
    private fun splicedFile(): ByteArray {
        val from = random.nextInt(plain.size)
        val to = from + random.nextInt(plain.size - from + 1)
        val spliced = plain.copyOf(from) + randomPieces() + plain.copyOfRange(to, plain.size)
        return spliced.copyOf(minOf(spliced.size, MAX_INPUT_BYTES))
    }
}
