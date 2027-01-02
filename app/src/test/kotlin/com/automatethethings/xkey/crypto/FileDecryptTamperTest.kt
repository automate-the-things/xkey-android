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
package com.automatethethings.xkey.crypto

import com.automatethethings.xkey.storage.FakeKeyPolicyTables
import com.automatethethings.xkey.storage.entity.SharingPolicyType
import com.automatethethings.xkey.testing.ReleaseMocks
import com.automatethethings.xkey.ui.FileOperationStaging
import com.automatethethings.xkey.ui.stageForSave
import io.mockk.coEvery
import io.mockk.every
import io.mockk.mockk
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.IOException
import java.util.Random

/**
 * An encrypted file with one changed byte, or cut short, is refused and
 * nothing of it is saved: the staged file is deleted and the save steps never
 * run.
 *
 * The decrypt streams, and whether plaintext reaches the staged file before
 * the tag is checked depends on the cipher provider. The JVM's own gives out
 * none, so the changed files here show only that an empty staged file is
 * deleted. [aWriteThatFailsAfterWritingLeavesNothingStaged] shows it for a
 * file that already holds plaintext.
 *
 * The key agreement is mocked to one fixed secret, so the public key in the
 * header is left as it is: changing it would not change the secret here.
 */
class FileDecryptTamperTest {
    @get:Rule
    val releaseMocks = ReleaseMocks()

    @get:Rule
    val folder = TemporaryFolder()

    private val recipientDer = ByteArray(PUBLIC_KEY_SIZE) { 0x41 }
    private val tables = FakeKeyPolicyTables()
    private val store = tables.store()
    private val keystore = mockk<KeystoreManager>(relaxed = true).also { keystore ->
        every { keystore.discardGeneratedKey(any()) } returns GeneratedKeyDiscard.DELETED
        coEvery { keystore.performECDH(any(), any()) } answers { ByteArray(32) { 0x5A } }
    }

    private lateinit var staging: FileOperationStaging

    @Before
    fun setUp() {
        tables.addKey(KEY_ID, SharingPolicyType.PRIVATE)
        staging = FileOperationStaging(folder.root)
    }

    /** What one attempt to decrypt and save did. */
    private class Outcome(val failure: Throwable?, val steps: List<String>, val saved: ByteArray?)

    private fun plaintext(size: Int): ByteArray = ByteArray(size).also { Random(SEED + size).nextBytes(it) }

    private suspend fun encrypt(plaintext: ByteArray): ByteArray {
        val out = ByteArrayOutputStream()
        FileEncryptor(keystore, store) { ByteArray(PUBLIC_KEY_SIZE) { 1 } }
            .encryptForRecipient(recipientDer, ByteArrayInputStream(plaintext), out)
        return out.toByteArray()
    }

    /** Decrypt [file] into the staging directory and hand it off, as the file screen does. */
    private suspend fun save(file: ByteArray): Outcome = save { staged ->
        staged.outputStream().use { output ->
            FileEncryptor(keystore, store).decryptWithKey(KEY_ID, ByteArrayInputStream(file), output)
        }
    }

    /** Stage what [write] writes and hand it off, recording the save steps that ran. */
    private suspend fun save(write: suspend (File) -> Unit): Outcome {
        val steps = mutableListOf<String>()
        var saved: ByteArray? = null
        val failure = runCatching {
            stageForSave(
                staging,
                "document.pdf",
                write = write,
                prepare = { steps.add("prepare") },
                handOff = {
                    steps.add("handOff")
                    saved = it.readBytes()
                }
            )
        }.exceptionOrNull()
        return Outcome(failure, steps, saved)
    }

    private fun stagedNames(): List<String> = staging.directory.list().orEmpty().toList()

    private suspend fun assertRefused(what: String, file: ByteArray) {
        val outcome = save(file)
        assertNotNull("$what: refused", outcome.failure)
        assertEquals("$what: neither prepare nor handOff ran", emptyList<String>(), outcome.steps)
        // The directory exists, so the refusal came from the write and not before it.
        assertTrue("$what: the write started", staging.directory.isDirectory)
        assertEquals("$what: nothing is left staged", emptyList<String>(), stagedNames())
    }

    /**
     * The parts of the format, all but the public key, as offsets into a file
     * of [fileSize] bytes. Another public key length moves every part behind
     * the key, or runs past the end of the file.
     */
    private fun parts(fileSize: Int): Map<String, IntRange> {
        val version = 0..0
        val keyLength = 1..2
        val salt = HEADER_SIZE until HEADER_SIZE + SALT_SIZE
        val iv = salt.last + 1..salt.last + IV_SIZE
        val tag = fileSize - TAG_SIZE until fileSize
        val ciphertext = iv.last + 1 until tag.first
        return linkedMapOf(
            "version" to version,
            "public key length" to keyLength,
            "salt" to salt,
            "IV" to iv,
            "ciphertext" to ciphertext,
            "tag" to tag
        )
    }

    private fun IntRange.middle(): Int = (first + last) / 2

    @Test
    fun theUnchangedFileDecryptsToTheSameBytes() = runTest {
        for (size in SIZES) {
            val plaintext = plaintext(size)
            val file = encrypt(plaintext)
            assertEquals("$size bytes: the format's length", HEADER_SIZE + SALT_SIZE + IV_SIZE + size + TAG_SIZE, file.size)

            val outcome = save(file)

            assertEquals("$size bytes: no failure", null, outcome.failure)
            assertEquals("$size bytes: prepared, then handed off", listOf("prepare", "handOff"), outcome.steps)
            assertArrayEquals("$size bytes: the same bytes", plaintext, outcome.saved)
            staging.releaseAll()
        }
    }

    @Test
    fun oneChangedByteIsRefusedAndNothingIsStaged() = runTest {
        for (size in SIZES) {
            val file = encrypt(plaintext(size))
            for ((part, range) in parts(file.size)) {
                for (offset in setOf(range.first, range.middle(), range.last)) {
                    for (mask in MASKS) {
                        val changed = file.copyOf()
                        changed[offset] = (changed[offset].toInt() xor mask).toByte()
                        assertRefused("$size bytes, $part byte $offset xor $mask", changed)
                    }
                }
            }
        }
    }

    @Test
    fun aFileCutInTheCiphertextOrTheTagIsRefusedAndNothingIsStaged() = runTest {
        for (size in SIZES) {
            val file = encrypt(plaintext(size))
            val parts = parts(file.size)
            for (part in listOf("ciphertext", "tag")) {
                val range = parts.getValue(part)
                for (length in listOf(range.first, range.first + 1, range.middle(), range.last)) {
                    assertRefused("$size bytes, cut in the $part to $length", file.copyOf(length))
                }
            }
        }
    }

    @Test
    fun aWriteThatFailsAfterWritingLeavesNothingStaged() = runTest {
        val plaintext = plaintext(8192)
        val refusal = IOException("the tag does not match")
        var written: File? = null
        var stagedBytes: ByteArray? = null

        val outcome = save { staged ->
            written = staged
            // The stream is still open when the write fails, as in a refused decrypt.
            staged.outputStream().use { output ->
                output.write(plaintext)
                stagedBytes = staged.readBytes()
                throw refusal
            }
        }

        assertSame("the write's own exception", refusal, outcome.failure)
        assertArrayEquals("the staged file held the plaintext", plaintext, stagedBytes)
        assertEquals("neither prepare nor handOff ran", emptyList<String>(), outcome.steps)
        assertFalse("the staged file is gone", checkNotNull(written).exists())
        assertTrue("the staging directory is still there", staging.directory.isDirectory)
        assertEquals("nothing is left staged", emptyList<String>(), stagedNames())
    }

    private companion object {
        const val KEY_ID = "file-key"
        const val SEED = 20261227L
        const val PUBLIC_KEY_SIZE = 91

        /** Version (1), public key length (2), public key. */
        const val HEADER_SIZE = 1 + 2 + PUBLIC_KEY_SIZE
        const val SALT_SIZE = 32
        const val IV_SIZE = 12
        const val TAG_SIZE = 16

        /** Around the 8192-byte buffer of the streaming decrypt, and several buffers long. */
        val SIZES = listOf(16, 8191, 8192, 8193, 40_000)

        /** The lowest bit, the highest bit and every bit of a byte. */
        val MASKS = listOf(0x01, 0x80, 0xFF)
    }
}
