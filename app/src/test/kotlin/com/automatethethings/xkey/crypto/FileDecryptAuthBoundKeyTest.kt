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

import com.automatethethings.xkey.testing.ReleaseMocks
import org.junit.Rule
import com.automatethethings.xkey.storage.FakeKeyPolicyTables
import com.automatethethings.xkey.storage.entity.SharingPolicyType
import io.mockk.coEvery
import io.mockk.coVerify
import io.mockk.every
import io.mockk.mockk
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.spec.ECGenParameterSpec
import java.security.spec.X509EncodedKeySpec
import javax.crypto.AEADBadTagException
import javax.crypto.KeyAgreement

/**
 * File decryption runs a key agreement with the user's key. A key whose
 * authentication window expired refuses it until the user authenticates: the
 * decrypt prompts once and agrees again. A key bound to each use gets a typed
 * refusal and no prompt, and a key replaced during the prompt is refused.
 */
class FileDecryptAuthBoundKeyTest {
    @get:Rule
    val releaseMocks = ReleaseMocks()


    private val plaintext = "the file body".toByteArray()
    private val fileKey = newPair()
    private val selectedDer = fileKey.public.encoded
    /** The ephemeral key of each file made, by its Keystore alias. */
    private val ephemeralKeys = mutableMapOf<String, KeyPair>()
    private var authenticated = false
    private var prompts = 0

    private val tables = FakeKeyPolicyTables()
    private val store = tables.store()
    private val keystore = mockk<KeystoreManager>(relaxed = true).also { keystore ->
        every { keystore.discardGeneratedKey(any()) } returns GeneratedKeyDiscard.DELETED
        every { keystore.publicKeyDERAt(KeystoreManager.generalKeyAlias(KEY_ID), any()) } returns selectedDer
        // The recipient side of the agreement made for the file.
        coEvery { keystore.performECDH(match { it.startsWith(FileEncryptor.EPHEMERAL_KEY_PREFIX) }, any()) } answers {
            agree(ephemeralKeys.getValue(KeystoreManager.generalKeyAlias(firstArg())), secondArg())
        }
        coEvery { keystore.performECDH(KEY_ID, any()) } answers {
            if (!authenticated) throw BiometricRequiredException()
            agree(fileKey, secondArg())
        }
    }

    private fun newPair(): KeyPair =
        KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()

    /** The key agreement of [own] with the public key [peerDer]. */
    private fun agree(own: KeyPair, peerDer: ByteArray): ByteArray = KeyAgreement.getInstance("ECDH").run {
        init(own.private)
        doPhase(KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(peerDer)), true)
        generateSecret()
    }

    private val authenticate: suspend () -> Unit = {
        prompts++
        authenticated = true
    }

    private suspend fun encryptedFile(recipientDer: ByteArray = selectedDer): ByteArray {
        val out = ByteArrayOutputStream()
        FileEncryptor(keystore, store) { alias -> newPair().also { ephemeralKeys[alias] = it }.public.encoded }
            .encryptForRecipient(recipientDer, ByteArrayInputStream(plaintext), out)
        return out.toByteArray()
    }

    @Test
    fun aFileMadeForAnotherKeyDoesNotDecrypt() = runTest {
        tables.addKey(KEY_ID, SharingPolicyType.PRIVATE)
        val file = encryptedFile(recipientDer = newPair().public.encoded)
        val output = ByteArrayOutputStream()

        val failure = runCatching {
            FileEncryptor(keystore, store).decryptWithKey(KEY_ID, ByteArrayInputStream(file), output, authenticate)
        }.exceptionOrNull()

        assertTrue("the file's tag does not verify: $failure", failure?.cause is AEADBadTagException)
        assertEquals("no plaintext written", 0, output.size())
    }

    @Test
    fun aTimeWindowKeyWhoseWindowExpiredPromptsOnceAndDecrypts() = runTest {
        tables.addKey(KEY_ID, SharingPolicyType.PRIVATE)
        val file = encryptedFile()
        val output = ByteArrayOutputStream()

        FileEncryptor(keystore, store).decryptWithKey(KEY_ID, ByteArrayInputStream(file), output, authenticate)

        assertArrayEquals(plaintext, output.toByteArray())
        assertEquals("one prompt", 1, prompts)
        coVerify(exactly = 2) { keystore.performECDH(KEY_ID, any()) }
    }

    @Test
    fun aPerOperationKeyIsRefusedWithNoPrompt() = runTest {
        tables.addKey(KEY_ID, SharingPolicyType.PRIVATE)
        every { keystore.isPerOperationKey(KeystoreManager.generalKeyAlias(KEY_ID)) } returns true
        val file = encryptedFile()
        val output = ByteArrayOutputStream()

        val failure = runCatching {
            FileEncryptor(keystore, store).decryptWithKey(KEY_ID, ByteArrayInputStream(file), output, authenticate)
        }.exceptionOrNull()

        assertTrue("a typed refusal: $failure", failure is PerOperationKeyException)
        assertEquals("no prompt", 0, prompts)
        assertEquals("no plaintext written", 0, output.size())
    }

    @Test
    fun aKeyReplacedDuringThePromptIsRefused() = runTest {
        tables.addKey(KEY_ID, SharingPolicyType.PRIVATE)
        val file = encryptedFile()
        val output = ByteArrayOutputStream()
        val replacementDer = newPair().public.encoded
        val replacing: suspend () -> Unit = {
            prompts++
            authenticated = true
            every { keystore.publicKeyDERAt(KeystoreManager.generalKeyAlias(KEY_ID), any()) } returns replacementDer
        }

        val failure = runCatching {
            FileEncryptor(keystore, store).decryptWithKey(KEY_ID, ByteArrayInputStream(file), output, replacing)
        }.exceptionOrNull()

        assertTrue("the replacement was refused: $failure", failure is ApprovedKeyChangedException)
        coVerify(exactly = 1) { keystore.performECDH(KEY_ID, any()) }
        assertEquals("no plaintext written", 0, output.size())
    }

    private companion object {
        const val KEY_ID = "file-key"
    }
}
