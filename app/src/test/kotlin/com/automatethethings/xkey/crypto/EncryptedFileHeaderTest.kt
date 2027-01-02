// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Copyright (c) 2026 Jeremy Hahn
 * Copyright (c) 2026 Automate The Things, LLC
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
import com.automatethethings.xkey.testing.ReleaseMocks
import io.mockk.coEvery
import io.mockk.every
import io.mockk.mockk
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertThrows
import org.junit.Rule
import org.junit.Test

/** The header reader the device tests find the one-time key of a file with. */
class EncryptedFileHeaderTest {

    @get:Rule
    val releaseMocks = ReleaseMocks()

    @Test
    fun `the key is the one the file was encrypted with`() = runBlocking {
        val keystore = mockk<KeystoreManager>(relaxed = true)
        every { keystore.discardGeneratedKey(any()) } returns GeneratedKeyDiscard.DELETED
        coEvery { keystore.performECDH(any(), any()) } answers { ByteArray(32) { 0x5A } }
        // Longer than one byte can count, so the order of the length bytes matters.
        val own = ByteArray(300) { it.toByte() }
        val file = ByteArrayOutputStream()

        FileEncryptor(keystore, FakeKeyPolicyTables().store()) { own }
            .encryptForRecipient(ByteArray(91), ByteArrayInputStream(ByteArray(10)), file)

        assertArrayEquals(own, oneTimePublicKeyOf(file.toByteArray()))
    }

    @Test
    fun `a file that is no encrypted file is refused`() {
        for (file in listOf(
            ByteArray(0),
            byteArrayOf(1, 0),
            byteArrayOf(2, 0, 1, 7),
            byteArrayOf(1, 0, 0, 7),
            byteArrayOf(1, 0, 2, 7)
        )) {
            assertThrows(IllegalArgumentException::class.java) { oneTimePublicKeyOf(file) }
        }
    }
}
