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
package com.automatethethings.xkey.password

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import java.io.File
import java.nio.file.Files
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith

/**
 * [VaultKeyring] on Android's own file system: its default directory sync
 * must work there, or no factor could be stored or removed.
 */
@RunWith(AndroidJUnit4::class)
class VaultKeyringInstrumentedTest {

    private lateinit var folder: File

    @Before
    fun createFolder() {
        val cache = InstrumentationRegistry.getInstrumentation().targetContext.cacheDir
        folder = Files.createTempDirectory(cache.toPath(), "vault-keyring").toFile()
    }

    @After
    fun deleteFolder() {
        assertTrue(folder.deleteRecursively())
    }

    @Test
    fun aFactorIsStoredListedAndRemovedWithTheDefaultSync() = runBlocking {
        val root = File(folder, "vaults")
        fun keyring() = VaultKeyring(root, "tenant-a", "ab".repeat(32))
        val dek = ByteArray(VaultKeyring.DEK_SIZE) { it.toByte() }
        val secret = VaultRecoveryCode.normalize(VaultRecoveryCode.generate())
        val record = keyring().wrapRecovery(dek, secret)

        keyring().put(record)

        val stored = keyring().list().single()
        assertEquals(record.id, stored.id)
        assertArrayEquals(dek, keyring().unwrapRecovery(stored, secret))
        assertTrue(keyring().remove(record.id))
        assertFalse(keyring().remove(record.id))
        assertEquals(emptyList<VaultFactorRecord>(), keyring().list())
    }
}
