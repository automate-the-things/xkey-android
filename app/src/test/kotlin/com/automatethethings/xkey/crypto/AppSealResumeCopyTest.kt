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

import android.app.Application
import android.content.Context
import androidx.test.core.app.ApplicationProvider
import com.automatethethings.xkey.ui.FakeAndroidKeyStore
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.io.File

/**
 * The resume copy and seal on reboot: with the setting on the app seals on
 * every process restart, so no copy that opens without the user is written,
 * unless the credential copy cannot be opened and the resume copy is the only
 * way back to the data key.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36], application = Application::class)
class AppSealResumeCopyTest {

    private val context = ApplicationProvider.getApplicationContext<Context>()
    private lateinit var dir: File
    private var boots = 3
    private var sealOnReboot = true

    private fun keyring() = AppSealKeyring(dir, bootCount = { boots }, sealOnReboot = { sealOnReboot })

    private val resumeFile get() = File(dir, AppSealKeyring.RESUME_FILE)

    @Before
    fun setUp() {
        FakeAndroidKeyStore.install()
        FakeAndroidKeyStore.clear()
        dir = File(context.noBackupFilesDir, "app_seal_resume_test").apply { deleteRecursively() }
    }

    @After
    fun tearDown() {
        dir.deleteRecursively()
        FakeAndroidKeyStore.clear()
    }

    @Test
    fun `with seal on reboot on, create writes no resume copy`() {
        val keyring = keyring()
        val before = keyring.create().copyBytes()

        assertFalse(resumeFile.exists())
        assertFalse(FakeAndroidKeyStore.keys.containsKey(KeystoreAeadCipher.APP_SEAL_RESUME_ALIAS))
        assertArrayEquals(before, keyring.dataKey!!.copyBytes())
        val fresh = keyring()
        assertArrayEquals(before, fresh.unsealWith(fresh.unsealCipher()).copyBytes())
    }

    @Test
    fun `with seal on reboot on, unseal writes no resume copy and drops an older one`() {
        sealOnReboot = false
        val keyring = keyring()
        val before = keyring.create().copyBytes()
        assertTrue(resumeFile.exists())
        sealOnReboot = true

        assertArrayEquals(before, keyring.unsealWith(keyring.unsealCipher()).copyBytes())

        assertFalse(resumeFile.exists())
        assertFalse(FakeAndroidKeyStore.keys.containsKey(KeystoreAeadCipher.APP_SEAL_RESUME_ALIAS))
        assertNull(keyring().resumeAtStart(boots, sealOnReboot = false))
    }

    @Test
    fun `with seal on reboot off, create and unseal still write the resume copy`() {
        sealOnReboot = false
        val before = keyring().create().copyBytes()
        assertArrayEquals(before, keyring().resumeAtStart(boots, sealOnReboot = false)!!.copyBytes())

        val keyring = keyring()
        keyring.seal()
        assertFalse(resumeFile.exists())
        keyring.unsealWith(keyring.unsealCipher())

        assertArrayEquals(before, keyring().resumeAtStart(boots, sealOnReboot = false)!!.copyBytes())
    }

    @Test
    fun `with seal on reboot on, create still writes the resume copy while the credential copy is unusable`() {
        dir.mkdirs()
        File(dir, AppSealKeyring.REWRAP_MARKER_FILE).writeBytes(byteArrayOf(1))
        val before = keyring().create().copyBytes()

        assertTrue(resumeFile.exists())
        assertArrayEquals(before, keyring().resumeAtStart(boots, sealOnReboot = false)!!.copyBytes())
    }

    @Test
    fun `with seal on reboot on, unseal still writes the resume copy while the credential copy is unusable`() {
        val keyring = keyring()
        val before = keyring.create().copyBytes()
        File(dir, AppSealKeyring.REWRAP_MARKER_FILE).writeBytes(byteArrayOf(1))

        keyring.unsealWith(keyring.unsealCipher())

        assertTrue(resumeFile.exists())
        assertArrayEquals(before, keyring().resumeAtStart(boots, sealOnReboot = false)!!.copyBytes())
    }

    @Test
    fun `with no resume copy, the boot count is still recorded so a reboot seals for the reboot`() {
        val keyring = keyring()
        keyring.create()
        assertEquals(boots, keyring().recordedBootCount())
        boots += 1

        assertNull(keyring().resumeAtStart(boots, sealOnReboot = true))
        assertNull("the record is used once", keyring().recordedBootCount())

        val fresh = keyring()
        fresh.unsealWith(fresh.unsealCipher())
        assertEquals(boots, keyring().recordedBootCount())
        fresh.seal()
        assertNull("a seal drops the record", keyring().recordedBootCount())
    }
}
