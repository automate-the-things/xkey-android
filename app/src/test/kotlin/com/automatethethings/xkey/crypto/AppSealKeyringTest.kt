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
package com.automatethethings.xkey.crypto

import android.app.Application
import android.content.Context
import android.security.keystore.KeyProperties
import androidx.test.core.app.ApplicationProvider
import com.automatethethings.xkey.lock.AppSeal
import com.automatethethings.xkey.ui.FakeAndroidKeyStore
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.io.File

/**
 * The app data key's keyring: a credential copy only the device credential
 * opens, and a resume copy that keeps the app unsealed across process
 * restarts until it is sealed or the device restarts with seal on reboot on.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34], application = Application::class)
class AppSealKeyringTest {

    private val context = ApplicationProvider.getApplicationContext<Context>()
    private lateinit var dir: File
    private var boots = 3
    private var lockSet = true

    /**
     * Seal on reboot is pinned off here, not read from the process-wide
     * [AppSeal.sealOnReboot] that the default reads: another class in the same
     * test JVM can leave that on, and then no resume copy is written.
     */
    private fun keyring(sdkInt: Int = 34) =
        AppSealKeyring(
            dir,
            bootCount = { boots },
            sdkInt = sdkInt,
            screenLockSet = { lockSet },
            sealOnReboot = { false }
        )

    /** What Android does when the user removes the screen lock: the credential key is gone. */
    private fun removeScreenLock() {
        lockSet = false
        FakeAndroidKeyStore.keys.remove(KeystoreAeadCipher.APP_SEAL_CREDENTIAL_ALIAS)
    }

    @Test
    fun `with the screen lock removed while unsealed, seal keeps the data key and its resume copy`() {
        val keyring = keyring()
        val before = keyring.create().copyBytes()
        removeScreenLock()

        assertFalse(keyring.credentialUsable())
        assertFalse(keyring.seal())

        assertArrayEquals(before, keyring.dataKey!!.copyBytes())
        assertArrayEquals(before, keyring().resumeAtStart(boots, sealOnReboot = false)!!.copyBytes())
    }

    @Test
    fun `a seal once the screen lock is set again rewraps the key first, so the credential opens it`() {
        val keyring = keyring()
        val before = keyring.create().copyBytes()
        removeScreenLock()
        lockSet = true

        assertTrue(keyring.seal())

        assertNull(keyring.dataKey)
        val fresh = keyring()
        assertArrayEquals(before, fresh.unsealWith(fresh.unsealCipher()).copyBytes())
    }

    @Test
    fun `a start once the screen lock is set again rewraps under a new credential key`() {
        val before = keyring().create().copyBytes()
        removeScreenLock()
        lockSet = true

        val started = keyring()
        assertArrayEquals(before, started.resumeAtStart(boots, sealOnReboot = false)!!.copyBytes())
        assertTrue(started.credentialUsable())
        assertTrue(FakeAndroidKeyStore.keys.containsKey(KeystoreAeadCipher.APP_SEAL_CREDENTIAL_ALIAS))

        assertTrue(started.seal())
        val fresh = keyring()
        assertArrayEquals(before, fresh.unsealWith(fresh.unsealCipher()).copyBytes())
    }

    @Test
    fun `with no screen lock, a start after a reboot with seal on reboot keeps the data key`() {
        val before = keyring().create().copyBytes()
        removeScreenLock()
        boots += 1

        assertArrayEquals(before, keyring().resumeAtStart(boots, sealOnReboot = true)!!.copyBytes())
        assertArrayEquals(before, keyring().resumeAtStart(boots, sealOnReboot = true)!!.copyBytes())
    }

    @Test
    fun `a start after a reboot with seal on reboot rewraps first, then seals`() {
        val before = keyring().create().copyBytes()
        removeScreenLock()
        lockSet = true
        boots += 1

        assertNull(keyring().resumeAtStart(boots, sealOnReboot = true))
        assertNull(keyring().recordedBootCount())
        val fresh = keyring()
        assertArrayEquals(before, fresh.unsealWith(fresh.unsealCipher()).copyBytes())
    }

    @Test
    fun `a rewrap cut short reads as unusable and keeps the resume copy`() {
        val keyring = keyring()
        val before = keyring.create().copyBytes()
        File(dir, AppSealKeyring.REWRAP_MARKER_FILE).writeBytes(byteArrayOf(1))
        lockSet = false

        assertFalse(keyring.credentialUsable())
        assertFalse(keyring.seal())
        assertArrayEquals(before, keyring().resumeAtStart(boots, sealOnReboot = false)!!.copyBytes())
    }

    @Before
    fun setUp() {
        // Start AppSeal and the installed keyring from their defaults,
        // whatever an earlier test in this JVM left there.
        AppSeal.resetForTest()
        AppSealKeyring.uninstallForTest()
        FakeAndroidKeyStore.install()
        FakeAndroidKeyStore.clear()
        dir = File(context.noBackupFilesDir, "app_seal_test").apply { deleteRecursively() }
    }

    @After
    fun tearDown() {
        dir.deleteRecursively()
        FakeAndroidKeyStore.clear()
        AppSealKeyring.uninstallForTest()
        AppSeal.resetForTest()
    }

    @Test
    fun `create holds a 256-bit key that a new process resumes`() {
        val created = keyring().create()

        assertEquals(32, created.copyBytes().size)
        assertFalse(created.isWiped())

        val resumed = keyring().resumeAtStart(boots, sealOnReboot = false)
        assertNotNull(resumed)
        assertArrayEquals(created.copyBytes(), resumed!!.copyBytes())
        assertEquals(boots, keyring().recordedBootCount())
    }

    @Test
    fun `a seal on reboot left on in the process does not change this class's keyring`() {
        AppSeal.sealOnReboot = true

        val created = keyring().create()

        val resumed = keyring().resumeAtStart(boots, sealOnReboot = false)
        assertNotNull("the resume copy is written", resumed)
        assertArrayEquals(created.copyBytes(), resumed!!.copyBytes())
    }

    @Test
    fun `create refuses to replace an existing key`() {
        keyring().create()

        assertThrows(IllegalStateException::class.java) { keyring().create() }
    }

    @Test
    fun `seal zeroes the key in memory and drops the resume copy`() {
        val keyring = keyring()
        val key = keyring.create()

        keyring.seal()

        assertTrue(key.isWiped())
        assertTrue(key.copyBytes().all { it == 0.toByte() })
        assertNull(keyring.dataKey)
        assertNull(keyring.resumeAtStart(boots, sealOnReboot = false))
        assertNull(keyring().resumeAtStart(boots, sealOnReboot = false))
        assertNull(keyring().recordedBootCount())
    }

    @Test
    fun `unseal with the credential cipher restores the same key and the resume copy`() {
        val keyring = keyring()
        val before = keyring.create().copyBytes()
        keyring.seal()

        val unsealed = keyring.unsealWith(keyring.unsealCipher())

        assertArrayEquals(before, unsealed.copyBytes())
        assertArrayEquals(before, keyring.dataKey!!.copyBytes())
        assertArrayEquals(before, keyring().resumeAtStart(boots, sealOnReboot = false)!!.copyBytes())
    }

    @Test
    fun `with seal on reboot off, a process death in the same boot resumes unsealed`() {
        val before = keyring().create().copyBytes()

        assertArrayEquals(before, keyring().resumeAtStart(boots, sealOnReboot = false)!!.copyBytes())
        assertArrayEquals(before, keyring().resumeAtStart(boots, sealOnReboot = false)!!.copyBytes())
        assertEquals(boots, keyring().recordedBootCount())
    }

    @Test
    fun `with seal on reboot on, a process death in the same boot needs an unseal`() {
        val before = keyring().create().copyBytes()

        assertNull(keyring().resumeAtStart(boots, sealOnReboot = true))
        assertNull("no resume copy is kept", keyring().recordedBootCount())
        assertNull(keyring().resumeAtStart(boots, sealOnReboot = false))
        val fresh = keyring()
        assertArrayEquals(before, fresh.unsealWith(fresh.unsealCipher()).copyBytes())
        assertNull("an unseal keeps none either", keyring().resumeAtStart(boots, sealOnReboot = true))
    }

    @Test
    fun `with seal on reboot on and the screen lock removed, a start in the same boot keeps the data key`() {
        val before = keyring().create().copyBytes()
        removeScreenLock()

        assertArrayEquals(before, keyring().resumeAtStart(boots, sealOnReboot = true)!!.copyBytes())
        assertArrayEquals(before, keyring().resumeAtStart(boots, sealOnReboot = true)!!.copyBytes())
    }

    @Test
    fun `a new process unseals with the credential copy alone`() {
        val before = keyring().create().copyBytes()
        keyring().seal()

        val fresh = keyring()
        assertNull(fresh.resumeAtStart(boots, sealOnReboot = false))

        assertArrayEquals(before, fresh.unsealWith(fresh.unsealCipher()).copyBytes())
    }

    @Test
    fun `a changed boot count with seal on reboot refuses the resume copy and deletes it`() {
        keyring().create()
        boots += 1

        assertNull(keyring().resumeAtStart(boots, sealOnReboot = true))
        assertNull(keyring().recordedBootCount())
        assertNull(keyring().resumeAtStart(boots, sealOnReboot = false))
    }

    @Test
    fun `a changed boot count with seal on reboot off resumes and records the new count`() {
        val before = keyring().create().copyBytes()
        boots += 1

        assertArrayEquals(before, keyring().resumeAtStart(boots, sealOnReboot = false)!!.copyBytes())
        assertEquals(boots, keyring().recordedBootCount())
    }

    @Test
    fun `a resume copy moved to another boot count does not open`() {
        keyring().create()
        val resume = File(dir, AppSealKeyring.RESUME_FILE)
        val bytes = resume.readBytes()
        // The boot count sits after the version byte and is bound to the copy.
        bytes[4] = (bytes[4] + 1).toByte()
        resume.writeBytes(bytes)

        assertNull(keyring().resumeAtStart(boots + 1, sealOnReboot = true))
        assertFalse(resume.exists())
    }

    @Test
    fun `the credential key asks for the device credential on every use`() {
        keyring().create()

        val spec = FakeAndroidKeyStore.specs.getValue(KeystoreAeadCipher.APP_SEAL_CREDENTIAL_ALIAS)
        assertTrue(spec.isUserAuthenticationRequired)
        assertEquals(KeyProperties.AUTH_DEVICE_CREDENTIAL, spec.userAuthenticationType)
        assertEquals(0, spec.userAuthenticationValidityDurationSeconds)
        assertEquals(KeyProperties.PURPOSE_DECRYPT, spec.purposes and KeyProperties.PURPOSE_DECRYPT)
    }

    @Test
    fun `below API 30 the credential key asks for a fresh unlock`() {
        keyring(sdkInt = 29).create()

        val spec = FakeAndroidKeyStore.specs.getValue(KeystoreAeadCipher.APP_SEAL_CREDENTIAL_ALIAS)
        assertTrue(spec.isUserAuthenticationRequired)
        assertEquals(AppSealKeyring.LEGACY_UNLOCK_WINDOW_SECONDS, spec.userAuthenticationValidityDurationSeconds)
    }

    @Test
    fun `the resume key needs no user`() {
        keyring().create()

        val spec = FakeAndroidKeyStore.specs.getValue(KeystoreAeadCipher.APP_SEAL_RESUME_ALIAS)
        assertFalse(spec.isUserAuthenticationRequired)
    }

    @Test
    fun `both keyring aliases are internal`() {
        assertTrue(KeystoreAeadCipher.isInternalAlias(KeystoreAeadCipher.APP_SEAL_CREDENTIAL_ALIAS))
        assertTrue(KeystoreAeadCipher.isInternalAlias(KeystoreAeadCipher.APP_SEAL_RESUME_ALIAS))
        assertTrue(KeystoreAeadCipher.APP_SEAL_CREDENTIAL_ALIAS in KeystoreAeadCipher.INTERNAL_ALIASES)
        assertTrue(KeystoreAeadCipher.APP_SEAL_RESUME_ALIAS in KeystoreAeadCipher.INTERNAL_ALIASES)
    }

    @Test
    fun `a wiped data key cannot be read back`() {
        val key = AppDataKey.generate()
        key.wipe()

        assertTrue(key.isWiped())
        assertThrows(IllegalStateException::class.java) { key.secretKey() }
    }
}
