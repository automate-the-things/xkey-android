// SPDX-License-Identifier: AGPL-3.0-only
package com.automatethethings.xkey.ui

import android.app.Application
import android.app.KeyguardManager
import android.content.Context
import android.os.Looper
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.test.core.app.ApplicationProvider
import com.automatethethings.xkey.crypto.UserCancelledException
import com.automatethethings.xkey.crypto.AppSealKeyring
import com.automatethethings.xkey.lock.AppLock
import com.automatethethings.xkey.lock.AppSeal
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import java.io.File

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36], application = Application::class)
class UnsealActivityTest {

    private lateinit var app: Application

    @Before
    fun setUp() {
        FakeAndroidKeyStore.install()
        app = ApplicationProvider.getApplicationContext()
        AppSealKeyring.uninstallForTest()
        AppSeal.resetForTest()
        AppLock.resetForTest()
        val keyguard = app.getSystemService(Context.KEYGUARD_SERVICE) as KeyguardManager
        shadowOf(keyguard).setIsDeviceSecure(true)
        val keyring = AppSealKeyring(File(app.noBackupFilesDir, "app_seal_test"), bootCount = { 1 })
        keyring.create()
        AppSealKeyring.install(keyring)
        AppSeal.seal(com.automatethethings.xkey.lock.SealReason.ACTION)
    }

    @After
    fun tearDown() {
        AppSealKeyring.uninstallForTest()
        AppSeal.resetForTest()
        File(app.noBackupFilesDir, "app_seal_test").deleteRecursively()
        FakeAndroidKeyStore.clear()
    }

    @Test
    fun promptIsCredentialOnlyAndSuccessUnsealsAndUnlocks() {
        assertTrue(AppSeal.isSealed)
        var seenInfo: BiometricPrompt.PromptInfo? = null
        var seenCrypto: BiometricPrompt.CryptoObject? = null
        val controller = Robolectric.buildActivity(UnsealActivity::class.java).create()
        controller.get().credentialPrompt = { _, info, crypto ->
            seenInfo = info
            seenCrypto = crypto
            crypto.cipher!!
        }
        controller.start().resume()
        shadowOf(Looper.getMainLooper()).idle()

        assertEquals(
            BiometricManager.Authenticators.DEVICE_CREDENTIAL,
            seenInfo!!.allowedAuthenticators,
        )
        assertNotNull(seenCrypto!!.cipher)
        assertFalse(AppSeal.isSealed)
        assertFalse(AppLock.machine.isLocked)
        assertTrue(controller.get().isFinishing)
    }

    @Test
    fun cancelLeavesTheAppSealed() {
        val controller = Robolectric.buildActivity(UnsealActivity::class.java).create()
        controller.get().credentialPrompt = { _, _, _ -> throw UserCancelledException() }
        controller.start().resume()
        shadowOf(Looper.getMainLooper()).idle()

        assertTrue(AppSeal.isSealed)
        assertTrue(AppLock.machine.isLocked)
        assertFalse(controller.get().isFinishing)
    }

    @Test
    fun finishesAtOnceWhenNotSealed() {
        AppSealKeyring.uninstallForTest()
        val controller = Robolectric.buildActivity(UnsealActivity::class.java).create()
        var prompted = false
        controller.get().credentialPrompt = { _, _, crypto -> prompted = true; crypto.cipher!! }
        controller.start().resume()
        shadowOf(Looper.getMainLooper()).idle()

        assertFalse(prompted)
        assertTrue(controller.get().isFinishing)
    }
}
