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
import android.os.Build
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricManager.Authenticators.BIOMETRIC_STRONG
import androidx.biometric.BiometricManager.Authenticators.DEVICE_CREDENTIAL
import androidx.biometric.BiometricPrompt
import androidx.fragment.app.FragmentActivity
import com.automatethethings.xkey.testing.MainLooperWait
import com.automatethethings.xkey.testing.releaseMocks
import io.mockk.every
import io.mockk.mockk
import io.mockk.mockkConstructor
import io.mockk.mockkStatic
import java.security.Signature
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.util.ReflectionHelpers

/**
 * A prompt bound to a CryptoObject accepts the screen lock when its caller
 * asks for it, and [BiometricHelper.isScreenLockAvailable] tells whether there
 * is one to accept.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36], application = Application::class)
class BiometricHelperScreenLockTest {

    private val originalSdkInt = Build.VERSION.SDK_INT
    private lateinit var activity: FragmentActivity
    private val shown = mutableListOf<BiometricPrompt.PromptInfo>()

    @Before
    fun setUp() {
        activity = Robolectric.buildActivity(FragmentActivity::class.java).setup().get()
        mockkConstructor(BiometricPrompt::class)
        every { anyConstructed<BiometricPrompt>().authenticate(any(), any()) } answers {
            shown += firstArg<BiometricPrompt.PromptInfo>()
        }
        every { anyConstructed<BiometricPrompt>().authenticate(any<BiometricPrompt.PromptInfo>()) } answers {
            shown += firstArg<BiometricPrompt.PromptInfo>()
        }
        every { anyConstructed<BiometricPrompt>().cancelAuthentication() } answers { }
    }

    @After
    fun tearDown() {
        sdk(originalSdkInt)
        releaseMocks()
    }

    @Test
    fun `a CryptoObject prompt asked to accept the screen lock does so`() {
        for (level in listOf(Build.VERSION_CODES.S, Build.VERSION_CODES.UPSIDE_DOWN_CAKE, 36)) {
            sdk(level)
            val info = promptInfo { it.authenticate(cryptoObject(), allowDeviceCredential = true) }

            assertEquals("API $level", BIOMETRIC_STRONG or DEVICE_CREDENTIAL, info.allowedAuthenticators)
            assertEquals("API $level draws no negative button", "", info.negativeButtonText.toString())
        }
    }

    @Test
    fun `a CryptoObject prompt not asked to accept the screen lock is biometric only`() {
        for (level in listOf(Build.VERSION_CODES.S, 36)) {
            sdk(level)
            assertBiometricOnly(level, promptInfo { it.authenticate(cryptoObject()) })
        }
    }

    @Test
    fun `a prompt without a CryptoObject keeps its authenticators on every API level`() {
        for (level in listOf(Build.VERSION_CODES.S, 36)) {
            sdk(level)
            val info = promptInfo { it.authenticateWithoutCrypto(allowDeviceCredential = true) }

            assertEquals("API $level", BIOMETRIC_STRONG or DEVICE_CREDENTIAL, info.allowedAuthenticators)
            assertEquals("API $level draws no negative button", "", info.negativeButtonText.toString())
            assertBiometricOnly(level, promptInfo { it.authenticateWithoutCrypto() })
        }
    }

    @Test
    fun `the screen lock is available only when Android reports success for it`() {
        val manager = biometricManager()
        val helper = BiometricHelper(activity)
        every { manager.canAuthenticate(DEVICE_CREDENTIAL) } returns BiometricManager.BIOMETRIC_SUCCESS
        assertTrue(helper.isScreenLockAvailable())

        for (status in listOf(
            BiometricManager.BIOMETRIC_ERROR_NONE_ENROLLED,
            BiometricManager.BIOMETRIC_ERROR_NO_HARDWARE,
            BiometricManager.BIOMETRIC_ERROR_HW_UNAVAILABLE,
            BiometricManager.BIOMETRIC_ERROR_UNSUPPORTED,
            BiometricManager.BIOMETRIC_STATUS_UNKNOWN,
        )) {
            every { manager.canAuthenticate(DEVICE_CREDENTIAL) } returns status
            assertFalse("status $status", helper.isScreenLockAvailable())
        }
    }

    private fun assertBiometricOnly(level: Int, info: BiometricPrompt.PromptInfo) {
        assertEquals("API $level", BIOMETRIC_STRONG, info.allowedAuthenticators)
        assertEquals("API $level draws the negative button", "Cancel", info.negativeButtonText.toString())
    }

    /** What the one prompt [show] raises was built with; the prompt is dismissed again. */
    private fun promptInfo(show: suspend (BiometricHelper) -> Unit): BiometricPrompt.PromptInfo {
        shown.clear()
        val job = CoroutineScope(Dispatchers.Unconfined).launch { show(BiometricHelper(activity)) }
        MainLooperWait.until("the prompt was shown") { shown.size == 1 }
        job.cancel()
        MainLooperWait.until("the prompt ended") { job.isCompleted }
        return shown.single()
    }

    private fun cryptoObject() = BiometricPrompt.CryptoObject(Signature.getInstance("SHA256withECDSA"))

    private fun biometricManager(): BiometricManager {
        val manager = mockk<BiometricManager>()
        mockkStatic(BiometricManager::class)
        every { BiometricManager.from(any()) } returns manager
        return manager
    }

    private fun sdk(level: Int) = ReflectionHelpers.setStaticField(Build.VERSION::class.java, "SDK_INT", level)
}
