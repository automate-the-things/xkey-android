// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Copyright (c) 2026 Jeremy Hahn
 * Copyright (c) 2026 Automate The Things, LLC
 *
 * This file is part of xkey-android.
 *
 * xkey-android is dual-licensed:
 *
 * 1. GNU Affero General Public License, version 3 only (AGPL-3.0-only)
 *    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
 *
 * 2. Commercial License
 *    Contact licensing@automatethethings.com for commercial licensing options.
 */

package com.automatethethings.xkey.crypto

import android.app.Application
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import io.mockk.every
import io.mockk.mockk
import io.mockk.mockkStatic
import com.automatethethings.xkey.testing.releaseMocks
import java.security.KeyStore
import java.security.spec.AlgorithmParameterSpec
import javax.crypto.KeyGenerator
import kotlinx.coroutines.test.runTest
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config

/**
 * An HMAC key was made with no user-authentication policy whatever the
 * settings asked for, while its row recorded the settings policy. The
 * generator now takes the policy and gives the Keystore key the same one
 * AES keys get.
 */
@RunWith(RobolectricTestRunner::class)
@Config(application = Application::class, sdk = [36])
class KeystoreManagerHmacAuthPolicyTest {

    private val specs = mutableListOf<KeyGenParameterSpec>()
    private lateinit var keystoreManager: KeystoreManager

    @Before
    fun setUp() {
        mockkStatic(KeyStore::class)
        every { KeyStore.getInstance("AndroidKeyStore") } returns mockk(relaxed = true)
        val generator = mockk<KeyGenerator>(relaxed = true)
        every { generator.init(any<AlgorithmParameterSpec>()) } answers {
            specs += firstArg<KeyGenParameterSpec>()
        }
        mockkStatic(KeyGenerator::class)
        every { KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_HMAC_SHA256, "AndroidKeyStore") } returns generator
        keystoreManager = KeystoreManager(RuntimeEnvironment.getApplication())
    }

    @After
    fun tearDown() = releaseMocks()

    @Test
    fun `an HMAC key made with a 5-second policy requires the user for 5 seconds`() = runTest {
        keystoreManager.generateHMACKey("h", "HMAC-SHA256", authDurationSeconds = 5)

        val spec = specs.single()
        assertTrue("the HMAC key requires user authentication", spec.isUserAuthenticationRequired)
        assertEquals(5, spec.userAuthenticationValidityDurationSeconds)
    }

    @Test
    fun `an HMAC key made with a per-operation policy requires the user on every use`() = runTest {
        keystoreManager.generateHMACKey("h", "HMAC-SHA256", authDurationSeconds = 0)

        val spec = specs.single()
        assertTrue("the HMAC key requires user authentication", spec.isUserAuthenticationRequired)
        assertEquals(0, spec.userAuthenticationValidityDurationSeconds)
    }

    @Test
    fun `an HMAC key made with no policy requires no user authentication`() = runTest {
        keystoreManager.generateHMACKey("h", "HMAC-SHA256")

        assertFalse(specs.single().isUserAuthenticationRequired)
    }
}
