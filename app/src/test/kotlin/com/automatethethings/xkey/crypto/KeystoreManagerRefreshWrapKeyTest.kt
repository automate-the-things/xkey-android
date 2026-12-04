/*
 * Copyright (c) 2026 Jeremy Hahn
 * Copyright (c) 2026 Automate The Things, LLC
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
import android.content.pm.PackageManager
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import com.automatethethings.xkey.audit.AuditLogger
import com.automatethethings.xkey.testing.releaseMocks
import io.mockk.every
import io.mockk.mockk
import io.mockk.mockkObject
import io.mockk.mockkStatic
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.spec.AlgorithmParameterSpec
import kotlinx.coroutines.test.runTest
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config

/**
 * A key the desktop wraps its refresh credential to may only do key
 * agreement: it is made with `PURPOSE_AGREE_KEY` alone, so the Keystore
 * refuses to sign with it.
 */
@RunWith(RobolectricTestRunner::class)
@Config(application = Application::class, sdk = [34])
class KeystoreManagerRefreshWrapKeyTest {

    private val ecKeyPair: KeyPair =
        KeyPairGenerator.getInstance("EC").apply { initialize(256) }.generateKeyPair()

    private val specs = mutableListOf<KeyGenParameterSpec>()
    private var generations = 0

    @Before
    fun setUp() {
        val app = RuntimeEnvironment.getApplication()
        shadowOf(app.packageManager).setSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE, true)
        mockkStatic(KeyStore::class)
        every { KeyStore.getInstance("AndroidKeyStore") } returns mockk(relaxed = true)
        mockkObject(AuditLogger)
        every { AuditLogger.logKeyCreated(any(), any(), any(), any(), any(), any(), any(), any()) } returns Unit

        val generator = mockk<KeyPairGenerator>(relaxed = true)
        every { generator.initialize(any<AlgorithmParameterSpec>()) } answers {
            specs += firstArg<KeyGenParameterSpec>()
        }
        every { generator.generateKeyPair() } answers { generations++; ecKeyPair }
        mockkStatic(KeyPairGenerator::class)
        every { KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore") } returns generator
    }

    @After
    fun tearDown() = releaseMocks()

    private fun manager(sdk: Int = 34) = KeystoreManager(RuntimeEnvironment.getApplication(), sdkInt = sdk)

    @Test
    fun `an agree-only key asks for agree purpose only`() = runTest {
        manager().generateKeyForAlgorithm("w", "ES256", authDurationSeconds = 5, agreeOnly = true)

        assertEquals(1, specs.size)
        assertEquals(KeyProperties.PURPOSE_AGREE_KEY, specs[0].purposes)
        assertTrue("StrongBox is asked for first", specs[0].isStrongBoxBacked)
        assertEquals(5, specs[0].userAuthenticationValidityDurationSeconds)
    }

    @Test
    fun `an agree-only key below API 31 is refused`() = runTest {
        val error = runCatching {
            manager(sdk = 30).generateKeyForAlgorithm("w", "ES256", agreeOnly = true)
        }.exceptionOrNull()

        assertTrue("got $error", error is UnsupportedAlgorithmException)
        assertEquals(0, generations)
        assertTrue(specs.isEmpty())
    }

    @Test
    fun `agreeOnly false keeps sign and agree purposes`() = runTest {
        manager().generateKeyForAlgorithm("w", "ES256")

        assertEquals(1, specs.size)
        assertEquals(KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_AGREE_KEY, specs[0].purposes)
    }
}
