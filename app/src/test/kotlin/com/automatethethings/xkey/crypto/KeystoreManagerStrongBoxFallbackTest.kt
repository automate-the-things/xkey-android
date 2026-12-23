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
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import com.automatethethings.xkey.audit.AuditLogger
import io.mockk.every
import io.mockk.mockk
import io.mockk.mockkObject
import io.mockk.mockkStatic
import com.automatethethings.xkey.testing.releaseMocks
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.ProviderException
import java.security.spec.AlgorithmParameterSpec
import kotlinx.coroutines.test.runTest
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import org.robolectric.util.ReflectionHelpers

/**
 * When a device claims StrongBox but cannot make the key there, the key is
 * made in the TEE with the same user-authentication policy it would have had
 * in StrongBox.
 */
@RunWith(RobolectricTestRunner::class)
@Config(application = Application::class, sdk = [34])
class KeystoreManagerStrongBoxFallbackTest {

    private val ecKeyPair: KeyPair =
        KeyPairGenerator.getInstance("EC").apply { initialize(256) }.generateKeyPair()

    private val rsaKeyPair: KeyPair =
        KeyPairGenerator.getInstance("RSA").apply { initialize(1024) }.generateKeyPair()

    private val specs = mutableListOf<KeyGenParameterSpec>()
    private var generations = 0

    /** Answers each generateKeyPair call in turn. */
    private var answers: List<() -> KeyPair> = emptyList()

    private val keyStore = mockk<KeyStore>(relaxed = true)

    private lateinit var keystoreManager: KeystoreManager

    @Before
    fun setUp() {
        val app = RuntimeEnvironment.getApplication()
        shadowOf(app.packageManager).setSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE, true)
        mockkStatic(KeyStore::class)
        every { KeyStore.getInstance("AndroidKeyStore") } returns keyStore
        mockkObject(AuditLogger)
        every { AuditLogger.logKeyCreated(any(), any(), any(), any(), any(), any(), any(), any()) } returns Unit

        val generator = mockk<KeyPairGenerator>(relaxed = true)
        every { generator.initialize(any<AlgorithmParameterSpec>()) } answers {
            specs += firstArg<KeyGenParameterSpec>()
        }
        every { generator.generateKeyPair() } answers { answers[generations++]() }
        mockkStatic(KeyPairGenerator::class)
        every { KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore") } returns generator
        every { KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_RSA, "AndroidKeyStore") } returns generator

        keystoreManager = KeystoreManager(app)
    }

    @After
    fun tearDown() = releaseMocks()

    @Test
    fun `a per-operation key made in the TEE accepts biometric or device credential`() = runTest {
        answers = listOf(
            { throw android.security.keystore.StrongBoxUnavailableException() },
            { ecKeyPair },
        )

        keystoreManager.generateKeyWithAuthDuration("c", authDurationSeconds = 0)

        assertEquals(2, specs.size)
        assertTrue(specs[0].isStrongBoxBacked)
        assertFalse(specs[1].isStrongBoxBacked)
        assertEquals(
            KeyProperties.AUTH_BIOMETRIC_STRONG or KeyProperties.AUTH_DEVICE_CREDENTIAL,
            specs[1].userAuthenticationType
        )
        assertEquals(specs[0].userAuthenticationType, specs[1].userAuthenticationType)
        assertEquals(0, specs[1].userAuthenticationValidityDurationSeconds)
    }

    @Test
    fun `a failure after a StrongBox key is made is not retried in the TEE`() = runTest {
        // The key is made, then encoding its public key fails.
        answers = listOf({ rsaKeyPair }, { ecKeyPair })

        val error = runCatching { keystoreManager.generateKey("c") }.exceptionOrNull()

        assertEquals("Public key is not an EC key", (error as? KeyGenerationException)?.reason)
        assertEquals(1, generations)
    }

    @Test
    fun `a failure after a StrongBox key with an auth duration is made is not retried`() = runTest {
        answers = listOf({ rsaKeyPair }, { ecKeyPair })

        val error = runCatching {
            keystoreManager.generateKeyWithAuthDuration("c", authDurationSeconds = 5)
        }.exceptionOrNull()

        assertEquals("Public key is not an EC key", (error as? KeyGenerationException)?.reason)
        assertEquals(1, generations)
    }

    @Test
    fun `a StrongBox key that cannot be made falls back to the TEE once`() = runTest {
        answers = listOf(
            { throw android.security.keystore.StrongBoxUnavailableException() },
            { ecKeyPair },
        )

        keystoreManager.generateKey("c")

        assertEquals(2, generations)
        assertFalse(specs[1].isStrongBoxBacked)
    }

    @Test
    fun `an RSA encryption key StrongBox cannot make is made in the TEE once`() = runTest {
        answers = listOf(
            { throw StrongBoxUnavailableException() },
            { rsaKeyPair },
        )

        val der = keystoreManager.generateRSAEncryptionKey("e", 2048)

        assertArrayEquals(rsaKeyPair.public.encoded, der)
        assertEquals(2, generations)
        assertEquals(listOf(true, false), specs.map { it.isStrongBoxBacked })
    }

    @Test
    fun `both attempts at an RSA encryption key differ only in StrongBox`() = runTest {
        for (authDuration in listOf(-1, 0, 5)) {
            specs.clear()
            generations = 0
            answers = listOf(
                { throw StrongBoxUnavailableException() },
                { rsaKeyPair },
            )

            keystoreManager.generateRSAEncryptionKey("e", 2048, authDuration)

            assertEquals(2, specs.size)
            val (first, second) = specs
            assertEquals(first.keystoreAlias, second.keystoreAlias)
            assertEquals(KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_DECRYPT, second.purposes)
            assertEquals(first.purposes, second.purposes)
            assertEquals(2048, second.keySize)
            assertEquals(first.keySize, second.keySize)
            assertArrayEquals(arrayOf(KeyProperties.DIGEST_SHA256), second.digests)
            assertArrayEquals(first.digests, second.digests)
            assertArrayEquals(arrayOf(KeyProperties.ENCRYPTION_PADDING_RSA_OAEP), second.encryptionPaddings)
            assertArrayEquals(first.encryptionPaddings, second.encryptionPaddings)
            assertArrayEquals(arrayOf(KeyProperties.SIGNATURE_PADDING_RSA_PKCS1), second.signaturePaddings)
            assertArrayEquals(first.signaturePaddings, second.signaturePaddings)
            assertEquals(authDuration >= 0, second.isUserAuthenticationRequired)
            assertEquals(first.isUserAuthenticationRequired, second.isUserAuthenticationRequired)
            assertEquals(first.userAuthenticationType, second.userAuthenticationType)
            assertEquals(
                first.userAuthenticationValidityDurationSeconds,
                second.userAuthenticationValidityDurationSeconds
            )
            assertEquals(
                first.isInvalidatedByBiometricEnrollment,
                second.isInvalidatedByBiometricEnrollment
            )
            assertNotNull(second.attestationChallenge)
            assertArrayEquals(first.attestationChallenge, second.attestationChallenge)
        }
    }

    @Test
    fun `an RSA encryption key that fails for another reason is not tried again`() = runTest {
        val cause = ProviderException("Failed to generate key pair")
        answers = listOf({ throw cause }, { rsaKeyPair })

        val error = runCatching { keystoreManager.generateRSAEncryptionKey("e", 2048) }.exceptionOrNull()

        assertEquals("Failed to generate RSA encryption key", (error as? KeyGenerationException)?.reason)
        assertSame(cause, error?.cause)
        assertEquals(1, generations)
    }

    @Test
    fun `an RSA encryption key the TEE cannot make either fails after two attempts`() = runTest {
        val cause = ProviderException("Failed to generate key pair")
        answers = listOf({ throw StrongBoxUnavailableException() }, { throw cause }, { rsaKeyPair })

        val error = runCatching { keystoreManager.generateRSAEncryptionKey("e", 2048) }.exceptionOrNull()

        assertEquals("Failed to generate RSA encryption key", (error as? KeyGenerationException)?.reason)
        assertSame(cause, error?.cause)
        assertEquals(2, generations)
    }

    @Test
    fun `an RSA encryption key not meant for StrongBox never asks for it`() = runTest {
        for ((bits, preferStrongBox) in listOf(3072 to true, 4096 to true, 2048 to false)) {
            specs.clear()
            generations = 0
            answers = listOf({ throw StrongBoxUnavailableException() }, { rsaKeyPair })

            val error = runCatching {
                keystoreManager.generateRSAEncryptionKey("e", bits, preferStrongBox = preferStrongBox)
            }.exceptionOrNull()

            assertEquals("Failed to generate RSA encryption key", (error as? KeyGenerationException)?.reason)
            assertEquals(1, generations)
            assertEquals(listOf(bits to false), specs.map { it.keySize to it.isStrongBoxBacked })
        }
    }

    @Test
    fun `only an RSA encryption key made in StrongBox is recorded as a StrongBox key`() = runTest {
        // Below API 31 KeyInfo names no level: the record of the generation decides.
        val originalSdkInt = Build.VERSION.SDK_INT
        val keyInfo = mockk<KeyInfo>()
        @Suppress("DEPRECATION")
        every { keyInfo.isInsideSecureHardware } returns true
        keystoreManager.keyInfoReader = { _, _ -> keyInfo }
        every { keyStore.containsAlias(any()) } returns true
        every { keyStore.getKey(any(), any()) } returns rsaKeyPair.private
        answers = listOf(
            { rsaKeyPair },
            { throw StrongBoxUnavailableException() },
            { rsaKeyPair },
        )

        ReflectionHelpers.setStaticField(Build.VERSION::class.java, "SDK_INT", Build.VERSION_CODES.R)
        try {
            keystoreManager.generateRSAEncryptionKey("recorded", 2048)
            assertEquals(KeySecurityLevel.STRONGBOX, keystoreManager.generalKeySecurityLevel("recorded"))

            // The same id again, now made by the fallback: the earlier record goes.
            keystoreManager.generateRSAEncryptionKey("recorded", 2048)
            assertEquals(KeySecurityLevel.TEE, keystoreManager.generalKeySecurityLevel("recorded"))
        } finally {
            ReflectionHelpers.setStaticField(Build.VERSION::class.java, "SDK_INT", originalSdkInt)
        }
    }
}
