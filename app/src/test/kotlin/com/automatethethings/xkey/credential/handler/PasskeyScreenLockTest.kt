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
package com.automatethethings.xkey.credential.handler

import android.app.Application
import androidx.credentials.GetPublicKeyCredentialOption
import androidx.credentials.provider.CallingAppInfo
import androidx.credentials.provider.ProviderGetCredentialRequest
import com.automatethethings.xkey.audit.AuditLogger
import com.automatethethings.xkey.credential.CredentialAssertionException
import com.automatethethings.xkey.credential.UserVerificationRequiredException
import com.automatethethings.xkey.crypto.BiometricHelper
import com.automatethethings.xkey.crypto.KeystoreManager
import com.automatethethings.xkey.crypto.UserCancelledException
import com.automatethethings.xkey.crypto.UserKeyKind
import com.automatethethings.xkey.settings.BiometricSettingsData
import com.automatethethings.xkey.settings.BiometricSettingsRepository
import com.automatethethings.xkey.storage.XKeyDatabase
import com.automatethethings.xkey.storage.dao.CredentialMetadataDao
import com.automatethethings.xkey.storage.dao.KeyDao
import com.automatethethings.xkey.storage.dao.KeyPolicyDao
import com.automatethethings.xkey.storage.entity.CredentialMetadataEntity
import com.automatethethings.xkey.storage.entity.KeyEntity
import com.automatethethings.xkey.testing.releaseMocks
import io.mockk.coEvery
import io.mockk.coVerify
import io.mockk.every
import io.mockk.mockk
import io.mockk.mockkObject
import io.mockk.mockkStatic
import java.io.File
import java.security.KeyStore
import kotlinx.coroutines.test.runTest
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config

/**
 * Signing in with a passkey verifies the user with the screen lock on a phone
 * that has no strong biometric, and UV=1 is reported exactly when a check
 * succeeded. With a strong biometric the prompts are the biometric ones.
 */
@RunWith(RobolectricTestRunner::class)
@Config(application = Application::class, sdk = [36])
class PasskeyScreenLockTest {

    private lateinit var keystoreManager: KeystoreManager
    private lateinit var helper: BiometricHelper
    private lateinit var keyDao: KeyDao
    private lateinit var credentialDao: CredentialMetadataDao

    /** Whether each explicit prompt accepted the screen lock, in order. */
    private val explicitPrompts = mutableListOf<Boolean>()

    /** Whether each `sign` was asked to accept the screen lock, in order. */
    private val signPrompts = mutableListOf<Boolean>()

    /** The UP and UV flags of everything signed, by either signing path. */
    private val signedFlags = mutableListOf<Int>()

    @Before
    fun setUp() {
        mockkStatic(KeyStore::class)
        every { KeyStore.getInstance("AndroidKeyStore") } returns mockk(relaxed = true)
        keystoreManager = mockk(relaxed = true)
        every { keystoreManager.soleKind(CREDENTIAL_ID) } returns UserKeyKind.CREDENTIAL
        coEvery { keystoreManager.sign(any(), any(), any(), any(), any(), any(), any(), any()) } answers {
            signPrompts += arg<Boolean>(7)
            signedFlags += flagsOf(thirdArg())
            ByteArray(8)
        }
        coEvery { keystoreManager.signWithoutBiometric(any(), any(), any()) } answers {
            signedFlags += flagsOf(thirdArg())
            ByteArray(8)
        }
        helper = mockk(relaxed = true)
        coEvery { helper.authenticateWithoutCrypto(any(), any(), any(), any(), any()) } answers {
            explicitPrompts += arg<Boolean>(4)
        }

        credentialDao = mockk(relaxed = true)
        coEvery { credentialDao.getByCredentialId(CREDENTIAL_ID) } returns CredentialMetadataEntity(
            credentialId = CREDENTIAL_ID,
            rpId = RP_ID,
            rpName = "Example",
            userId = "dXNlcg",
            userName = "user",
            userDisplayName = "User",
            publicKeyCose = ByteArray(0),
        )
        keyDao = mockk(relaxed = true)
        val database = mockk<XKeyDatabase>(relaxed = true)
        every { database.credentialMetadataDao() } returns credentialDao
        every { database.keyDao() } returns keyDao
        // No key has a pending deletion or a policy row.
        every { database.keyPolicyDao() } returns mockk<KeyPolicyDao>(relaxed = true) {
            coEvery { deletion(any()) } returns null
            coEvery { policyRow(any()) } returns null
        }
        mockkObject(XKeyDatabase.Companion)
        every { XKeyDatabase.getInstance(any()) } returns database
        mockkObject(AuditLogger)
        every { AuditLogger.logFido2Authentication(any(), any(), any(), any(), any(), any()) } returns Unit
    }

    @After
    fun tearDown() = releaseMocks()

    @Test
    fun `an unbound passkey asks once for the screen lock when there is no strong biometric`() = runTest {
        phone(biometric = false, screenLock = true)
        key(bound = false)
        for (userVerification in listOf("required", "preferred")) {
            clearRecords()

            assertion(userVerification)

            assertEquals(userVerification, listOf(true), explicitPrompts)
            assertEquals(userVerification, listOf(true), signPrompts)
            assertEquals(userVerification, listOf(UP or UV), signedFlags)
        }
    }

    @Test
    fun `a bound passkey signs with the screen lock accepted when there is no strong biometric`() = runTest {
        phone(biometric = false, screenLock = true)

        key(bound = true, authDurationSeconds = 0)
        assertion("required")
        // Its own signing prompt is the one check.
        assertEquals(emptyList<Boolean>(), explicitPrompts)
        assertEquals(listOf(true), signPrompts)
        assertEquals(listOf(UP or UV), signedFlags)

        clearRecords()
        key(bound = true, authDurationSeconds = 5)
        assertion("preferred")
        assertEquals(listOf(true), explicitPrompts)
        assertEquals(listOf(true), signPrompts)
        assertEquals(listOf(UP or UV), signedFlags)
    }

    @Test
    fun `an unbound passkey asks for the biometric only when a strong one is available`() = runTest {
        key(bound = false)
        for (screenLock in listOf(true, false)) {
            phone(biometric = true, screenLock = screenLock)
            for (userVerification in listOf("required", "preferred")) {
                clearRecords()

                assertion(userVerification)

                assertEquals(listOf(false), explicitPrompts)
                assertEquals(listOf(false), signPrompts)
                assertEquals(listOf(UP or UV), signedFlags)
            }
        }
    }

    @Test
    fun `a bound passkey does not ask sign for the screen lock when a strong biometric is available`() = runTest {
        phone(biometric = true, screenLock = true)
        for (duration in listOf(0, 5)) {
            clearRecords()
            key(bound = true, authDurationSeconds = duration)

            assertion("required")

            assertEquals("duration $duration", listOf(false), signPrompts)
            assertEquals("duration $duration", listOf(UP or UV), signedFlags)
        }
    }

    @Test
    fun `discouraged signs an unbound passkey without a prompt and without UV`() = runTest {
        key(bound = false)
        for (biometric in listOf(true, false)) {
            clearRecords()
            phone(biometric = biometric, screenLock = true)

            assertion("discouraged")

            assertEquals(emptyList<Boolean>(), explicitPrompts)
            assertEquals(emptyList<Boolean>(), signPrompts)
            assertEquals(listOf(UP), signedFlags)
        }
    }

    @Test
    fun `with neither biometric nor screen lock required is refused and preferred reports no UV`() = runTest {
        phone(biometric = false, screenLock = false)
        key(bound = false)

        val refusal = runCatching { assertion("required") }.exceptionOrNull()
        assertTrue("$refusal", refusal is UserVerificationRequiredException)
        assertNothingSigned()

        assertion("preferred")
        assertEquals(emptyList<Boolean>(), explicitPrompts)
        assertEquals(emptyList<Boolean>(), signPrompts)
        assertEquals(listOf(UP), signedFlags)
    }

    @Test
    fun `a refused explicit prompt signs nothing and leaves the counter`() = runTest {
        coEvery { helper.authenticateWithoutCrypto(any(), any(), any(), any(), any()) } throws UserCancelledException()
        for (biometric in listOf(true, false)) {
            phone(biometric = biometric, screenLock = true)
            for (bound in listOf(true, false)) {
                key(bound = bound, authDurationSeconds = 5)

                val refusal = runCatching { assertion("preferred") }.exceptionOrNull()

                assertTrue("$refusal", refusal is CredentialAssertionException)
                assertNothingSigned()
            }
        }
    }

    @Test
    fun `a refused signing prompt gives no response`() = runTest {
        phone(biometric = false, screenLock = true)
        key(bound = true, authDurationSeconds = 0)
        coEvery { keystoreManager.sign(any(), any(), any(), any(), any(), any(), any(), any()) } throws
            UserCancelledException()

        val refusal = runCatching { assertion("required") }.exceptionOrNull()

        assertTrue("$refusal", refusal is CredentialAssertionException)
        coVerify(exactly = 0) { keystoreManager.signWithoutBiometric(any(), any(), any()) }
        assertEquals(emptyList<Int>(), signedFlags)
    }

    @Test
    fun `only the passkey sign-in asks sign to accept the screen lock`() {
        val root = listOf(File("src/main"), File("app/src/main")).first { it.isDirectory }
        val asking = root.walkTopDown()
            .filter { it.isFile && it.extension in setOf("kt", "java") }
            .filter { file -> signCalls(file.readText()).any { "allowDeviceCredential" in it } }
            .map { it.name }
            .toList()

        assertEquals(listOf("GetCredentialHandler.kt"), asking)
    }

    /** The argument list of each call of a function named `sign` or `signWithPrompt` outside KeystoreManager's own. */
    private fun signCalls(text: String): List<String> =
        Regex("""(?<!fun )\bsign\(""").findAll(text).map { call ->
            var depth = 1
            text.substring(call.range.last + 1).takeWhile { c ->
                if (c == '(') depth++ else if (c == ')') depth--
                depth > 0
            }
        }.toList()

    private fun assertNothingSigned() {
        assertEquals(emptyList<Int>(), signedFlags)
        coVerify(exactly = 0) { keystoreManager.sign(any(), any(), any(), any(), any(), any(), any(), any()) }
        coVerify(exactly = 0) { keystoreManager.signWithoutBiometric(any(), any(), any()) }
        coVerify(exactly = 0) { credentialDao.updateSignCount(any(), any(), any()) }
        coVerify(exactly = 0) { keyDao.updateSignCount(any(), any(), any()) }
    }

    private fun flagsOf(signedData: ByteArray): Int = signedData[32].toInt() and (UP or UV)

    private fun clearRecords() {
        explicitPrompts.clear()
        signPrompts.clear()
        signedFlags.clear()
    }

    private fun phone(biometric: Boolean, screenLock: Boolean) {
        every { helper.isBiometricAvailable() } returns biometric
        every { helper.isScreenLockAvailable() } returns screenLock
    }

    private fun key(bound: Boolean, authDurationSeconds: Int = 0) {
        val key = mockk<KeyEntity>(relaxed = true) {
            every { biometricRequired } returns bound
            every { this@mockk.authDurationSeconds } returns authDurationSeconds
        }
        coEvery { keyDao.getByKeyId(any()) } returns key
    }

    private suspend fun assertion(userVerification: String): String {
        val json = JSONObject()
            .put("rpId", RP_ID)
            .put("challenge", "Y2hhbGxlbmdl")
            .put("userVerification", userVerification)
            .toString()
        val option = GetPublicKeyCredentialOption(json, clientDataHash = ByteArray(32) { 7 })
        val browser = mockk<CallingAppInfo>(relaxed = true) {
            every { isOriginPopulated() } returns true
            every { getOrigin(any()) } returns "https://$RP_ID"
        }
        val request = mockk<ProviderGetCredentialRequest>(relaxed = true) {
            every { credentialOptions } returns listOf(option)
            every { callingAppInfo } returns browser
        }
        val settings = mockk<BiometricSettingsRepository> {
            coEvery { getSettings() } returns BiometricSettingsData()
        }
        val handler = GetCredentialHandler(RuntimeEnvironment.getApplication(), helper, keystoreManager, settings)
        return handler.handleGetCredential(request, CREDENTIAL_ID)
    }

    private companion object {
        const val CREDENTIAL_ID = "Y3JlZGVudGlhbA"
        const val RP_ID = "example.com"
        const val UP = 0x01
        const val UV = 0x04
    }
}
