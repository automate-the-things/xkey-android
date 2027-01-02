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

package com.automatethethings.xkey.protocol

import android.app.KeyguardManager
import android.app.NotificationManager
import android.content.Context
import android.os.Looper
import android.util.Log
import com.automatethethings.xkey.auth.BiometricActivityLauncher
import com.automatethethings.xkey.crypto.BiometricRequiredException
import com.automatethethings.xkey.crypto.HmacResult
import com.automatethethings.xkey.crypto.KeystoreManager
import com.automatethethings.xkey.crypto.SoftwareKeyStore
import com.automatethethings.xkey.crypto.UserCancelledException
import com.automatethethings.xkey.crypto.UserKeyKind
import com.automatethethings.xkey.enterprise.withNoEnterprisePolicy
import com.automatethethings.xkey.settings.BiometricAuthMode
import com.automatethethings.xkey.settings.BiometricSettingsData
import com.automatethethings.xkey.settings.DeviceLookup
import com.automatethethings.xkey.settings.PairedDeviceData
import com.automatethethings.xkey.settings.PairedDeviceRepository
import com.automatethethings.xkey.settings.UserVerificationPolicy
import com.automatethethings.xkey.storage.FakeKeyPolicyTables
import com.automatethethings.xkey.storage.KeyPolicyStore
import com.automatethethings.xkey.storage.XKeyDatabase
import io.mockk.coEvery
import io.mockk.coVerify
import io.mockk.every
import io.mockk.mockk
import io.mockk.mockkConstructor
import io.mockk.mockkObject
import io.mockk.mockkStatic
import com.automatethethings.xkey.testing.releaseMocks
import java.security.KeyStore
import java.util.Base64
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.test.UnconfinedTestDispatcher
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.setMain
import kotlinx.coroutines.withContext
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

/**
 * An HMAC key made under settings that require user verification is bound
 * to user authentication. local.hmac must be able to use it: a key whose
 * time window has lapsed gets one prompt and the MAC is computed after it;
 * a refused prompt returns no MAC. A key bound to each use could never be
 * used (the prompt binds no Mac), so it is refused at creation and, if one
 * exists, refused with no prompt.
 */
@OptIn(ExperimentalCoroutinesApi::class)
class HmacKeyUseTest {

    @get:Rule
    val tmp = TemporaryFolder()

    private lateinit var keystore: KeystoreManager
    private lateinit var tables: FakeKeyPolicyTables
    private lateinit var launcher: BiometricActivityLauncher
    private lateinit var handler: RequestHandler

    @Before
    fun setUp() {
        mockkStatic(Log::class)
        every { Log.v(any(), any<String>()) } returns 0
        every { Log.d(any(), any<String>()) } returns 0
        every { Log.i(any(), any<String>()) } returns 0
        every { Log.w(any(), any<String>()) } returns 0
        every { Log.e(any(), any<String>()) } returns 0
        every { Log.w(any(), any<String>(), any()) } returns 0
        every { Log.e(any(), any<String>(), any()) } returns 0
        mockkStatic(Looper::class)
        every { Looper.getMainLooper() } returns mockk(relaxed = true)
        // The handler reads the key's row from the same tables the store writes.
        tables = FakeKeyPolicyTables()
        mockkObject(XKeyDatabase.Companion)
        every { XKeyDatabase.getInstance(any()) } returns mockk(relaxed = true) {
            every { keyDao() } returns mockk(relaxed = true) {
                coEvery { getByKeyId(any()) } answers { tables.key(firstArg()) }
            }
        }
        Dispatchers.setMain(UnconfinedTestDispatcher())

        // SoftwareKeyStore's default cipher opens AndroidKeyStore on construction.
        mockkStatic(KeyStore::class)
        every { KeyStore.getInstance("AndroidKeyStore") } returns mockk(relaxed = true)
        mockkConstructor(SoftwareKeyStore::class)
        every { anyConstructed<SoftwareKeyStore>().contains(any()) } returns false

        val context = mockk<Context>(relaxed = true)
        every { context.filesDir } returns tmp.root
        every { context.applicationContext } returns context
        every { context.getSystemService(Context.KEYGUARD_SERVICE) } returns mockk<KeyguardManager>(relaxed = true)
        every { context.getSystemService(NotificationManager::class.java) } returns mockk<NotificationManager>(relaxed = true)

        keystore = mockk(relaxed = true)
        every { keystore.soleKind(any()) } returns UserKeyKind.GENERAL
        every { keystore.exportKind(any()) } returns UserKeyKind.GENERAL
        every { keystore.rowKeyKind(any(), any(), any(), any()) } returns UserKeyKind.GENERAL
        every { keystore.userKeyIdInUse(any()) } returns false
        every { keystore.generalKeyExists(any()) } returns false
        every { keystore.isPerOperationKey(any()) } returns false
        // An HMAC key has no public key.
        every { keystore.publicKeyDERAt(any(), any()) } returns null

        mockkObject(KeyPolicyStore.Companion)
        every { KeyPolicyStore.of(any(), any(), any()) } returns
            tables.store(KeyPolicyStore.KeyResolver { id, kind -> keystore.resolveKey(id, kind) })

        val pairedDevices = mockk<PairedDeviceRepository>(relaxed = true)
        every { pairedDevices.lookupDevice(any()) } returns DeviceLookup.Paired(
            mockk<PairedDeviceData>(relaxed = true) {
                every { deviceName } returns "Desktop"
                every { requireAttestationForKeyUse } returns false
            }
        )
        launcher = mockk(relaxed = true)
        handler = RequestHandler(
            context = context,
            keystoreManager = keystore,
            biometricLauncher = launcher,
            sessionAuthManager = null,
            pairedDeviceRepository = pairedDevices,
            pinManager = mockk(relaxed = true)
        ).withNoEnterprisePolicy().also { it.setConnectedDevicePublicKeyHex(PEER) }
    }

    @After
    fun tearDown() {
        Dispatchers.resetMain()
        releaseMocks()
    }

    @Test(timeout = 60_000)
    fun `an auth-bound HMAC key computes its MAC after the prompt`() = runBlocking(Dispatchers.Default) {
        createTimeWindowKey()
        // The key's window has lapsed: the Keystore refuses until the user authenticates.
        coEvery { keystore.computeHMACWithAlgorithm(KEY, any()) } throws
            BiometricRequiredException() andThen HmacResult(MAC, "HMAC-SHA256")

        val answer = hmac()

        assertFalse("the MAC was refused: $answer", answer.has("error"))
        assertArrayEquals(MAC, Base64.getDecoder().decode(answer.getJSONObject("result").getString("mac")))
        coVerify(exactly = 1) { launcher.requestAuthentication(any(), any(), any(), any(), any()) }
        coVerify(exactly = 2) { keystore.computeHMACWithAlgorithm(KEY, any()) }
    }

    @Test(timeout = 60_000)
    fun `a refused prompt returns no MAC`() = runBlocking(Dispatchers.Default) {
        createTimeWindowKey()
        coEvery { keystore.computeHMACWithAlgorithm(KEY, any()) } throws
            BiometricRequiredException() andThen HmacResult(MAC, "HMAC-SHA256")
        coEvery { launcher.requestAuthentication(any(), any(), any(), any(), any()) } throws UserCancelledException()

        val answer = hmac()

        assertTrue("a MAC was returned after a refused prompt: $answer", answer.has("error"))
        assertFalse(answer.has("result"))
        coVerify(exactly = 1) { launcher.requestAuthentication(any(), any(), any(), any(), any()) }
        coVerify(exactly = 1) { keystore.computeHMACWithAlgorithm(KEY, any()) }
    }

    @Test(timeout = 60_000)
    fun `an HMAC key that needs authentication for each use is refused at creation`() = runBlocking(Dispatchers.Default) {
        handler.updateSettings(
            BiometricSettingsData(uvPolicy = UserVerificationPolicy.REQUIRED, authMode = BiometricAuthMode.PER_OPERATION)
        )
        val answer = generate()

        assertEquals(ErrorCodes.INVALID_PARAMS, answer.optJSONObject("error")?.optInt("code"))
        coVerify(exactly = 0) { keystore.generateHMACKey(any(), any(), any()) }
        assertEquals("a row was written for a refused key", null, tables.key(KEY))
    }

    @Test(timeout = 60_000)
    fun `an existing HMAC key bound to each use is refused with no prompt`() = runBlocking(Dispatchers.Default) {
        createTimeWindowKey()
        every { keystore.isPerOperationKey(any()) } returns true
        coEvery { keystore.computeHMACWithAlgorithm(KEY, any()) } throws BiometricRequiredException()

        val answer = hmac()

        assertTrue("a per-operation HMAC key computed a MAC: $answer", answer.has("error"))
        coVerify(exactly = 0) { launcher.requestAuthentication(any(), any(), any(), any(), any()) }
    }

    private suspend fun createTimeWindowKey() {
        handler.updateSettings(
            BiometricSettingsData(uvPolicy = UserVerificationPolicy.REQUIRED, authMode = BiometricAuthMode.TIME_WINDOW)
        )
        val answer = generate()
        assertFalse("the HMAC key was made: $answer", answer.has("error"))
    }

    private suspend fun generate(): JSONObject = call(
        MethodNames.LOCAL_GENERATE_KEY,
        JSONObject().put("keyId", KEY).put("algorithm", "HMAC-SHA256").put("requireUserVerification", false)
    )

    private suspend fun hmac(): JSONObject = call(
        MethodNames.LOCAL_HMAC,
        JSONObject().put("keyId", KEY).put("data", Base64.getEncoder().encodeToString(ByteArray(8) { 5 }))
    )

    private suspend fun call(method: String, params: JSONObject): JSONObject {
        val request = """{"jsonrpc":"2.0","id":1,"method":"$method","params":$params}"""
        return withContext(RequestHandler.servedConnection(binding, PEER, "test:connection")) {
            JSONObject(String(handler.handleRawRequest(request.toByteArray(Charsets.UTF_8)), Charsets.UTF_8))
        }
    }

    private companion object {
        const val KEY = "hw-hmac-use"
        const val PEER = "aa01"
        val MAC = ByteArray(32) { 9 }
        val binding = SessionBindingProvider {
            SessionBinding(ByteArray(32) { 3 }, ByteArray(32) { 4 }, ByteArray(0))
        }
    }
}
