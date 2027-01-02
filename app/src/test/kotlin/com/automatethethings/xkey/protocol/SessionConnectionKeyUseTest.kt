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
import com.automatethethings.xkey.auth.SessionAuthManager
import com.automatethethings.xkey.crypto.BiometricRequiredException
import com.automatethethings.xkey.crypto.DecryptResult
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
import kotlinx.coroutines.test.UnconfinedTestDispatcher
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.test.setMain
import kotlinx.coroutines.withContext
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

/**
 * In the mode PER_SESSION each connection is approved on its own. The Keystore
 * window of a hardware key belongs to the phone, not to a connection, so the
 * first use of such a key on a connection with no approval prompts even while
 * the Keystore would allow it.
 */
@OptIn(ExperimentalCoroutinesApi::class)
class SessionConnectionKeyUseTest {

    @get:Rule
    val tmp = TemporaryFolder()

    private lateinit var keystore: KeystoreManager
    private lateinit var tables: FakeKeyPolicyTables
    private lateinit var launcher: BiometricActivityLauncher
    private lateinit var handler: RequestHandler
    private var now = 1_000L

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
        every { keystore.publicKeyDERAt(any(), any()) } returns null
        coEvery { keystore.generateKeyForAlgorithm(any(), any(), any(), any(), any()) } returns ByteArray(294) { 1 }
        // The windows of the keys are open: the Keystore allows every use.
        coEvery { keystore.computeHMACWithAlgorithm(any(), any()) } returns HmacResult(MAC, "HMAC-SHA256")
        coEvery { keystore.rsaDecryptWithAlgorithm(any(), any()) } answers {
            DecryptResult(ByteArray(16) { 2 }, "RSA-OAEP-256")
        }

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
            sessionAuthManager = SessionAuthManager(clock = { now }),
            pairedDeviceRepository = pairedDevices,
            pinManager = mockk(relaxed = true)
        ).withNoEnterprisePolicy().also { it.setConnectedDevicePublicKeyHex(PEER) }
        handler.updateSettings(SESSION)
    }

    @After
    fun tearDown() {
        Dispatchers.resetMain()
        releaseMocks()
    }

    @Test
    fun `an HMAC key prompts once on each connection while the Keystore allows the use`() = runTest {
        made(generateHmac())
        assertPromptsOncePerConnection { connection -> hmac(connection) }
        coVerify(exactly = 4) { keystore.computeHMACWithAlgorithm(KEY, any()) }
    }

    @Test
    fun `a decryption prompts once on each connection while the Keystore allows the use`() = runTest {
        made(generateRsa())
        assertPromptsOncePerConnection { connection -> decrypt(connection) }
        coVerify(exactly = 4) { keystore.rsaDecryptWithAlgorithm(KEY, any()) }
    }

    @Test
    fun `an approval that ran out prompts again`() = runTest {
        made(generateHmac())
        hmac("test:a")
        now += 89_999
        hmac("test:a")
        assertPrompts(1)

        now += 1
        hmac("test:a")
        assertPrompts(2)
    }

    @Test
    fun `a refused prompt releases nothing and approves nothing`() = runTest {
        made(generateHmac())
        coEvery { launcher.requestAuthentication(any(), any(), any(), any(), any()) } throws UserCancelledException()

        assertTrue(hmac("test:a").has("error"))
        coVerify(exactly = 0) { keystore.computeHMACWithAlgorithm(any(), any()) }

        coEvery { launcher.requestAuthentication(any(), any(), any(), any(), any()) } returns Unit
        assertFalse(hmac("test:a").has("error"))
        assertPrompts(2)
    }

    @Test
    fun `a key bound to each use stays refused with no prompt`() = runTest {
        made(generateHmac())
        every { keystore.isPerOperationKey(any()) } returns true
        coEvery { keystore.computeHMACWithAlgorithm(KEY, any()) } throws BiometricRequiredException()

        assertTrue(hmac("test:a").has("error"))
        assertPrompts(0)
    }

    @Test
    fun `a key with no use window, another mode or no verification asks for nothing`() = runTest {
        handler.updateSettings(SESSION.copy(uvPolicy = UserVerificationPolicy.DISABLED))
        made(generateHmac())
        assertFalse(hmac("test:a").has("error"))

        handler.updateSettings(SESSION)
        assertFalse(hmac("test:a").has("error"))
        assertPrompts(0)

        handler.updateSettings(SESSION)
        made(generateHmac("windowed"))
        handler.updateSettings(BiometricSettingsData(authMode = BiometricAuthMode.TIME_WINDOW))
        assertFalse(hmac("test:a", "windowed").has("error"))
        handler.updateSettings(SESSION.copy(uvPolicy = UserVerificationPolicy.DISABLED))
        assertFalse(hmac("test:a", "windowed").has("error"))
        assertPrompts(0)
    }

    /** [use] prompts for its first run on each of two connections and for no later one. */
    private suspend fun assertPromptsOncePerConnection(use: suspend (connection: String) -> JSONObject) {
        for ((prompts, connection) in listOf(1 to "test:a", 2 to "test:b", 2 to "test:b", 2 to "test:a")) {
            val answer = use(connection)
            assertFalse(answer.toString(), answer.has("error"))
            assertPrompts(prompts)
        }
    }

    private fun assertPrompts(count: Int) =
        coVerify(exactly = count) { launcher.requestAuthentication(any(), any(), any(), any(), any()) }

    private fun made(answer: JSONObject) = assertFalse("the key was made: $answer", answer.has("error"))

    private suspend fun generateHmac(id: String = KEY): JSONObject = call(
        MethodNames.LOCAL_GENERATE_KEY, "test:owner",
        JSONObject().put("keyId", id).put("algorithm", "HMAC-SHA256").put("requireUserVerification", false)
    )

    private suspend fun generateRsa(): JSONObject = call(
        MethodNames.LOCAL_GENERATE_KEY, "test:owner",
        JSONObject().put("keyId", KEY).put("algorithm", CoseAlgorithms.RS256).put("keyType", "encryption")
            .put("requireUserVerification", false)
    )

    private suspend fun hmac(connection: String, id: String = KEY): JSONObject = call(
        MethodNames.LOCAL_HMAC, connection,
        JSONObject().put("keyId", id).put("data", Base64.getEncoder().encodeToString(ByteArray(8) { 5 }))
    )

    private suspend fun decrypt(connection: String): JSONObject = call(
        MethodNames.LOCAL_DECRYPT, connection,
        JSONObject().put("keyId", KEY).put("ciphertext", Base64.getEncoder().encodeToString(ByteArray(256) { 6 }))
    )

    private suspend fun call(method: String, connection: String, params: JSONObject): JSONObject {
        val request = """{"jsonrpc":"2.0","id":1,"method":"$method","params":$params}"""
        return withContext(RequestHandler.servedConnection(binding, PEER, connection)) {
            JSONObject(String(handler.handleRawRequest(request.toByteArray(Charsets.UTF_8)), Charsets.UTF_8))
        }
    }

    private companion object {
        const val KEY = "hw-key-use"
        const val PEER = "aa01"
        val SESSION = BiometricSettingsData(authMode = BiometricAuthMode.PER_SESSION, sessionLimitSeconds = 90)
        val MAC = ByteArray(32) { 9 }
        val binding = SessionBindingProvider {
            SessionBinding(ByteArray(32) { 3 }, ByteArray(32) { 4 }, ByteArray(0))
        }
    }
}
