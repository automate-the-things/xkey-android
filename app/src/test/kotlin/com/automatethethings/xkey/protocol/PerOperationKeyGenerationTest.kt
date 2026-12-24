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
package com.automatethethings.xkey.protocol

import android.app.KeyguardManager
import android.app.NotificationManager
import android.content.Context
import android.os.Looper
import android.util.Log
import androidx.biometric.BiometricManager
import com.automatethethings.xkey.crypto.KeystoreManager
import com.automatethethings.xkey.crypto.UserKeyKind
import com.automatethethings.xkey.settings.BiometricAuthMode
import com.automatethethings.xkey.settings.BiometricSettingsData
import com.automatethethings.xkey.settings.DeviceLookup
import com.automatethethings.xkey.settings.PairedDeviceData
import com.automatethethings.xkey.settings.PairedDeviceRepository
import com.automatethethings.xkey.storage.KeyPolicyStore
import com.automatethethings.xkey.storage.XKeyDatabase
import com.automatethethings.xkey.storage.dao.KeyDao
import com.automatethethings.xkey.storage.dao.KeyPolicyDao
import com.automatethethings.xkey.storage.entity.KeyEntity
import io.mockk.coEvery
import io.mockk.coVerify
import io.mockk.every
import io.mockk.mockk
import io.mockk.mockkObject
import io.mockk.mockkStatic
import com.automatethethings.xkey.testing.releaseMocks
import java.security.KeyStore
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.UnconfinedTestDispatcher
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.test.setMain
import kotlinx.coroutines.withContext
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

/**
 * The app's prompt binds only a Signature, so an AES key or an RSA encryption
 * key bound to each use could never be used.
 * `local.generateKey` refuses such a key before any prompt, key or row; a
 * time-window setting still generates it, and EC keys are never refused.
 */
@OptIn(ExperimentalCoroutinesApi::class)
class PerOperationKeyGenerationTest {

    @get:Rule
    val tmp = TemporaryFolder()

    private lateinit var handler: RequestHandler
    private lateinit var keystore: KeystoreManager
    private lateinit var policies: KeyPolicyDao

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
        Dispatchers.setMain(UnconfinedTestDispatcher())

        val keyDao = mockk<KeyDao>(relaxed = true)
        coEvery { keyDao.getByKeyId(any()) } returns null
        policies = mockk(relaxed = true)
        coEvery { policies.deletion(any()) } returns null
        coEvery { policies.policyRow(any()) } returns null
        coEvery { policies.insertKey(any()) } returns 1L
        val database = mockk<XKeyDatabase>(relaxed = true)
        every { database.keyDao() } returns keyDao
        every { database.keyPolicyDao() } returns policies
        mockkObject(XKeyDatabase.Companion)
        every { XKeyDatabase.getInstance(any()) } returns database
        mockkObject(KeyPolicyStore.Companion)
        every { KeyPolicyStore.of(any(), any(), any()) } answers {
            KeyPolicyStore(
                policies,
                object : KeyPolicyStore.Transactor {
                    override suspend fun <T> run(block: suspend () -> T): T = block()
                },
                keys = KeyPolicyStore.KeyResolver { id, kind -> secondArg<KeystoreManager>().resolveKey(id, kind) }
            )
        }
        mockkStatic(KeyStore::class)
        every { KeyStore.getInstance("AndroidKeyStore") } returns mockk(relaxed = true)

        keystore = mockk(relaxed = true)
        every { keystore.exportKind(any()) } returns UserKeyKind.GENERAL
        every { keystore.rowKeyKind(any(), any(), any(), any()) } returns UserKeyKind.GENERAL
        every { keystore.userKeyIdInUse(any()) } returns false
        coEvery { keystore.generateKeyForAlgorithm(any(), any(), any(), any(), any()) } returns ByteArray(91) { 1 }

        val context = mockk<Context>(relaxed = true)
        every { context.filesDir } returns tmp.root
        every { context.applicationContext } returns context
        every { context.getSystemService(Context.KEYGUARD_SERVICE) } returns mockk<KeyguardManager>(relaxed = true)
        every { context.getSystemService(NotificationManager::class.java) } returns
            mockk<NotificationManager>(relaxed = true)
        mockkStatic(BiometricManager::class)
        every { BiometricManager.from(any()) } returns mockk(relaxed = true)
        val pairedDevices = mockk<PairedDeviceRepository>()
        every { pairedDevices.lookupDevice(any()) } returns DeviceLookup.Paired(device())

        handler = RequestHandler(
            context = context,
            keystoreManager = keystore,
            biometricLauncher = mockk(relaxed = true),
            sessionAuthManager = null,
            pairedDeviceRepository = pairedDevices,
            pinManager = mockk(relaxed = true)
        )
        handler.setConnectedDevicePublicKeyHex(PEER)
    }

    @After
    fun tearDown() {
        Dispatchers.resetMain()
        releaseMocks()
    }

    @Test
    fun `an AES key bound to each use is refused before any prompt, key or row`() = runTest {
        val response = generate("""{"keyId":"aes","algorithm":${CoseAlgorithms.A256GCM},"keyType":"secret"}""")

        assertError(ErrorCodes.INVALID_PARAMS, response)
        coVerify(exactly = 0) { keystore.generateSymmetricKey(any(), any(), any()) }
        coVerify(exactly = 0) { policies.insertKey(any()) }
    }

    @Test
    fun `an AES key bound to each use is refused with no verification asked`() = runTest {
        val response = generate(
            """{"keyId":"aes","algorithm":${CoseAlgorithms.A256GCM},"keyType":"secret","requireUserVerification":false}"""
        )

        assertError(ErrorCodes.INVALID_PARAMS, response)
        coVerify(exactly = 0) { keystore.generateSymmetricKey(any(), any(), any()) }
    }

    @Test
    fun `an RSA encryption key bound to each use is refused before any key`() = runTest {
        val response = generate("""{"keyId":"rsa","algorithm":${CoseAlgorithms.RS256},"keyType":"encryption"}""")

        assertError(ErrorCodes.INVALID_PARAMS, response)
        coVerify(exactly = 0) { keystore.generateKeyForAlgorithm(any(), any(), any(), any(), any()) }
    }

    @Test
    fun `an AES key with a time window is generated`() = runTest {
        handler.updateSettings(BiometricSettingsData(authMode = BiometricAuthMode.TIME_WINDOW))

        val response = generate("""{"keyId":"aes","algorithm":${CoseAlgorithms.A256GCM},"keyType":"secret"}""")

        assertFalse(response.toString(), response.has("error"))
        coVerify(exactly = 1) { keystore.generateSymmetricKey("aes", 256, match { it > 0 }) }
    }

    @Test
    fun `an EC key bound to each use is never refused`() = runTest {
        val response = generate("""{"keyId":"ec","algorithm":${CoseAlgorithms.ES256},"keyType":"encryption"}""")

        assertFalse(response.toString(), response.has("error"))
        coVerify(exactly = 1) { keystore.generateKeyForAlgorithm("ec", any(), 0, any(), any()) }
    }

    @Test
    fun `an RSA signing key bound to each use is generated`() = runTest {
        val response = generate("""{"keyId":"rsa","algorithm":${CoseAlgorithms.RS256},"keyType":"signing"}""")

        assertFalse(response.toString(), response.has("error"))
        coVerify(exactly = 1) { keystore.generateKeyForAlgorithm("rsa", any(), 0, any(), any()) }
    }

    private fun assertError(code: Int, response: JSONObject) {
        val error = response.optJSONObject("error")
        assertEquals(response.toString(), code, error?.getInt("code"))
    }

    private fun device(): PairedDeviceData = mockk(relaxed = true) {
        every { deviceName } returns "Desktop"
        every { requireAttestationForKeyUse } returns false
    }

    private suspend fun generate(params: String): JSONObject =
        withContext(RequestHandler.servedConnection(binding, PEER, "test:connection")) {
            val request = """{"id":1,"method":"${MethodNames.LOCAL_GENERATE_KEY}","params":$params}"""
            JSONObject(String(handler.handleRawRequest(request.toByteArray(Charsets.UTF_8)), Charsets.UTF_8))
        }

    private companion object {
        const val PEER = "aa01"
        val binding = SessionBindingProvider {
            SessionBinding(ByteArray(32) { 3 }, ByteArray(32) { 4 }, ByteArray(0))
        }
    }
}
