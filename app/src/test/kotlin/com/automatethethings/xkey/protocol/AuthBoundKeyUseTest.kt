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
import com.automatethethings.xkey.audit.AuditLogDao
import com.automatethethings.xkey.audit.AuditLogger
import com.automatethethings.xkey.auth.BiometricActivityLauncher
import com.automatethethings.xkey.crypto.BiometricRequiredException
import com.automatethethings.xkey.crypto.DecryptResult
import com.automatethethings.xkey.crypto.KeystoreCapabilities
import com.automatethethings.xkey.crypto.KeystoreManager
import com.automatethethings.xkey.crypto.SoftwareKeyStore
import com.automatethethings.xkey.crypto.UserCancelledException
import com.automatethethings.xkey.crypto.UserKeyKind
import com.automatethethings.xkey.settings.DeviceLookup
import com.automatethethings.xkey.settings.PairedDeviceData
import com.automatethethings.xkey.settings.PairedDeviceRepository
import com.automatethethings.xkey.storage.XKeyDatabase
import com.automatethethings.xkey.storage.dao.KeyDao
import com.automatethethings.xkey.storage.entity.KeyEntity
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
import java.util.concurrent.atomic.AtomicReference
import kotlinx.coroutines.CoroutineScope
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
 * A key that needs fresh user authentication refuses its first silent use
 * with [BiometricRequiredException]. A time-window key then gets one prompt
 * and runs again; a key bound to each use gets a typed refusal and no prompt;
 * a key replaced while the prompt waits is refused; a cancelled prompt ends
 * the request with no second use.
 */
@OptIn(ExperimentalCoroutinesApi::class)
class AuthBoundKeyUseTest {

    @get:Rule
    val tmp = TemporaryFolder()

    private lateinit var handler: RequestHandler
    private lateinit var keystore: KeystoreManager
    private lateinit var launcher: BiometricActivityLauncher

    private val peerKey = Base64.getEncoder().encodeToString(ByteArray(91) { (it + 7).toByte() })
    private val payload = Base64.getEncoder().encodeToString("payload".toByteArray())
    private val sealed = Base64.getEncoder().encodeToString(ByteArray(64) { 0x33 })
    private val sharedSecret = ByteArray(32) { 0x22 }
    private val selectedDer = ByteArray(91) { 0x41 }
    private val replacementDer = ByteArray(91) { 0x42 }

    /** True once the prompt succeeded; the key refuses silent use until then. */
    private var authenticated = false
    private var prompts = 0

    @Suppress("UNCHECKED_CAST")
    private fun <T> holder(name: String): AtomicReference<T?> =
        AuditLogger::class.java.getDeclaredField(name)
            .apply { isAccessible = true }
            .get(AuditLogger) as AtomicReference<T?>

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

        val keyDao = mockk<KeyDao>(relaxed = true)
        coEvery { keyDao.getByKeyId(any()) } returns null
        for (id in listOf(EC_TIME_WINDOW, EC_PER_OPERATION)) {
            coEvery { keyDao.getByKeyId(id) } returns
                KeyEntity(keyId = id, keyType = "signing", algorithm = "ES256", label = id, keySizeBits = 256, source = "local")
        }
        coEvery { keyDao.getByKeyId(AES_TIME_WINDOW) } returns
            KeyEntity(keyId = AES_TIME_WINDOW, keyType = "secret", algorithm = "AES-256", label = "aes", keySizeBits = 256, source = "local")
        coEvery { keyDao.getByKeyId(RSA_TIME_WINDOW) } returns
            KeyEntity(keyId = RSA_TIME_WINDOW, keyType = "encryption", algorithm = "RS256", label = "rsa", keySizeBits = 2048, source = "local")
        val database = mockk<XKeyDatabase>(relaxed = true)
        every { database.keyDao() } returns keyDao
        every { database.keyPolicyDao() } returns mockk<com.automatethethings.xkey.storage.dao.KeyPolicyDao>(relaxed = true) {
            coEvery { deletion(any()) } returns null
            coEvery { policyRow(any()) } returns null
        }
        mockkObject(XKeyDatabase.Companion)
        every { XKeyDatabase.getInstance(any()) } returns database

        mockkObject(KeystoreCapabilities)
        every { KeystoreCapabilities.supportsEcdh(any()) } returns true

        Dispatchers.setMain(UnconfinedTestDispatcher())

        holder<AuditLogDao>("daoRef").set(mockk(relaxed = true))
        holder<CoroutineScope>("scopeRef").set(CoroutineScope(Dispatchers.Unconfined))

        mockkStatic(KeyStore::class)
        every { KeyStore.getInstance("AndroidKeyStore") } returns mockk(relaxed = true)
        mockkConstructor(SoftwareKeyStore::class)
        every { anyConstructed<SoftwareKeyStore>().get(any()) } returns null

        val context = mockk<Context>(relaxed = true)
        every { context.filesDir } returns tmp.root
        every { context.applicationContext } returns context
        every { context.getSystemService(Context.KEYGUARD_SERVICE) } returns
            mockk<KeyguardManager>(relaxed = true)
        every { context.getSystemService(NotificationManager::class.java) } returns
            mockk<NotificationManager>(relaxed = true)

        val pairedDevices = mockk<PairedDeviceRepository>()
        every { pairedDevices.lookupDevice(any()) } returns DeviceLookup.NotPaired
        every { pairedDevices.lookupDevice(PEER) } returns DeviceLookup.Paired(device("Desktop"))

        authenticated = false
        prompts = 0
        keystore = mockk(relaxed = true)
        every { keystore.exportKind(any()) } returns UserKeyKind.GENERAL
        every { keystore.rowKeyKind(any(), any(), any(), any()) } returns UserKeyKind.GENERAL
        every { keystore.publicKeyDERAt(any(), any()) } returns selectedDer
        // The time-window key: its window expired, so silent use refuses
        // until a prompt succeeds.
        every { keystore.isPerOperationKey(KeystoreManager.generalKeyAlias(EC_TIME_WINDOW)) } returns false
        coEvery { keystore.performECDH(EC_TIME_WINDOW, any()) } answers {
            if (!authenticated) throw BiometricRequiredException()
            sharedSecret
        }
        coEvery { keystore.symmetricEncrypt(AES_TIME_WINDOW, any(), any()) } answers {
            if (!authenticated) throw BiometricRequiredException()
            ByteArray(44) { 0x55 }
        }
        coEvery { keystore.symmetricDecrypt(AES_TIME_WINDOW, any(), any()) } answers {
            if (!authenticated) throw BiometricRequiredException()
            ByteArray(8) { 0x66 }
        }
        coEvery { keystore.rsaDecryptWithAlgorithm(RSA_TIME_WINDOW, any()) } answers {
            if (!authenticated) throw BiometricRequiredException()
            DecryptResult(ByteArray(8) { 0x77 }, "RSA/ECB/OAEPWithSHA-256AndMGF1Padding")
        }
        // The per-operation key: no generic prompt can unlock it.
        every { keystore.isPerOperationKey(KeystoreManager.generalKeyAlias(EC_PER_OPERATION)) } returns true
        coEvery { keystore.performECDH(EC_PER_OPERATION, any()) } throws BiometricRequiredException()

        launcher = mockk(relaxed = true)
        coEvery { launcher.requestAuthentication(any(), any(), any(), any(), any()) } answers {
            prompts++
            authenticated = true
        }

        handler = RequestHandler(
            context = context,
            keystoreManager = keystore,
            biometricLauncher = launcher,
            sessionAuthManager = null,
            pairedDeviceRepository = pairedDevices,
            pinManager = mockk(relaxed = true)
        )
    }

    @After
    fun tearDown() {
        holder<AuditLogDao>("daoRef").set(null)
        holder<CoroutineScope>("scopeRef").set(null)
        Dispatchers.resetMain()
        releaseMocks()
    }

    @Test
    fun `ecdh with an expired time-window key prompts once and derives`() = runTest {
        val response = call(MethodNames.LOCAL_ECDH, """{"keyId":"$EC_TIME_WINDOW","peerPublicKey":"$peerKey"}""")

        assertFalse(response.toString(), response.has("error"))
        assertEquals("one prompt", 1, prompts)
        coVerify(exactly = 2) { keystore.performECDH(EC_TIME_WINDOW, any()) }
    }

    @Test
    fun `symmetricEncrypt with an expired time-window key prompts once and encrypts`() = runTest {
        val response = call(MethodNames.LOCAL_SYMMETRIC_ENCRYPT, """{"keyId":"$AES_TIME_WINDOW","plaintext":"$payload"}""")

        assertFalse(response.toString(), response.has("error"))
        assertEquals("one prompt", 1, prompts)
        coVerify(exactly = 2) { keystore.symmetricEncrypt(AES_TIME_WINDOW, any(), any()) }
    }

    @Test
    fun `symmetricDecrypt with an expired time-window key prompts once and decrypts`() = runTest {
        val response = call(MethodNames.LOCAL_SYMMETRIC_DECRYPT, """{"keyId":"$AES_TIME_WINDOW","ciphertext":"$sealed"}""")

        assertFalse(response.toString(), response.has("error"))
        assertEquals("one prompt", 1, prompts)
        coVerify(exactly = 2) { keystore.symmetricDecrypt(AES_TIME_WINDOW, any(), any()) }
    }

    @Test
    fun `decrypt with an expired time-window key prompts once and decrypts`() = runTest {
        val response = call(MethodNames.LOCAL_DECRYPT, """{"keyId":"$RSA_TIME_WINDOW","ciphertext":"$sealed"}""")

        assertFalse(response.toString(), response.has("error"))
        assertEquals("one prompt", 1, prompts)
        coVerify(exactly = 2) { keystore.rsaDecryptWithAlgorithm(RSA_TIME_WINDOW, any()) }
    }

    @Test
    fun `ecdh with a per-operation key is refused with no prompt`() = runTest {
        val response = call(MethodNames.LOCAL_ECDH, """{"keyId":"$EC_PER_OPERATION","peerPublicKey":"$peerKey"}""")

        assertError(ErrorCodes.OPERATION_DENIED, response)
        assertEquals("no prompt", 0, prompts)
        coVerify(exactly = 1) { keystore.performECDH(EC_PER_OPERATION, any()) }
    }

    @Test
    fun `ecdh with a key replaced during the prompt is refused`() = runTest {
        coEvery { launcher.requestAuthentication(any(), any(), any(), any(), any()) } answers {
            prompts++
            authenticated = true
            every { keystore.publicKeyDERAt(any(), any()) } returns replacementDer
        }

        val response = call(MethodNames.LOCAL_ECDH, """{"keyId":"$EC_TIME_WINDOW","peerPublicKey":"$peerKey"}""")

        assertError(ErrorCodes.OPERATION_DENIED, response)
        assertEquals(1, prompts)
        coVerify(exactly = 1) { keystore.performECDH(EC_TIME_WINDOW, any()) }
    }

    @Test
    fun `ecdh with a cancelled prompt ends with no second use`() = runTest {
        coEvery { launcher.requestAuthentication(any(), any(), any(), any(), any()) } answers {
            prompts++
            throw UserCancelledException()
        }

        val response = call(MethodNames.LOCAL_ECDH, """{"keyId":"$EC_TIME_WINDOW","peerPublicKey":"$peerKey"}""")

        assertError(ErrorCodes.USER_CANCELLED, response)
        assertEquals(1, prompts)
        coVerify(exactly = 1) { keystore.performECDH(EC_TIME_WINDOW, any()) }
    }

    private fun assertError(code: Int, response: JSONObject) {
        val error = response.optJSONObject("error")
        assertEquals(response.toString(), code, error?.getInt("code"))
    }

    private fun device(name: String): PairedDeviceData = mockk(relaxed = true) {
        every { deviceName } returns name
        every { requireAttestationForKeyUse } returns false
    }

    private suspend fun call(method: String, params: String): JSONObject =
        withContext(RequestHandler.servedConnection(binding, PEER, "served:$PEER")) {
            val request = """{"id":1,"method":"$method","params":$params}"""
            JSONObject(String(handler.handleRawRequest(request.toByteArray(Charsets.UTF_8)), Charsets.UTF_8))
        }

    private companion object {
        const val PEER = "aa01"
        const val EC_TIME_WINDOW = "ec-tw"
        const val EC_PER_OPERATION = "ec-po"
        const val AES_TIME_WINDOW = "aes-tw"
        const val RSA_TIME_WINDOW = "rsa-tw"
        val binding = SessionBindingProvider {
            SessionBinding(ByteArray(32) { 3 }, ByteArray(32) { 4 }, ByteArray(0))
        }
    }
}
