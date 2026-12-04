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

package com.automatethethings.xkey.protocol

import android.app.KeyguardManager
import android.app.NotificationManager
import android.content.Context
import android.os.Looper
import android.util.Log
import com.automatethethings.xkey.crypto.KeySecurityLevel
import com.automatethethings.xkey.crypto.KeystoreManager
import com.automatethethings.xkey.settings.BiometricAuthMode
import com.automatethethings.xkey.settings.BiometricSettingsData
import com.automatethethings.xkey.settings.UserVerificationPolicy
import com.automatethethings.xkey.storage.XKeyDatabase
import com.automatethethings.xkey.storage.dao.KeyDao
import com.automatethethings.xkey.testing.releaseMocks
import io.mockk.coEvery
import io.mockk.coVerify
import io.mockk.every
import io.mockk.mockk
import io.mockk.mockkObject
import io.mockk.mockkStatic
import java.nio.file.Files
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.asCoroutineDispatcher
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.setMain
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Before
import org.junit.Test

/**
 * local.generateKey with keyType "refresh-wrap" through the real
 * [RequestHandler]: a P-256 key the desktop wraps its refresh credential to,
 * made agree-only, never exportable or shareable, and always behind user
 * authentication.
 */
@OptIn(ExperimentalCoroutinesApi::class)
class LocalGenerateKeyRefreshWrapHandlerTest {

    private val context = mockk<Context>(relaxed = true)
    private lateinit var mainThread: ExecutorService
    private lateinit var keystore: KeystoreManager
    private lateinit var keyDao: KeyDao
    private val tables = com.automatethethings.xkey.storage.FakeKeyPolicyTables()

    private val spki = KeyPairGenerator.getInstance("EC").apply { initialize(256) }.generateKeyPair().public.encoded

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
        mainThread = Executors.newSingleThreadExecutor()
        Dispatchers.setMain(mainThread.asCoroutineDispatcher())

        keystore = mockk(relaxed = true)
        every { keystore.generalKeySecurityLevel(any()) } returns KeySecurityLevel.TEE
        coEvery { keystore.generateKeyForAlgorithm(any(), any(), any(), any(), any(), any()) } returns spki
        keyDao = mockk(relaxed = true)
    }

    @After
    fun tearDown() {
        Dispatchers.resetMain()
        mainThread.shutdownNow()
        releaseMocks()
    }

    @Test
    fun `a refresh-wrap key is ES256 only`() = runBlocking<Unit> {
        for (algorithm in listOf("ES384", "ES512", "EdDSA", "RS256")) {
            val response = generate("w-$algorithm", algorithm)

            assertNull("$algorithm must be refused, got $response", response.optJSONObject("result"))
            assertEquals(ErrorCodes.INVALID_PARAMS, response.getJSONObject("error").getInt("code"))
            assertNull(tables.key("w-$algorithm"))
        }
        coVerify(exactly = 0) { keystore.generateKeyForAlgorithm(any(), any(), any(), any(), any(), any()) }

        val response = generate("w", "ES256")

        assertNotNull("ES256 must succeed, got $response", response.optJSONObject("result"))
    }

    @Test
    fun `an exportable or shareable refresh-wrap key is refused`() = runBlocking<Unit> {
        for ((keyId, extra) in listOf("w-export" to "exportable", "w-share" to "shareable")) {
            val response = generate(keyId, "ES256") { it.put(extra, true) }

            assertNull("$extra must be refused, got $response", response.optJSONObject("result"))
            assertEquals(ErrorCodes.INVALID_PARAMS, response.getJSONObject("error").getInt("code"))
            assertNull(tables.key(keyId))
        }
        coVerify(exactly = 0) { keystore.generateKeyForAlgorithm(any(), any(), any(), any(), any(), any()) }
    }

    @Test
    fun `a refresh-wrap key needs authentication whatever the policy`() = runBlocking<Unit> {
        val policies = listOf(
            BiometricSettingsData(uvPolicy = UserVerificationPolicy.DISABLED),
            BiometricSettingsData(uvPolicy = UserVerificationPolicy.REQUIRED, authMode = BiometricAuthMode.PER_OPERATION),
            BiometricSettingsData(
                uvPolicy = UserVerificationPolicy.REQUIRED,
                authMode = BiometricAuthMode.TIME_WINDOW,
                timeWindowSeconds = 300
            ),
            BiometricSettingsData(uvPolicy = UserVerificationPolicy.REQUIRED, authMode = BiometricAuthMode.PER_SESSION),
        )
        for ((i, settings) in policies.withIndex()) {
            val response = generate("w-$i", "ES256", settings = settings)

            assertNotNull("${settings.uvPolicy}/${settings.authMode} must succeed, got $response", response.optJSONObject("result"))
            coVerify(exactly = 1) {
                keystore.generateKeyForAlgorithm(
                    "w-$i",
                    "ES256",
                    RequestHandler.REFRESH_WRAP_AUTH_WINDOW_SECONDS,
                    any(),
                    any(),
                    true
                )
            }
        }
        assertEquals(5, RequestHandler.REFRESH_WRAP_AUTH_WINDOW_SECONDS)
    }

    @Test
    fun `a refresh-wrap key is stored with keyType refresh-wrap`() = runBlocking<Unit> {
        val response = generate("w", "ES256")

        assertNotNull("ES256 must succeed, got $response", response.optJSONObject("result"))
        val row = tables.key("w")!!
        assertEquals(KeyTypes.REFRESH_WRAP, row.keyType)
        assertEquals("ES256", row.algorithm)
    }

    private suspend fun generate(
        keyId: String,
        algorithm: String,
        settings: BiometricSettingsData? = null,
        extra: (JSONObject) -> Unit = {}
    ): JSONObject {
        val params = JSONObject()
            .put("keyId", keyId)
            .put("algorithm", algorithm)
            .put("keyType", KeyTypes.REFRESH_WRAP)
            .put("requireUserVerification", false)
        extra(params)
        val request = JSONObject().put("jsonrpc", "2.0").put("id", 1)
            .put("method", MethodNames.LOCAL_GENERATE_KEY)
            .put("params", params)
        val handler = realHandler()
        if (settings != null) handler.updateSettings(settings)
        return JSONObject(String(handler.handleRawRequest(request.toString().toByteArray())))
    }

    /** The real [RequestHandler] with only its Android and storage edges mocked. */
    private fun realHandler(): RequestHandler {
        mockkStatic(Looper::class)
        every { Looper.getMainLooper() } returns mockk(relaxed = true)
        val database = mockk<XKeyDatabase>(relaxed = true)
        every { database.keyDao() } returns keyDao
        every { database.keyPolicyDao() } returns tables
        mockkObject(com.automatethethings.xkey.storage.KeyPolicyStore.Companion)
        every { com.automatethethings.xkey.storage.KeyPolicyStore.of(any(), any()) } answers { tables.store() }
        mockkObject(XKeyDatabase.Companion)
        every { XKeyDatabase.getInstance(any()) } returns database
        every { context.getSystemService(Context.KEYGUARD_SERVICE) } returns mockk<KeyguardManager>(relaxed = true)
        mockkStatic(KeyStore::class)
        every { KeyStore.getInstance("AndroidKeyStore") } returns mockk(relaxed = true)
        every { context.filesDir } returns Files.createTempDirectory("xkey-files").toFile().apply { deleteOnExit() }
        every { context.getSystemService(NotificationManager::class.java) } returns
            mockk<NotificationManager>(relaxed = true)
        return RequestHandler(context, keystore, biometricLauncher = null, sessionAuthManager = null)
    }
}
