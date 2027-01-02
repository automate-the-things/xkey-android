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

package com.automatethethings.xkey.protocol

import android.app.KeyguardManager
import android.app.NotificationManager
import android.content.Context
import android.os.Looper
import android.util.Log
import com.automatethethings.xkey.crypto.KeystoreManager
import com.automatethethings.xkey.enterprise.withNoEnterprisePolicy
import com.automatethethings.xkey.storage.FakeKeyPolicyTables
import com.automatethethings.xkey.storage.KeyPolicyStore
import com.automatethethings.xkey.storage.XKeyDatabase
import com.automatethethings.xkey.storage.dao.KeyDao
import com.automatethethings.xkey.storage.entity.KeyEntity
import com.automatethethings.xkey.testing.ReleaseMocks
import io.mockk.coEvery
import io.mockk.every
import io.mockk.mockk
import io.mockk.mockkObject
import io.mockk.mockkStatic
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
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

/**
 * An Ed25519 key is stored as "Ed25519" when it was made on the phone's own
 * screen and as "EdDSA" when `local.generateKey` or the Keystore sync stored
 * it. `local.listKeys` and `local.getKeyInfo` answer the stored name and size.
 */
@OptIn(ExperimentalCoroutinesApi::class)
class LocalListKeysAlgorithmNameTest {

    @get:Rule
    val releaseMocks = ReleaseMocks()

    @get:Rule
    val files = TemporaryFolder()

    private val rows = listOf("Ed25519", "EdDSA").map { name ->
        KeyEntity(
            keyId = "key-$name", keyType = "signing", algorithm = name, label = name,
            keySizeBits = 256, source = "local"
        )
    }
    private lateinit var mainThread: ExecutorService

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
    }

    @After
    fun tearDown() {
        Dispatchers.resetMain()
        mainThread.shutdownNow()
    }

    @Test
    fun `listKeys answers each Ed25519 row with its stored name and size`() = runBlocking<Unit> {
        val keys = request(MethodNames.LOCAL_LIST_KEYS, JSONObject()).getJSONArray("keys")

        assertEquals(
            listOf(Triple("key-Ed25519", "Ed25519", 256), Triple("key-EdDSA", "EdDSA", 256)),
            (0 until keys.length()).map { factsOf(keys.getJSONObject(it)) }
        )
    }

    @Test
    fun `getKeyInfo answers each Ed25519 row with its stored name and size`() = runBlocking<Unit> {
        for (name in listOf("Ed25519", "EdDSA")) {
            val info = request(MethodNames.LOCAL_GET_KEY_INFO, JSONObject().put("keyId", "key-$name"))
            assertEquals(Triple("key-$name", name, 256), factsOf(info))
        }
    }

    private fun factsOf(key: JSONObject) =
        Triple(key.getString("keyId"), key.getString("algorithm"), key.getInt("keySizeBits"))

    private suspend fun request(method: String, params: JSONObject): JSONObject {
        val request = JSONObject().put("jsonrpc", "2.0").put("id", 1).put("method", method).put("params", params)
        val response = JSONObject(String(realHandler().handleRawRequest(request.toString().toByteArray())))
        return response.optJSONObject("result") ?: throw AssertionError("$method failed: $response")
    }

    /** The real [RequestHandler] with only its Android and storage edges mocked. */
    private fun realHandler(): RequestHandler {
        val keyDao = mockk<KeyDao>(relaxed = true)
        coEvery { keyDao.getAll() } returns rows
        coEvery { keyDao.getByKeyId(any()) } answers { rows.firstOrNull { it.keyId == firstArg<String>() } }
        val tables = FakeKeyPolicyTables()
        val context = mockk<Context>(relaxed = true)
        mockkStatic(Looper::class)
        every { Looper.getMainLooper() } returns mockk(relaxed = true)
        val database = mockk<XKeyDatabase>(relaxed = true)
        every { database.keyDao() } returns keyDao
        every { database.keyPolicyDao() } returns tables
        mockkObject(KeyPolicyStore.Companion)
        every { KeyPolicyStore.of(any(), any(), any()) } answers { tables.store() }
        mockkObject(XKeyDatabase.Companion)
        every { XKeyDatabase.getInstance(any()) } returns database
        every { context.getSystemService(Context.KEYGUARD_SERVICE) } returns mockk<KeyguardManager>(relaxed = true)
        mockkStatic(KeyStore::class)
        every { KeyStore.getInstance("AndroidKeyStore") } returns mockk(relaxed = true)
        every { context.filesDir } returns files.root
        every { context.getSystemService(NotificationManager::class.java) } returns
            mockk<NotificationManager>(relaxed = true)
        val keystore = mockk<KeystoreManager>(relaxed = true)
        return RequestHandler(context, keystore, biometricLauncher = null, sessionAuthManager = null)
            .withNoEnterprisePolicy()
    }
}
