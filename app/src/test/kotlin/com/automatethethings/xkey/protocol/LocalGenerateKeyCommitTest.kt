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
import androidx.biometric.BiometricManager
import com.automatethethings.xkey.audit.AuditLogEntity
import com.automatethethings.xkey.audit.AuditLogger
import com.automatethethings.xkey.audit.AuditOperationType
import com.automatethethings.xkey.crypto.GeneratedKeyDiscard
import com.automatethethings.xkey.crypto.KeySecurityLevel
import com.automatethethings.xkey.crypto.KeystoreManager
import com.automatethethings.xkey.crypto.SoftwareKeyStore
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
import io.mockk.every
import io.mockk.just
import io.mockk.mockk
import io.mockk.mockkConstructor
import io.mockk.mockkObject
import io.mockk.mockkStatic
import io.mockk.runs
import com.automatethethings.xkey.testing.releaseMocks
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.util.Collections
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.UnconfinedTestDispatcher
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.test.setMain
import kotlinx.coroutines.withContext
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

/**
 * A `local.generateKey` key and its row are stored together or not at all:
 * a key whose row cannot be stored is removed (hardware AES, HMAC and EC
 * keys, and exportable software keys), and a request cancelled while its key
 * is made still stores the row of the key it made.
 */
@OptIn(ExperimentalCoroutinesApi::class)
class LocalGenerateKeyCommitTest {

    @get:Rule
    val tmp = TemporaryFolder()

    private lateinit var handler: RequestHandler
    private lateinit var keystore: KeystoreManager
    private lateinit var policies: KeyPolicyDao

    /** Ids whose key material exists, hardware or software. */
    private val material = Collections.synchronizedSet(mutableSetOf<String>())
    /** Ids whose row was stored. */
    private val rows = Collections.synchronizedSet(mutableSetOf<String>())
    /** The ids whose next row write fails. */
    private val failNextInsert = Collections.synchronizedSet(mutableSetOf<String>())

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
        // A row write checks for cancellation as a Room suspend DAO does.
        coEvery { policies.insertKey(any()) } coAnswers {
            currentCoroutineContext().ensureActive()
            val row = firstArg<KeyEntity>()
            if (failNextInsert.remove(row.keyId)) throw IllegalStateException("database is full")
            rows += row.keyId
            1L
        }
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

        // Software keys live in the material set too.
        mockkConstructor(SoftwareKeyStore::class)
        every { anyConstructed<SoftwareKeyStore>().get(any()) } returns null
        every { anyConstructed<SoftwareKeyStore>().contains(any()) } returns false
        every { anyConstructed<SoftwareKeyStore>().put(any()) } answers { material += firstArg<com.automatethethings.xkey.crypto.SoftwareKey>().keyId }
        every { anyConstructed<SoftwareKeyStore>().delete(any()) } answers { material.remove(firstArg<String>()); Unit }

        keystore = mockk(relaxed = true)
        coEvery { keystore.generateSymmetricKey(any(), any(), any()) } answers { material += firstArg<String>() }
        coEvery { keystore.generateHMACKey(any(), any(), any()) } answers { material += firstArg<String>() }
        coEvery { keystore.generateKeyForAlgorithm(any(), any(), any(), any(), any()) } answers {
            material += firstArg<String>()
            EC_SPKI
        }
        every { keystore.discardGeneratedKey(any()) } answers {
            val id = firstArg<String>().removePrefix(KeystoreManager.generalKeyAlias(""))
            if (material.remove(id)) GeneratedKeyDiscard.DELETED else GeneratedKeyDiscard.ABSENT
        }
        every { keystore.deleteGeneralKey(any()) } answers { material.remove(firstArg<String>()) }
        every { keystore.discardGeneratedMlDsaKey(any()) } answers {
            if (material.remove(firstArg<String>())) GeneratedKeyDiscard.DELETED else GeneratedKeyDiscard.ABSENT
        }
        every { keystore.generalKeyExists(any()) } answers { firstArg<String>() in material }
        every { keystore.generalKeySecurityLevel(any()) } returns KeySecurityLevel.TEE
        every { keystore.exportKind(any()) } returns com.automatethethings.xkey.crypto.UserKeyKind.GENERAL
        every { keystore.rowKeyKind(any(), any(), any(), any()) } returns com.automatethethings.xkey.crypto.UserKeyKind.GENERAL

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
            biometricLauncher = null,
            sessionAuthManager = null,
            pairedDeviceRepository = pairedDevices,
            pinManager = mockk(relaxed = true)
        )
        handler.setConnectedDevicePublicKeyHex(PEER)
        // A hardware AES key bound to each use is refused before it is made,
        // so these keys are made under a time-window setting.
        handler.updateSettings(BiometricSettingsData(authMode = BiometricAuthMode.TIME_WINDOW))
    }

    @After
    fun tearDown() {
        Dispatchers.resetMain()
        releaseMocks()
    }

    @Test
    fun `an AES key whose row cannot be stored is removed and a retry succeeds`() = runTest {
        assertRemovedThenRetried("aes", """{"keyId":"aes","algorithm":"AES-256","requireUserVerification":false}""")
    }

    @Test
    fun `an HMAC key whose row cannot be stored is removed and a retry succeeds`() = runTest {
        assertRemovedThenRetried("mac", """{"keyId":"mac","algorithm":"HMAC-SHA256","requireUserVerification":false}""")
    }

    @Test
    fun `an EC key whose row cannot be stored is removed and a retry succeeds`() = runTest {
        assertRemovedThenRetried("ec", """{"keyId":"ec","algorithm":"ES256","requireUserVerification":false}""")
    }

    @Test
    fun `an exportable key whose row cannot be stored is removed and a retry succeeds`() = runTest {
        assertRemovedThenRetried(
            "soft",
            """{"keyId":"soft","algorithm":"AES-256","exportable":true,"requireUserVerification":false}"""
        )
    }

    @Test
    fun `a request cancelled while its AES key is made leaves both the key and its row or neither`() = runTest {
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1)
        coEvery { keystore.generateSymmetricKey("c", any(), any()) } answers {
            entered.countDown()
            release.await(10, TimeUnit.SECONDS)
            material += "c"
        }

        val request = CoroutineScope(Dispatchers.Default).launch {
            generate("""{"keyId":"c","algorithm":"AES-256","requireUserVerification":false}""")
        }
        assertTrue("generation never started", entered.await(10, TimeUnit.SECONDS))
        request.cancel()
        release.countDown()
        request.join()

        assertEquals("key material $material, rows $rows", "c" in material, "c" in rows)
    }

    private suspend fun assertRemovedThenRetried(keyId: String, params: String) {
        failNextInsert += keyId

        val first = generate(params)
        assertTrue("the first request must fail, got $first", first.has("error"))
        assertFalse("the key with no row must be removed, material $material", keyId in material)

        val retry = generate(params)
        assertFalse(retry.toString(), retry.has("error"))
        assertTrue("the retried key exists", keyId in material)
        assertTrue("the retried key has its row", keyId in rows)
    }

    @Test
    fun `each stored key has one key-created entry and a key whose row cannot be stored has none`() = runTest {
        val created = Collections.synchronizedList(mutableListOf<AuditLogEntity>())
        mockkObject(AuditLogger)
        every { AuditLogger["log"](any<AuditLogEntity>()) } answers {
            val entry = firstArg<AuditLogEntity>()
            if (entry.operationType == AuditOperationType.KEY_CREATED) created += entry
            Unit
        }
        every { keystore.generateMlDsaKey(any(), any(), any(), any(), any()) } answers {
            material += firstArg<String>()
            ByteArray(32) { 7 }
        }
        val requests = mapOf(
            "aes" to """{"keyId":"aes","algorithm":"AES-256","requireUserVerification":false}""",
            "mac" to """{"keyId":"mac","algorithm":"HMAC-SHA256","requireUserVerification":false}""",
            "ec" to """{"keyId":"ec","algorithm":"ES256","requireUserVerification":false}""",
            "pq" to """{"keyId":"pq","algorithm":"ML-DSA-65","requireUserVerification":false}""",
            "soft" to """{"keyId":"soft","algorithm":"AES-256","exportable":true,"requireUserVerification":false}"""
        )
        for ((keyId, params) in requests) {
            failNextInsert += keyId
            val failed = generate(params)
            assertTrue("$keyId: the first request must fail, got $failed", failed.has("error"))
            assertEquals("$keyId: a key whose row was not stored is not recorded", 0, created.count { it.keyId == keyId })

            val stored = generate(params)
            assertFalse("$keyId: $stored", stored.has("error"))
            assertEquals("$keyId: one entry for the stored key", 1, created.count { it.keyId == keyId })
        }
    }

    private suspend fun generate(params: String): JSONObject {
        val request = """{"jsonrpc":"2.0","id":1,"method":"${MethodNames.LOCAL_GENERATE_KEY}","params":$params}"""
        return withContext(RequestHandler.servedConnection(binding, PEER, "test:connection")) {
            JSONObject(String(handler.handleRawRequest(request.toByteArray(Charsets.UTF_8)), Charsets.UTF_8))
        }
    }

    private fun device(): PairedDeviceData = mockk(relaxed = true) {
        every { deviceName } returns "Desktop"
        every { requireAttestationForKeyUse } returns false
    }

    private companion object {
        const val PEER = "aa01"

        /** A real P-256 SubjectPublicKeyInfo. */
        val EC_SPKI: ByteArray = KeyPairGenerator.getInstance("EC").apply { initialize(256) }
            .generateKeyPair().public.encoded

        val binding = SessionBindingProvider {
            SessionBinding(ByteArray(32) { 3 }, ByteArray(32) { 4 }, ByteArray(0))
        }
    }
}
