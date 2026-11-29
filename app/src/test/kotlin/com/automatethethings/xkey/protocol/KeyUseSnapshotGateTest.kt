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
import com.automatethethings.xkey.auth.BiometricActivityLauncher
import com.automatethethings.xkey.crypto.KeystoreCapabilities
import com.automatethethings.xkey.crypto.KeystoreManager
import com.automatethethings.xkey.crypto.UserKeyKind
import com.automatethethings.xkey.settings.DeviceLookup
import com.automatethethings.xkey.settings.PairedDeviceData
import com.automatethethings.xkey.settings.PairedDeviceRepository
import com.automatethethings.xkey.storage.XKeyDatabase
import com.automatethethings.xkey.storage.dao.KeyDao
import com.automatethethings.xkey.storage.dao.KeyPolicyDao
import com.automatethethings.xkey.storage.entity.KeyDeletionEntity
import com.automatethethings.xkey.storage.entity.KeyEntity
import com.automatethethings.xkey.testing.releaseMocks
import io.mockk.coEvery
import io.mockk.coVerify
import io.mockk.every
import io.mockk.mockk
import io.mockk.mockkObject
import io.mockk.mockkStatic
import io.mockk.verify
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
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

/**
 * A decrypt or key agreement that may retry after a prompt snapshots the
 * key's public key, to check after the prompt that the key is still the
 * one selected. The snapshot read the public key under the alias before the
 * material-use gate ran, and for a software ML-DSA key that read opens the
 * sealed record. A key whose delete was acknowledged after dispatch, with
 * its material still owed, was opened all the same. The snapshot is now
 * taken inside the gate, which refuses the deleted key first.
 */
@OptIn(ExperimentalCoroutinesApi::class)
class KeyUseSnapshotGateTest {

    private lateinit var keystore: KeystoreManager
    private lateinit var handler: RequestHandler
    @Volatile private var deleted = false

    private fun row() = KeyEntity(
        keyId = KEY,
        keyType = "signing",
        algorithm = "ML-DSA-65",
        label = "",
        keySizeBits = 0,
        source = "local",
        biometricRequired = false,
        authDurationSeconds = -1
    )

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

        // local.ecdh runs only from API 31; the JVM reads SDK_INT as 0.
        mockkObject(KeystoreCapabilities)
        every { KeystoreCapabilities.supportsEcdh(any()) } returns true

        // The delete's tombstone stays: the key's material is still owed.
        val policies = mockk<KeyPolicyDao>(relaxed = true)
        coEvery { policies.deletion(any()) } answers {
            if (deleted) mockk<KeyDeletionEntity>(relaxed = true) else null
        }
        coEvery { policies.policyRow(any()) } returns null
        // The owner's delete is acknowledged once the request, past
        // dispatch, first looks up the key's row.
        val keys = mockk<KeyDao>(relaxed = true)
        coEvery { keys.getByKeyId(KEY) } answers {
            val now = if (deleted) null else row()
            deleted = true
            now
        }
        mockkObject(XKeyDatabase.Companion)
        every { XKeyDatabase.getInstance(any()) } returns mockk(relaxed = true) {
            every { keyPolicyDao() } returns policies
            every { keyDao() } returns keys
        }
        Dispatchers.setMain(UnconfinedTestDispatcher())

        val context = mockk<Context>(relaxed = true)
        every { context.getSystemService(Context.KEYGUARD_SERVICE) } returns
            mockk<KeyguardManager>(relaxed = true)
        every { context.getSystemService(NotificationManager::class.java) } returns
            mockk<NotificationManager>(relaxed = true)

        keystore = mockk(relaxed = true)
        every { keystore.soleKind(any()) } returns UserKeyKind.GENERAL
        every { keystore.exportKind(any()) } returns UserKeyKind.GENERAL
        every { keystore.rowKeyKind(any(), any(), any(), any()) } returns UserKeyKind.GENERAL
        // The software store's public-key read, which opens the sealed record.
        every { keystore.publicKeyDERAt(any()) } returns ByteArray(91) { 3 }
        every { keystore.hasSoftwareEd25519Key(any()) } returns false
        every { keystore.isPerOperationKey(any()) } returns false

        val pairedDevices = mockk<PairedDeviceRepository>()
        every { pairedDevices.lookupDevice(any()) } returns DeviceLookup.Paired(
            mockk<PairedDeviceData>(relaxed = true) {
                every { deviceName } returns "Desktop"
                every { requireAttestationForKeyUse } returns false
            }
        )
        handler = RequestHandler(
            context = context,
            keystoreManager = keystore,
            biometricLauncher = mockk<BiometricActivityLauncher>(relaxed = true),
            sessionAuthManager = null,
            pairedDeviceRepository = pairedDevices,
            pinManager = mockk(relaxed = true)
        ).also { it.setConnectedDevicePublicKeyHex(PEER) }
    }

    @After
    fun tearDown() {
        Dispatchers.resetMain()
        releaseMocks()
    }

    @Test(timeout = 60_000)
    fun `a decrypt of a key deleted after dispatch never reads its public key`() = runBlocking(Dispatchers.Default) {
        val answer = call(MethodNames.LOCAL_DECRYPT, """{"keyId":"$KEY","ciphertext":"${b64(ByteArray(256) { 5 })}"}""")

        assertTrue("the decrypt reached the key's lookups", deleted)
        assertTrue("local.decrypt of a deleted key was refused: $answer", answer.has("error"))
        verify(exactly = 0) { keystore.publicKeyDERAt(any()) }
        coVerify(exactly = 0) { keystore.rsaDecryptWithAlgorithm(any(), any()) }
    }

    @Test(timeout = 60_000)
    fun `a key agreement of a key deleted after dispatch never reads its public key`() = runBlocking(Dispatchers.Default) {
        val answer = call(MethodNames.LOCAL_ECDH, """{"keyId":"$KEY","peerPublicKey":"${b64(ByteArray(91) { 7 })}"}""")

        assertTrue("the key agreement reached the key's lookups", deleted)
        assertTrue("local.ecdh of a deleted key was refused: $answer", answer.has("error"))
        verify(exactly = 0) { keystore.publicKeyDERAt(any()) }
        coVerify(exactly = 0) { keystore.performECDH(any(), any()) }
    }

    private suspend fun call(method: String, params: String): JSONObject {
        val request = """{"jsonrpc":"2.0","id":1,"method":"$method","params":$params}"""
        return withContext(RequestHandler.servedConnection(binding, PEER, "test:connection")) {
            JSONObject(String(handler.handleRawRequest(request.toByteArray(Charsets.UTF_8)), Charsets.UTF_8))
        }
    }

    private fun b64(bytes: ByteArray): String = Base64.getEncoder().encodeToString(bytes)

    private companion object {
        const val KEY = "key-use-snapshot-key"
        const val PEER = "aa01"
        val binding = SessionBindingProvider {
            SessionBinding(ByteArray(32) { 3 }, ByteArray(32) { 4 }, ByteArray(0))
        }
    }
}
