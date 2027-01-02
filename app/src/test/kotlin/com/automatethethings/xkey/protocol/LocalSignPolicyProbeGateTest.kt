// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Copyright (c) 2026 Jeremy Hahn
 * Copyright (c) 2026 Automate The Things, LLC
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
import io.mockk.coEvery
import io.mockk.every
import io.mockk.mockk
import io.mockk.mockkObject
import io.mockk.mockkStatic
import com.automatethethings.xkey.testing.releaseMocks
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
 * local.sign of a software ML-DSA key read the key's authentication policy
 * with [KeystoreManager.pqcSoftwareKeyRequiresUserAuth], which opens the
 * sealed record and builds its private key, before the material-use gate
 * ran. A key whose delete was acknowledged after the dispatch check, with
 * its material still owed, had its private key opened all the same. The
 * probe now runs inside the gate, which refuses the deleted key first.
 */
@OptIn(ExperimentalCoroutinesApi::class)
class LocalSignPolicyProbeGateTest {

    private lateinit var context: Context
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

        // The delete's tombstone stays: the key's material is still owed.
        val policies = mockk<KeyPolicyDao>(relaxed = true)
        coEvery { policies.deletion(any()) } answers {
            if (deleted) mockk<KeyDeletionEntity>(relaxed = true) else null
        }
        coEvery { policies.policyRow(any()) } returns null
        val keys = mockk<KeyDao>(relaxed = true)
        coEvery { keys.getByKeyId(KEY) } answers { if (deleted) null else row() }
        mockkObject(XKeyDatabase.Companion)
        every { XKeyDatabase.getInstance(any()) } returns mockk(relaxed = true) {
            every { keyPolicyDao() } returns policies
            every { keyDao() } returns keys
        }
        Dispatchers.setMain(UnconfinedTestDispatcher())

        context = mockk(relaxed = true)
        every { context.getSystemService(Context.KEYGUARD_SERVICE) } returns
            mockk<KeyguardManager>(relaxed = true)
        every { context.getSystemService(NotificationManager::class.java) } returns
            mockk<NotificationManager>(relaxed = true)

        val alias = KeystoreManager.generalKeyAlias(KEY)
        keystore = mockk(relaxed = true)
        every { keystore.soleKind(any()) } returns UserKeyKind.GENERAL
        every { keystore.exportKind(any()) } returns UserKeyKind.GENERAL
        every { keystore.rowKeyKind(any(), any(), any(), any()) } returns UserKeyKind.GENERAL
        every { keystore.publicKeyDERAt(any(), any()) } returns ByteArray(91) { 3 }
        every { keystore.hasSoftwareEd25519Key(any()) } returns false
        // The owner's delete is acknowledged once the request has passed dispatch.
        every { keystore.generalKeyExists(KEY) } answers { deleted = true; true }
        every { keystore.pqcSoftwareKeyRequiresUserAuth(KEY, any()) } returns false
        every { keystore.isPerOperationKey(alias) } returns false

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
    fun `an ML-DSA sign of a key deleted after dispatch never opens its private key`() = runBlocking(Dispatchers.Default) {
        val answer = localSign()

        assertTrue("the sign reached the key's lookups", deleted)
        assertTrue("local.sign of a deleted key was refused: $answer", answer.has("error"))
        verify(exactly = 0) { keystore.pqcSoftwareKeyRequiresUserAuth(any(), any()) }
    }

    private suspend fun localSign(): JSONObject {
        val data = Base64.getEncoder().encodeToString("to sign".toByteArray())
        val request = """{"jsonrpc":"2.0","id":1,"method":"${MethodNames.LOCAL_SIGN}",""" +
            """"params":{"keyId":"$KEY","data":"$data","userVerificationRequired":false}}"""
        return withContext(RequestHandler.servedConnection(binding, PEER, "test:connection")) {
            JSONObject(String(handler.handleRawRequest(request.toByteArray(Charsets.UTF_8)), Charsets.UTF_8))
        }
    }

    private companion object {
        const val KEY = "local-sign-probe-key"
        const val PEER = "aa01"
        val binding = SessionBindingProvider {
            SessionBinding(ByteArray(32) { 3 }, ByteArray(32) { 4 }, ByteArray(0))
        }
    }
}
