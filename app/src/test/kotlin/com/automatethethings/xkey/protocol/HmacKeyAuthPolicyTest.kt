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
import com.automatethethings.xkey.auth.BiometricActivityLauncher
import com.automatethethings.xkey.crypto.KeystoreManager
import com.automatethethings.xkey.crypto.SoftwareKeyStore
import com.automatethethings.xkey.crypto.UserKeyKind
import com.automatethethings.xkey.settings.BiometricAuthMode
import com.automatethethings.xkey.settings.BiometricSettingsData
import com.automatethethings.xkey.settings.DeviceLookup
import com.automatethethings.xkey.settings.PairedDeviceData
import com.automatethethings.xkey.settings.PairedDeviceRepository
import com.automatethethings.xkey.settings.UserVerificationPolicy
import com.automatethethings.xkey.storage.FakeKeyPolicyTables
import com.automatethethings.xkey.storage.KeyPolicyStore
import com.automatethethings.xkey.storage.XKeyDatabase
import io.mockk.coVerify
import io.mockk.every
import io.mockk.mockk
import io.mockk.mockkConstructor
import io.mockk.mockkObject
import io.mockk.mockkStatic
import com.automatethethings.xkey.testing.releaseMocks
import java.security.KeyStore
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.test.UnconfinedTestDispatcher
import kotlinx.coroutines.test.resetMain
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
 * local.generateKey made a hardware HMAC key with no user-authentication
 * policy under settings that require user verification, while AES keys and
 * the HMAC key's own row took the settings policy. The HMAC generator is now
 * handed the settings policy too.
 */
@OptIn(ExperimentalCoroutinesApi::class)
class HmacKeyAuthPolicyTest {

    @get:Rule
    val tmp = TemporaryFolder()

    private lateinit var keystore: KeystoreManager
    private lateinit var tables: FakeKeyPolicyTables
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
        mockkObject(XKeyDatabase.Companion)
        every { XKeyDatabase.getInstance(any()) } returns mockk(relaxed = true)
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

        // The store on in-memory tables: a relaxed database's transaction never ends.
        tables = FakeKeyPolicyTables()
        mockkObject(KeyPolicyStore.Companion)
        every { KeyPolicyStore.of(any(), any(), any()) } returns
            tables.store(KeyPolicyStore.KeyResolver { id, kind -> keystore.resolveKey(id, kind) })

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
    fun `a hardware HMAC key made under required user verification takes the settings policy`() = runBlocking(Dispatchers.Default) {
        handler.updateSettings(
            BiometricSettingsData(uvPolicy = UserVerificationPolicy.REQUIRED, authMode = BiometricAuthMode.TIME_WINDOW)
        )
        val answer = generate()

        assertFalse("the HMAC key was made: $answer", answer.has("error"))
        val duration = io.mockk.slot<Int>()
        coVerify(exactly = 1) { keystore.generateHMACKey(KEY, "HMAC-SHA256", capture(duration)) }
        assertTrue("the HMAC key requires authentication", duration.captured > 0)
        assertEquals("the row records the policy the key was given", duration.captured, tables.key(KEY)?.authDurationSeconds)
    }

    @Test(timeout = 60_000)
    fun `a hardware HMAC key made with user verification disabled takes no policy`() = runBlocking(Dispatchers.Default) {
        handler.updateSettings(BiometricSettingsData(uvPolicy = UserVerificationPolicy.DISABLED))
        val answer = generate()

        assertFalse("the HMAC key was made: $answer", answer.has("error"))
        coVerify(exactly = 1) { keystore.generateHMACKey(KEY, "HMAC-SHA256", -1) }
    }

    private suspend fun generate(): JSONObject {
        val params = JSONObject().put("keyId", KEY).put("algorithm", "HMAC-SHA256").put("requireUserVerification", false)
        val request = """{"jsonrpc":"2.0","id":1,"method":"${MethodNames.LOCAL_GENERATE_KEY}","params":$params}"""
        return withContext(RequestHandler.servedConnection(binding, PEER, "test:connection")) {
            JSONObject(String(handler.handleRawRequest(request.toByteArray(Charsets.UTF_8)), Charsets.UTF_8))
        }
    }

    private companion object {
        const val KEY = "hw-hmac-policy"
        const val PEER = "aa01"
        val binding = SessionBindingProvider {
            SessionBinding(ByteArray(32) { 3 }, ByteArray(32) { 4 }, ByteArray(0))
        }
    }
}
