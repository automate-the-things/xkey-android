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
import com.automatethethings.xkey.auth.SessionAuthManager
import com.automatethethings.xkey.crypto.KeystoreManager
import com.automatethethings.xkey.crypto.PqcSoftwareKeyStore
import com.automatethethings.xkey.crypto.SoftwareKey
import com.automatethethings.xkey.crypto.SoftwareKeyStore
import com.automatethethings.xkey.crypto.UserKeyKind
import com.automatethethings.xkey.settings.BiometricAuthMode
import com.automatethethings.xkey.settings.BiometricSettingsData
import com.automatethethings.xkey.settings.DeviceLookup
import com.automatethethings.xkey.settings.PairedDeviceData
import com.automatethethings.xkey.settings.PairedDeviceRepository
import com.automatethethings.xkey.settings.UserVerificationPolicy
import com.automatethethings.xkey.storage.XKeyDatabase
import com.automatethethings.xkey.storage.dao.KeyDao
import com.automatethethings.xkey.storage.dao.KeyPolicyDao
import com.automatethethings.xkey.storage.entity.KeyEntity
import com.automatethethings.xkey.testing.releaseMocks
import io.mockk.coEvery
import io.mockk.every
import io.mockk.mockk
import io.mockk.mockkConstructor
import io.mockk.mockkObject
import io.mockk.mockkStatic
import java.security.KeyStore
import java.util.Base64
import java.util.Collections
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
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

/**
 * A software key's own stored auth window runs from the last user check of
 * that key, not of any key. A check made for key A opens no window for key
 * B: B's first use checks the user itself, while A's own window still lets A
 * be used again without a check. A key deleted and made again under the same
 * id is a new key: the check of the old row opens no window for it.
 */
@OptIn(ExperimentalCoroutinesApi::class)
class SoftwareKeyCheckPerKeyTest {

    @get:Rule
    val tmp = TemporaryFolder()

    private lateinit var context: Context
    private lateinit var keystore: KeystoreManager
    private lateinit var launcher: BiometricActivityLauncher
    private val rows = mutableMapOf<String, KeyEntity>()
    private val events: MutableList<String> = Collections.synchronizedList(mutableListOf())
    private var now = START
    private lateinit var savedClock: () -> Long

    private fun row(keyId: String, algorithm: String, id: Long) = KeyEntity(
        id = id,
        keyId = keyId,
        keyType = "symmetric",
        algorithm = algorithm,
        label = "",
        keySizeBits = 256,
        source = "local",
        biometricRequired = true,
        authDurationSeconds = WINDOW_SECONDS,
        exportable = true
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

        val policies = mockk<KeyPolicyDao>(relaxed = true)
        coEvery { policies.deletion(any()) } returns null
        coEvery { policies.policyRow(any()) } returns null
        val keys = mockk<KeyDao>(relaxed = true)
        coEvery { keys.getByKeyId(any()) } answers { rows[firstArg()] }
        mockkObject(XKeyDatabase.Companion)
        every { XKeyDatabase.getInstance(any()) } returns mockk(relaxed = true) {
            every { keyPolicyDao() } returns policies
            every { keyDao() } returns keys
        }
        Dispatchers.setMain(UnconfinedTestDispatcher())

        // SoftwareKeyStore's default cipher opens AndroidKeyStore on construction.
        mockkStatic(KeyStore::class)
        every { KeyStore.getInstance("AndroidKeyStore") } returns mockk(relaxed = true)
        mockkConstructor(SoftwareKeyStore::class)
        every { anyConstructed<SoftwareKeyStore>().contains(any()) } answers { firstArg<String>() in MATERIAL }
        every { anyConstructed<SoftwareKeyStore>().get(any()) } answers {
            val id = firstArg<String>()
            events += "get $id"
            MATERIAL[id]?.let { (algorithm, material) ->
                SoftwareKey(
                    keyId = id, algorithm = algorithm, keyType = "symmetric", keySize = 256,
                    exportable = true, shareable = false, material = material.copyOf()
                )
            }
        }

        context = mockk(relaxed = true)
        every { context.filesDir } returns tmp.root
        every { context.applicationContext } returns context
        every { context.getSystemService(Context.KEYGUARD_SERVICE) } returns
            mockk<KeyguardManager>(relaxed = true)
        every { context.getSystemService(NotificationManager::class.java) } returns
            mockk<NotificationManager>(relaxed = true)

        keystore = mockk(relaxed = true)
        every { keystore.soleKind(any()) } returns UserKeyKind.GENERAL
        every { keystore.exportKind(any()) } returns UserKeyKind.GENERAL
        every { keystore.rowKeyKind(any(), any(), any(), any()) } returns UserKeyKind.GENERAL

        launcher = mockk(relaxed = true)
        coEvery { launcher.requestAuthentication(any(), any(), any(), any(), any()) } answers { events += "check" }

        rows[KEY_A] = row(KEY_A, "AES-256", id = 1L)
        rows[KEY_B] = row(KEY_B, "HMAC-SHA256", id = 2L)
        now = START
        savedClock = PqcSoftwareKeyStore.clock
        PqcSoftwareKeyStore.clock = { now }
    }

    @After
    fun tearDown() {
        PqcSoftwareKeyStore.clock = savedClock
        Dispatchers.resetMain()
        releaseMocks()
    }

    private fun handler(settings: BiometricSettingsData): RequestHandler {
        val pairedDevices = mockk<PairedDeviceRepository>()
        every { pairedDevices.lookupDevice(any()) } returns DeviceLookup.Paired(
            mockk<PairedDeviceData>(relaxed = true) {
                every { deviceName } returns "Desktop"
                every { requireAttestationForKeyUse } returns false
            }
        )
        return RequestHandler(
            context = context,
            keystoreManager = keystore,
            biometricLauncher = launcher,
            sessionAuthManager = SessionAuthManager(clock = { now }),
            pairedDeviceRepository = pairedDevices,
            pinManager = mockk(relaxed = true)
        ).also {
            it.setConnectedDevicePublicKeyHex(PEER)
            it.updateSettings(settings)
        }
    }

    /** The settings modes that leave a session or time window open after a check. */
    private val modes = listOf(
        "a 300 s window" to BiometricSettingsData(
            uvPolicy = UserVerificationPolicy.REQUIRED,
            authMode = BiometricAuthMode.TIME_WINDOW,
            timeWindowSeconds = 300
        ),
        "per session" to BiometricSettingsData(
            uvPolicy = UserVerificationPolicy.REQUIRED,
            authMode = BiometricAuthMode.PER_SESSION
        )
    )

    @Test(timeout = 60_000)
    fun `a check of one key leaves another key's window closed`() = runBlocking(Dispatchers.Default) {
        for ((mode, settings) in modes) {
            now = START
            val handler = handler(settings)

            events.clear()
            assertUsed("A first, under $mode", call(handler, useA()))
            assertEquals("A's first use under $mode checks the user", listOf("check", "get $KEY_A"), events.toList())

            now = START + 2_000
            events.clear()
            assertUsed("B first, under $mode", call(handler, useB()))
            assertEquals(
                "B's first use under $mode checks the user: A's check opens no window for B",
                listOf("check", "get $KEY_B"),
                events.toList()
            )
        }
    }

    @Test(timeout = 60_000)
    fun `a key's own window still opens after its check while another key is checked`() = runBlocking(Dispatchers.Default) {
        for ((mode, settings) in modes) {
            now = START
            val handler = handler(settings)

            events.clear()
            assertUsed("A first, under $mode", call(handler, useA()))
            assertEquals("A's first use under $mode checks the user", listOf("check", "get $KEY_A"), events.toList())

            // B's check, later than A's, moves no window of A's.
            now = START + 3_000
            events.clear()
            assertUsed("B first, under $mode", call(handler, useB()))
            assertEquals("B's first use under $mode checks the user", listOf("check", "get $KEY_B"), events.toList())

            now = START + 4_000
            events.clear()
            assertUsed("A at 4 s, under $mode", call(handler, useA()))
            assertEquals("A at 4 s under $mode uses its own open window", listOf("get $KEY_A"), events.toList())

            // A's window runs from A's check (0 s), not from B's (3 s).
            now = START + 6_000
            events.clear()
            assertUsed("A at 6 s, under $mode", call(handler, useA()))
            assertEquals(
                "A at 6 s under $mode checks the user again: its window ran from its own check",
                listOf("check", "get $KEY_A"),
                events.toList()
            )

            // B's own window, from its check at 3 s, is still open at 6 s.
            events.clear()
            assertUsed("B at 6 s, under $mode", call(handler, useB()))
            assertEquals("B at 6 s under $mode uses its own open window", listOf("get $KEY_B"), events.toList())
        }
    }

    @Test(timeout = 60_000)
    fun `a check of a replaced row opens no window for the key under its id`() = runBlocking(Dispatchers.Default) {
        for ((mode, settings) in modes) {
            now = START
            rows[KEY_A] = row(KEY_A, "AES-256", id = 1L)
            val handler = handler(settings)

            events.clear()
            assertUsed("A first, under $mode", call(handler, useA()))
            assertEquals("A's first use under $mode checks the user", listOf("check", "get $KEY_A"), events.toList())

            // Deleted and made again under the same id: a new row.
            rows[KEY_A] = row(KEY_A, "AES-256", id = 7L)
            now = START + 2_000
            events.clear()
            assertUsed("new A, under $mode", call(handler, useA()))
            assertEquals(
                "the new key under A's id under $mode checks the user: the old row's check opens no window for it",
                listOf("check", "get $KEY_A"),
                events.toList()
            )
        }
    }

    private fun useA() = MethodNames.LOCAL_SYMMETRIC_ENCRYPT to
        """{"keyId":"$KEY_A","plaintext":"${b64("secret".toByteArray())}"}"""

    private fun useB() = MethodNames.LOCAL_HMAC to
        """{"keyId":"$KEY_B","data":"${b64("message".toByteArray())}"}"""

    private fun assertUsed(what: String, response: JSONObject) {
        assertFalse("$what: $response", response.has("error"))
    }

    private suspend fun call(handler: RequestHandler, use: Pair<String, String>): JSONObject {
        val (method, params) = use
        val request = """{"jsonrpc":"2.0","id":1,"method":"$method","params":$params}"""
        return withContext(RequestHandler.servedConnection(binding, PEER, "test:connection")) {
            JSONObject(String(handler.handleRawRequest(request.toByteArray(Charsets.UTF_8)), Charsets.UTF_8))
        }
    }

    private fun b64(bytes: ByteArray): String = Base64.getEncoder().encodeToString(bytes)

    private companion object {
        const val KEY_A = "sw-aes-a"
        const val KEY_B = "sw-hmac-b"
        const val PEER = "aa01"
        const val START = 1_000_000L
        const val WINDOW_SECONDS = 5
        val MATERIAL = mapOf(
            KEY_A to ("AES-256" to ByteArray(32) { 1 }),
            KEY_B to ("HMAC-SHA256" to ByteArray(32) { 2 })
        )
        val binding = SessionBindingProvider {
            SessionBinding(ByteArray(32) { 3 }, ByteArray(32) { 4 }, ByteArray(0))
        }
    }
}
