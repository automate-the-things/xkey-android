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
import com.automatethethings.xkey.crypto.BiometricException
import com.automatethethings.xkey.crypto.BiometricUnavailableException
import com.automatethethings.xkey.crypto.KeystoreManager
import com.automatethethings.xkey.crypto.PqcSoftwareKeyStore
import com.automatethethings.xkey.crypto.SoftwareKey
import com.automatethethings.xkey.crypto.SoftwareKeyStore
import com.automatethethings.xkey.crypto.UserCancelledException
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
import io.mockk.coEvery
import io.mockk.coVerify
import io.mockk.every
import io.mockk.mockk
import io.mockk.mockkConstructor
import io.mockk.mockkObject
import io.mockk.mockkStatic
import com.automatethethings.xkey.testing.releaseMocks
import io.mockk.verify
import java.security.KeyStore
import java.util.Base64
import java.util.Collections
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec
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
 * An exportable (software) key's row records the user-authentication policy
 * the settings gave it when it was made, but its uses read the material
 * without asking for the user check that policy names. Each use of such a
 * key now needs evidence of the check: one this request completed, or a
 * session or time window still open under the settings. A refused,
 * cancelled or unavailable check denies the use and the material is never
 * read. A key whose row records no policy is used with no prompt.
 */
@OptIn(ExperimentalCoroutinesApi::class)
class SoftwareKeyUserCheckTest {

    @get:Rule
    val tmp = TemporaryFolder()

    private lateinit var context: Context
    private lateinit var keystore: KeystoreManager
    private lateinit var launcher: BiometricActivityLauncher
    private lateinit var policies: KeyPolicyDao
    private val rows = mutableMapOf<String, KeyEntity>()
    private val events: MutableList<String> = Collections.synchronizedList(mutableListOf())

    private fun row(keyId: String, algorithm: String, biometricRequired: Boolean, authDurationSeconds: Int) = KeyEntity(
        keyId = keyId,
        keyType = "symmetric",
        algorithm = algorithm,
        label = "",
        keySizeBits = 256,
        source = "local",
        biometricRequired = biometricRequired,
        authDurationSeconds = authDurationSeconds,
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

        policies = mockk(relaxed = true)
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
        every { anyConstructed<SoftwareKeyStore>().put(any()) } returns Unit
        // Each get decrypts a fresh copy of the material, as the real store does.
        every { anyConstructed<SoftwareKeyStore>().get(any()) } answers {
            val id = firstArg<String>()
            events += "get"
            MATERIAL[id]?.let { (algorithm, material) ->
                SoftwareKey(
                    keyId = id, algorithm = algorithm, keyType = "symmetric", keySize = 256,
                    // A desktop's shareSymmetric import is stored non-exportable.
                    exportable = id !in SHARED_IN, shareable = false, material = material.copyOf()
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
    }

    @After
    fun tearDown() {
        Dispatchers.resetMain()
        releaseMocks()
    }

    private fun handler(
        launcher: BiometricActivityLauncher?,
        sessionAuthManager: SessionAuthManager? = null
    ): RequestHandler {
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
            sessionAuthManager = sessionAuthManager,
            pairedDeviceRepository = pairedDevices,
            pinManager = mockk(relaxed = true)
        ).also { it.setConnectedDevicePublicKeyHex(PEER) }
    }

    /** The three uses of a software key, each with its request params. */
    private fun uses(): List<Pair<String, String>> = listOf(
        MethodNames.LOCAL_SYMMETRIC_ENCRYPT to """{"keyId":"$SW_AES","plaintext":"${b64("secret".toByteArray())}"}""",
        MethodNames.LOCAL_SYMMETRIC_DECRYPT to """{"keyId":"$SW_AES","ciphertext":"${b64(aesGcm(MATERIAL.getValue(SW_AES).second, "secret".toByteArray()))}"}""",
        MethodNames.LOCAL_HMAC to """{"keyId":"$SW_HMAC","data":"${b64("message".toByteArray())}"}"""
    )

    private fun recordPolicy(biometricRequired: Boolean, authDurationSeconds: Int) {
        rows[SW_AES] = row(SW_AES, "AES-256", biometricRequired, authDurationSeconds)
        rows[SW_HMAC] = row(SW_HMAC, "HMAC-SHA256", biometricRequired, authDurationSeconds)
    }

    @Test(timeout = 60_000)
    fun `a refused, cancelled or unavailable user check denies the use and never reads the material`() = runBlocking(Dispatchers.Default) {
        recordPolicy(biometricRequired = true, authDurationSeconds = 0)
        val outcomes = listOf<Pair<String, Throwable?>>(
            "refused" to BiometricException(7, "too many attempts"),
            "cancelled" to UserCancelledException(),
            "unavailable" to BiometricUnavailableException("no biometric enrolled")
        )
        for ((outcome, failure) in outcomes) {
            coEvery { launcher.requestAuthentication(any(), any(), any(), any(), any()) } throws failure!!
            val prompted = handler(launcher)
            for ((method, params) in uses()) {
                val answer = call(prompted, method, params)
                assertEquals("$method, check $outcome: $answer", ErrorCodes.OPERATION_DENIED, errorCode(answer))
            }
        }
        // No prompt can be shown at all.
        val noPrompt = handler(null)
        for ((method, params) in uses()) {
            val answer = call(noPrompt, method, params)
            assertEquals("$method, no prompt: $answer", ErrorCodes.OPERATION_DENIED, errorCode(answer))
        }
        verify(exactly = 0) { anyConstructed<SoftwareKeyStore>().get(any()) }
    }

    @Test(timeout = 60_000)
    fun `a completed user check lets the use read the material once, after the check`() = runBlocking(Dispatchers.Default) {
        recordPolicy(biometricRequired = false, authDurationSeconds = 0)
        val prompted = handler(launcher)
        for ((method, params) in uses()) {
            events.clear()
            val answer = call(prompted, method, params)
            assertFalse("$method with the check completed: $answer", answer.has("error"))
            assertEquals("$method checks the user, then reads the material once", listOf("check", "get"), events.toList())
        }
    }

    // The user check approves the key its row named before the prompt. While
    // the prompt waits, another desktop can delete the key and make one again
    // under the same id; the approval is for the old key only, so the use is
    // refused as a missing key and the replacement's material is never read.
    @Test(timeout = 60_000)
    fun `a key deleted and made again while its user check waits is refused, the replacement never read`() = runBlocking(Dispatchers.Default) {
        recordPolicy(biometricRequired = true, authDurationSeconds = 0)
        rows[SW_AES] = rows.getValue(SW_AES).copy(id = 1)
        rows[SW_HMAC] = rows.getValue(SW_HMAC).copy(id = 2)
        coEvery { launcher.requestAuthentication(any(), any(), any(), any(), any()) } answers {
            events += "check"
            // The same ids, new rows: what a delete and a new generate leave.
            rows[SW_AES] = rows.getValue(SW_AES).copy(id = 11)
            rows[SW_HMAC] = rows.getValue(SW_HMAC).copy(id = 12)
        }
        val prompted = handler(launcher)
        for ((method, params) in uses()) {
            events.clear()
            rows[SW_AES] = rows.getValue(SW_AES).copy(id = 1)
            rows[SW_HMAC] = rows.getValue(SW_HMAC).copy(id = 2)
            val answer = call(prompted, method, params)
            assertEquals("$method of a key replaced during its check: $answer", ErrorCodes.KEY_NOT_FOUND, errorCode(answer))
            assertEquals("$method checked the user and read nothing", listOf("check"), events.toList())
        }
        verify(exactly = 0) { anyConstructed<SoftwareKeyStore>().get(any()) }
    }

    @Test(timeout = 60_000)
    fun `a key whose row records no authentication policy is used with no prompt`() = runBlocking(Dispatchers.Default) {
        recordPolicy(biometricRequired = false, authDurationSeconds = -1)
        val prompted = handler(launcher)
        for ((method, params) in uses()) {
            val answer = call(prompted, method, params)
            assertFalse("$method with no policy: $answer", answer.has("error"))
        }
        coVerify(exactly = 0) { launcher.requestAuthentication(any(), any(), any(), any(), any()) }
    }

    // A software key with no row has no recorded user-authentication policy
    // to check. Only a key a desktop shared in (shareSymmetric, which writes
    // no row) legitimately has none; any other is an orphan, and its use is
    // refused rather than run with no check.
    @Test(timeout = 60_000)
    fun `a software key with no row is refused unless a desktop shared it in`() = runBlocking(Dispatchers.Default) {
        val prompted = handler(launcher)
        for ((method, params) in uses()) {
            val answer = call(prompted, method, params)
            assertEquals("$method with no row: $answer", ErrorCodes.OPERATION_DENIED, errorCode(answer))
            assertFalse("$method with no row returned a result: $answer", answer.has("result"))
        }
        coVerify(exactly = 0) { launcher.requestAuthentication(any(), any(), any(), any(), any()) }

        val shared = call(
            prompted, MethodNames.LOCAL_SYMMETRIC_ENCRYPT,
            """{"keyId":"$SHARED_AES","plaintext":"${b64("secret".toByteArray())}"}"""
        )
        assertFalse("a shared-in key with no row: $shared", shared.has("error"))
    }

    @Test(timeout = 60_000)
    fun `an exportable key made under the default settings is made, its row recording the settings policy`() {
        val request = JSONObject()
            .put("keyId", NEW_KEY)
            .put("algorithm", "AES-256")
            .put("exportable", true)
            .put("requireUserVerification", false)
        // The store on in-memory tables: a relaxed database's transaction never ends.
        // A timed test body runs on its own thread, not the tear-down's, so the
        // object mock is scoped and ended on the thread that made it.
        val tables = com.automatethethings.xkey.storage.FakeKeyPolicyTables()
        mockkObject(com.automatethethings.xkey.storage.KeyPolicyStore.Companion) {
            every { com.automatethethings.xkey.storage.KeyPolicyStore.of(any(), any(), any()) } returns
                tables.store(com.automatethethings.xkey.storage.KeyPolicyStore.KeyResolver { id, kind -> keystore.resolveKey(id, kind) })
            runBlocking(Dispatchers.Default) {
                val answer = call(handler(launcher), MethodNames.LOCAL_GENERATE_KEY, request.toString())

                assertFalse("the exportable key was made: $answer", answer.has("error"))
                verify { anyConstructed<SoftwareKeyStore>().put(any()) }
                val inserted = tables.key(NEW_KEY)
                // The default settings ask for the user on every operation.
                assertTrue("the row is a software key's: $inserted", inserted?.exportable == true)
                assertEquals("the row records the settings policy", 0, inserted?.authDurationSeconds)
            }
        }
    }

    // Settings that ask for no user verification are the mode for a device
    // with no enrolled biometric. An exportable key made under them with the
    // request's default flag records the flag (it asked for the user) and no
    // auth window; under those settings its uses ask for no check. Once the
    // settings require verification, the same key's uses ask again.
    @Test(timeout = 60_000)
    fun `an exportable key made with verification off and the default flag is used with no prompt until verification is required`() {
        val tables = com.automatethethings.xkey.storage.FakeKeyPolicyTables()
        val made = mutableMapOf<String, KeyEntity?>()
        mockkObject(com.automatethethings.xkey.storage.KeyPolicyStore.Companion) {
            every { com.automatethethings.xkey.storage.KeyPolicyStore.of(any(), any(), any()) } returns
                tables.store(com.automatethethings.xkey.storage.KeyPolicyStore.KeyResolver { id, kind -> keystore.resolveKey(id, kind) })
            runBlocking(Dispatchers.Default) {
                val maker = handler(launcher).also { it.updateSettings(uvSettings(UserVerificationPolicy.DISABLED)) }
                for ((id, algorithm) in listOf(NEW_AES to "AES-256", NEW_HMAC to "HMAC-SHA256")) {
                    val request = JSONObject().put("keyId", id).put("algorithm", algorithm).put("exportable", true)
                    val answer = call(maker, MethodNames.LOCAL_GENERATE_KEY, request.toString())
                    assertFalse("$algorithm made with verification off: $answer", answer.has("error"))
                    made[id] = tables.key(id)
                }
            }
        }
        val aes = made.getValue(NEW_AES)!!
        val hmac = made.getValue(NEW_HMAC)!!
        assertTrue("the row records the request's default flag", aes.biometricRequired && hmac.biometricRequired)
        assertEquals("the row records no auth window", -1, aes.authDurationSeconds)
        rows[SW_AES] = aes.copy(keyId = SW_AES)
        rows[SW_HMAC] = hmac.copy(keyId = SW_HMAC)

        runBlocking(Dispatchers.Default) {
            val off = handler(launcher).also { it.updateSettings(uvSettings(UserVerificationPolicy.DISABLED)) }
            for ((method, params) in uses()) {
                events.clear()
                val answer = call(off, method, params)
                assertFalse("$method with verification off: $answer", answer.has("error"))
                assertEquals("$method with verification off reads the material with no check", listOf("get"), events.toList())
            }
            coVerify(exactly = 0) { launcher.requestAuthentication(any(), any(), any(), any(), any()) }

            val required = handler(launcher).also { it.updateSettings(uvSettings(UserVerificationPolicy.REQUIRED)) }
            for ((method, params) in uses()) {
                events.clear()
                val answer = call(required, method, params)
                assertFalse("$method with verification required and the check completed: $answer", answer.has("error"))
                assertEquals("$method with verification required checks the user first", listOf("check", "get"), events.toList())
            }
        }
    }

    // A key stored with its own auth window (5 s) is used without a new check
    // only while that window, counted from the last user check, is open, and
    // only while the settings policy allows it too: a longer settings window
    // or an approved session never stretches the key's own window.
    @Test(timeout = 60_000)
    fun `a cached approval never outlasts the key's own stored auth window`() = runBlocking(Dispatchers.Default) {
        recordPolicy(biometricRequired = true, authDurationSeconds = 5)
        var now = START
        val savedClock = PqcSoftwareKeyStore.clock
        PqcSoftwareKeyStore.clock = { now }
        try {
            val modes = listOf(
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
            for ((mode, settings) in modes) {
                for ((method, params) in uses()) {
                    now = START
                    val prompted = handler(launcher, SessionAuthManager(clock = { now }))
                        .also { it.updateSettings(settings) }

                    events.clear()
                    val first = call(prompted, method, params)
                    assertFalse("$method under $mode, first use: $first", first.has("error"))
                    assertEquals("$method under $mode checks the user first", listOf("check", "get"), events.toList())

                    now = START + 4_000
                    events.clear()
                    val inside = call(prompted, method, params)
                    assertFalse("$method under $mode at 4 s: $inside", inside.has("error"))
                    assertEquals("$method under $mode at 4 s uses the open window", listOf("get"), events.toList())

                    now = START + 6_000
                    events.clear()
                    val past = call(prompted, method, params)
                    assertFalse("$method under $mode at 6 s: $past", past.has("error"))
                    assertEquals("$method under $mode at 6 s checks the user again", listOf("check", "get"), events.toList())
                }
            }
        } finally {
            PqcSoftwareKeyStore.clock = savedClock
        }
    }

    private fun uvSettings(policy: UserVerificationPolicy) = BiometricSettingsData(
        uvPolicy = policy,
        authMode = BiometricAuthMode.PER_OPERATION
    )

    private suspend fun call(handler: RequestHandler, method: String, params: String): JSONObject {
        val request = """{"jsonrpc":"2.0","id":1,"method":"$method","params":$params}"""
        return withContext(RequestHandler.servedConnection(binding, PEER, "test:connection")) {
            JSONObject(String(handler.handleRawRequest(request.toByteArray(Charsets.UTF_8)), Charsets.UTF_8))
        }
    }

    private fun errorCode(response: JSONObject): Int {
        assertTrue(response.toString(), response.has("error"))
        return response.getJSONObject("error").getInt("code")
    }

    private fun b64(bytes: ByteArray): String = Base64.getEncoder().encodeToString(bytes)

    /** iv(12) || ciphertext || tag(16), as local.symmetricEncrypt answers. */
    private fun aesGcm(key: ByteArray, plaintext: ByteArray): ByteArray {
        val iv = ByteArray(12) { 9 }
        return Cipher.getInstance("AES/GCM/NoPadding").run {
            init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, iv))
            iv + doFinal(plaintext)
        }
    }

    private companion object {
        const val SW_AES = "sw-aes-policy"
        const val SW_HMAC = "sw-hmac-policy"
        const val NEW_KEY = "sw-new-exportable"
        const val NEW_AES = "sw-new-aes-default-flag"
        const val NEW_HMAC = "sw-new-hmac-default-flag"
        const val SHARED_AES = "sw-shared-in"
        const val PEER = "aa01"
        const val START = 1_000_000L
        val MATERIAL = mapOf(
            SW_AES to ("AES-256" to ByteArray(32) { 1 }),
            SW_HMAC to ("HMAC-SHA256" to ByteArray(32) { 2 }),
            SHARED_AES to ("AES-256" to ByteArray(32) { 6 })
        )
        val SHARED_IN = setOf(SHARED_AES)
        val binding = SessionBindingProvider {
            SessionBinding(ByteArray(32) { 3 }, ByteArray(32) { 4 }, ByteArray(0))
        }
    }
}
