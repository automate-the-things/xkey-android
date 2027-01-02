// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Copyright (c) 2025 Jeremy Hahn
 * Copyright (c) 2025 Automate The Things, LLC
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
import androidx.biometric.BiometricManager
import androidx.datastore.preferences.core.PreferenceDataStoreFactory
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.core.stringPreferencesKey
import com.automatethethings.xkey.enterprise.EffectivePolicy
import com.automatethethings.xkey.policy.PhonePolicy
import com.automatethethings.xkey.settings.BiometricSettingsRepository
import java.time.Duration
import kotlinx.coroutines.flow.flowOf
import com.automatethethings.xkey.auth.BiometricActivityLauncher
import com.automatethethings.xkey.auth.SessionAuthManager
import com.automatethethings.xkey.crypto.KeystoreManager
import com.automatethethings.xkey.crypto.UserCancelledException
import com.automatethethings.xkey.crypto.UserKeyKind
import com.automatethethings.xkey.settings.UserVerificationPolicy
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
import io.mockk.spyk
import com.automatethethings.xkey.testing.releaseMocks
import java.security.KeyStore
import java.util.Base64
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.async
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
 * The app's prompt binds only a Signature, so an AES key or an RSA encryption
 * key bound to each use could never be used.
 * `local.generateKey` refuses such a key before any prompt, key or row; a
 * time-window setting still generates it, and EC keys are never refused.
 *
 * In the mode PER_SESSION a generation the user verified approves its
 * connection, and a key made then gets a use window within the session length.
 */
@OptIn(ExperimentalCoroutinesApi::class)
class PerOperationKeyGenerationTest {

    @get:Rule
    val tmp = TemporaryFolder()

    private lateinit var handler: RequestHandler
    private lateinit var keystore: KeystoreManager
    private lateinit var policies: KeyPolicyDao
    private lateinit var launcher: BiometricActivityLauncher
    private lateinit var keyDao: KeyDao
    private lateinit var sessions: SessionAuthManager
    private var now = 1_000L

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

        keyDao = mockk(relaxed = true)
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
        coEvery { keystore.generateKeyWithAuthDuration(any(), any(), any()) } returns ByteArray(77) { 2 }
        every { keystore.getAttestationChain(any(), any()) } returns null
        // The passkey that sign() uses; the Keystore's own window is open.
        every { keystore.soleKind("credential-1") } returns UserKeyKind.CREDENTIAL
        every { keystore.resolveKeystoreAlias(any(), any()) } answers { "xkey_credential_${firstArg<String>()}" }
        every { keystore.publicKeyDERAt(any(), any()) } returns ByteArray(91) { 3 }
        coEvery { keystore.signWithoutBiometric(any(), any(), any()) } returns ByteArray(64) { 7 }
        coEvery { keystore.signApproved(any(), any(), any(), any()) } returns ByteArray(64) { 7 }
        launcher = mockk(relaxed = true)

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

        sessions = spyk(SessionAuthManager(clock = { now }))
        handler = RequestHandler(
            context = context,
            keystoreManager = keystore,
            biometricLauncher = launcher,
            sessionAuthManager = sessions,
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

    @Test
    fun `a generation the user verified approves its connection for the session's length`() = runTest {
        handler.updateSettings(perSession(HOUR_S))
        assertFalse(generateEc().has("error"))
        assertPrompts(1)

        now += HOUR_S * 1000L - 1
        assertFalse(sign().has("error"))
        assertPrompts(1)

        sign("test:other")
        assertPrompts(2)

        now += 1
        sign()
        assertPrompts(3)
    }

    @Test
    fun `a generation with no verification asked approves nothing`() = runTest {
        handler.updateSettings(perSession(HOUR_S))
        assertFalse(generateEc(verify = false).has("error"))
        assertPrompts(0)

        sign()
        assertPrompts(1)
    }

    @Test
    fun `a generation with verification turned off approves nothing`() = runTest {
        handler.updateSettings(perSession(HOUR_S).copy(uvPolicy = UserVerificationPolicy.DISABLED))
        assertFalse(generateEc().has("error"))
        assertPrompts(0)

        handler.updateSettings(perSession(HOUR_S))
        sign()
        assertPrompts(1)
    }

    @Test
    fun `a cancelled generation approves nothing`() = runTest {
        handler.updateSettings(perSession(HOUR_S))
        coEvery { launcher.requestAuthentication(any(), any(), any(), any(), any()) } throws UserCancelledException()
        assertTrue(generateEc().has("error"))
        assertPrompts(1)

        coEvery { launcher.requestAuthentication(any(), any(), any(), any(), any()) } returns Unit
        sign()
        assertPrompts(2)
    }

    @Test
    fun `a generation does not open the time window`() = runTest {
        handler.updateSettings(BiometricSettingsData(authMode = BiometricAuthMode.TIME_WINDOW))
        assertFalse(generateEc().has("error"))
        assertPrompts(1)

        sign()
        assertPrompts(2)
    }

    @Test
    fun `a session approved by a generation opens no time window for another connection`() = runTest {
        handler.updateSettings(perSession(HOUR_S))
        assertFalse(generateEc().has("error"))
        assertPrompts(1)

        handler.updateSettings(BiometricSettingsData(authMode = BiometricAuthMode.TIME_WINDOW))

        sign("test:other")
        assertPrompts(2)
    }

    @Test
    fun `a passkey registration the user verified approves its connection only`() = runTest {
        handler.updateSettings(perSession(HOUR_S))
        assertFalse(register().has("error"))
        assertPrompts(1)

        sign()
        assertPrompts(1)
        sign("test:other")
        assertPrompts(2)

        now += HOUR_S * 1000L
        sign()
        assertPrompts(3)
    }

    @Test
    fun `a passkey registration the user did not verify approves nothing`() = runTest {
        handler.updateSettings(perSession(HOUR_S))
        assertFalse(register(verify = false).has("error"))
        assertPrompts(0)
        sign()
        assertPrompts(1)

        coEvery { launcher.requestAuthentication(any(), any(), any(), any(), any()) } throws UserCancelledException()
        assertTrue(register(connection = "test:other").has("error"))
        assertPrompts(2)
        coEvery { launcher.requestAuthentication(any(), any(), any(), any(), any()) } returns Unit
        sign("test:other")
        assertPrompts(3)
    }

    @Test
    fun `a passkey registration opens no time window`() = runTest {
        handler.updateSettings(BiometricSettingsData(authMode = BiometricAuthMode.TIME_WINDOW))
        assertFalse(register().has("error"))
        assertPrompts(1)
        sign()
        assertPrompts(2)

        now += HOUR_S * 1000L
        handler.updateSettings(perSession(HOUR_S))
        assertFalse(register(connection = "test:registering").has("error"))
        assertPrompts(3)
        handler.updateSettings(BiometricSettingsData(authMode = BiometricAuthMode.TIME_WINDOW))
        sign()
        assertPrompts(4)
    }

    @Test
    fun `a prompt answered while the mode changes approves no session`() = runTest {
        val shown = CompletableDeferred<Unit>()
        val answer = CompletableDeferred<Unit>()
        onSignaturePrompt {
            shown.complete(Unit)
            answer.await()
        }
        // The user answers once the ended sessions are gone and before the new mode is out.
        every { sessions.dropEndedSessions(any()) } answers {
            callOriginal()
            answer.complete(Unit)
        }

        val signing = async { sign() }
        shown.await()
        handler.updateSettings(perSession(HOUR_S))
        signing.await()
        assertPrompts(0)

        sign()
        assertPrompts(1)
        sign()
        assertPrompts(1)
    }

    @Test
    fun `a prompt answered before the mode changes and recorded after it approves no session`() = runTest {
        var answered = false
        onSignaturePrompt { answered = true }
        // The key's row is read again after the prompt, before it is recorded.
        coEvery { keyDao.getByKeyId(any()) } answers {
            if (answered) {
                answered = false
                handler.updateSettings(perSession(HOUR_S))
            }
            null
        }

        sign()
        assertPrompts(0)

        sign()
        assertPrompts(1)
    }

    @Test
    fun `a session that began again while a prompt was open is not approved by it`() = runTest {
        handler.updateSettings(perSession(HOUR_S))
        coEvery { launcher.requestAuthentication(any(), any(), any(), any(), any()) } answers {
            handler.updateSettings(perSession(HOUR_S).copy(uvPolicy = UserVerificationPolicy.DISABLED))
            handler.updateSettings(perSession(HOUR_S))
        }
        sign()
        assertPrompts(1)

        coEvery { launcher.requestAuthentication(any(), any(), any(), any(), any()) } returns Unit
        sign()
        assertPrompts(2)
    }

    @Test
    fun `a generation whose prompt began in another mode approves no session`() = runTest {
        for ((made, method) in listOf<suspend () -> JSONObject>({ generateEc() }, { register() }).withIndex()) {
            handler.updateSettings(BiometricSettingsData(authMode = BiometricAuthMode.TIME_WINDOW))
            coEvery { launcher.requestAuthentication(any(), any(), any(), any(), any()) } answers {
                handler.updateSettings(perSession(HOUR_S))
            }
            assertFalse(method().has("error"))
            assertPrompts(2 * made + 1)

            coEvery { launcher.requestAuthentication(any(), any(), any(), any(), any()) } returns Unit
            sign()
            assertPrompts(2 * made + 2)
        }
    }

    @Test
    fun `a prompt answered in another mode still opens the time window`() = runTest {
        onSignaturePrompt {}
        sign()
        assertPrompts(0)

        handler.updateSettings(BiometricSettingsData(authMode = BiometricAuthMode.TIME_WINDOW))
        sign("test:other")
        assertPrompts(0)
    }

    @Test
    fun `a key made after a limit arrived with the prompt takes the window of the limit`() = runTest {
        limitArrivesWithThePrompt()
        assertFalse(generateEc().has("error"))

        coVerify(exactly = 1) { keystore.generateKeyForAlgorithm("ec", any(), 90, any(), any()) }
        coVerify(exactly = 1) { policies.insertKey(match { it.keyId == "ec" && it.authDurationSeconds == 90 }) }
    }

    @Test
    fun `a passkey made after a limit arrived with the prompt takes the window of the limit`() = runTest {
        limitArrivesWithThePrompt()
        assertFalse(register().has("error"))

        coVerify(exactly = 1) { keystore.generateKeyWithAuthDuration("made", 90, any()) }
    }

    /** A session of an hour whose next prompt ends with a limit of 90 seconds in force. */
    private suspend fun limitArrivesWithThePrompt() {
        val limit = limited(90)
        handler.updateSettings(perSession(HOUR_S))
        coEvery { launcher.requestAuthentication(any(), any(), any(), any(), any()) } answers {
            handler.updateSettings(limit)
        }
    }

    @Test
    fun `an AES key whose prompt ends under verification for each use is refused`() = runTest {
        handler.updateSettings(BiometricSettingsData(authMode = BiometricAuthMode.TIME_WINDOW))
        coEvery { launcher.requestAuthentication(any(), any(), any(), any(), any()) } answers {
            handler.updateSettings(BiometricSettingsData(authMode = BiometricAuthMode.PER_OPERATION))
        }

        val response = generate("""{"keyId":"aes","algorithm":${CoseAlgorithms.A256GCM},"keyType":"secret"}""")

        assertError(ErrorCodes.INVALID_PARAMS, response)
        assertPrompts(1)
        coVerify(exactly = 0) { keystore.generateSymmetricKey(any(), any(), any()) }
        coVerify(exactly = 0) { policies.insertKey(any()) }
    }

    @Test
    fun `an approval that ran out before the length was changed asks again`() = runTest {
        for ((changes, later) in listOf(8 * HOUR_S, null).withIndex()) {
            handler.updateSettings(perSession(HOUR_S))
            sign("test:$later")
            now += HOUR_S * 1000L

            handler.updateSettings(perSession(later))

            sign("test:$later")
            assertPrompts(2 * (changes + 1))
        }
    }

    @Test
    fun `under a limit below five minutes a reconnect asks again and the limit ends the session`() = runTest {
        handler.updateSettings(limited(90))
        sign("test:first")
        assertPrompts(1)

        now += 1_000
        sign("test:reconnected")
        assertPrompts(2)

        now += 89_999
        sign("test:reconnected")
        assertPrompts(2)
        now += 1
        sign("test:reconnected")
        assertPrompts(3)
    }

    @Test
    fun `a key made in a session gets a use window within the limit`() = runTest {
        for ((settings, window) in listOf(
            limited(90) to 90,
            limited(299) to 299,
            perSession(null) to 300,
            perSession(HOUR_S) to 300,
        )) {
            handler.updateSettings(settings)
            val id = "ec-$window-${settings.sessionLengthSeconds}"
            val made = generate("""{"keyId":"$id","algorithm":${CoseAlgorithms.ES256},"keyType":"signing"}""")

            assertFalse(made.toString(), made.has("error"))
            coVerify(exactly = 1) { keystore.generateKeyForAlgorithm(id, any(), window, any(), any()) }
        }
    }

    /** The settings that a stored "Per session" gives under a limit of [seconds]. */
    private suspend fun limited(seconds: Long): BiometricSettingsData {
        val policy = mockk<EffectivePolicy.Applied>(relaxed = true)
        every { policy.policy.phone } returns PhonePolicy(phoneAuthTimeWindowMax = Duration.ofSeconds(seconds))
        val store = PreferenceDataStoreFactory.create { tmp.root.resolve("limit-$seconds.preferences_pb") }
        store.edit { it[stringPreferencesKey("auth_mode")] = BiometricAuthMode.PER_SESSION.name }
        return BiometricSettingsRepository(store, flowOf(policy)).getSettings()
    }

    private fun perSession(seconds: Int?) =
        BiometricSettingsData(authMode = BiometricAuthMode.PER_SESSION, sessionLengthSeconds = seconds)

    private suspend fun generateEc(verify: Boolean = true): JSONObject = generate(
        """{"keyId":"ec","algorithm":${CoseAlgorithms.ES256},"keyType":"signing","requireUserVerification":$verify}"""
    )

    /** Registers a passkey with the base `generateKey`. */
    private suspend fun register(verify: Boolean = true, connection: String = CONNECTION): JSONObject = serve(
        MethodNames.GENERATE_KEY,
        """{"credentialId":"made","algorithm":${CoseAlgorithms.ES256},"requireUserVerification":$verify}""",
        connection
    )

    /** Signs with a passkey on [connection], asking for verification. */
    private suspend fun sign(connection: String = CONNECTION): JSONObject {
        val hash = Base64.getEncoder().encodeToString(ByteArray(32) { 1 })
        return serve(
            MethodNames.SIGN,
            """{"credentialId":"credential-1","dataHash":"$hash","userVerificationRequired":true}""",
            connection
        ).also { assertFalse(it.toString(), it.has("error")) }
    }

    /** Runs [answer] while the prompt that signs is open; it then gives a signature. */
    private fun onSignaturePrompt(answer: suspend () -> Unit) {
        coEvery {
            launcher.requestCryptoSignatureOnTurn(any(), any(), any(), any(), any(), any(), any(), any())
        } coAnswers {
            secondArg<suspend () -> ByteArray>().invoke()
            answer()
            ByteArray(64) { 7 }
        }
    }

    /** Counts the prompts that carry no signature. */
    private fun assertPrompts(count: Int) =
        coVerify(exactly = count) { launcher.requestAuthentication(any(), any(), any(), any(), any()) }

    private fun assertError(code: Int, response: JSONObject) {
        val error = response.optJSONObject("error")
        assertEquals(response.toString(), code, error?.getInt("code"))
    }

    private fun device(): PairedDeviceData = mockk(relaxed = true) {
        every { deviceName } returns "Desktop"
        every { requireAttestationForKeyUse } returns false
    }

    private suspend fun generate(params: String): JSONObject = serve(MethodNames.LOCAL_GENERATE_KEY, params, CONNECTION)

    private suspend fun serve(method: String, params: String, connection: String): JSONObject =
        withContext(RequestHandler.servedConnection(binding, PEER, connection)) {
            val request = """{"id":1,"method":"$method","params":$params}"""
            JSONObject(String(handler.handleRawRequest(request.toByteArray(Charsets.UTF_8)), Charsets.UTF_8))
        }

    private companion object {
        const val PEER = "aa01"
        const val CONNECTION = "test:connection"
        const val HOUR_S = 3600
        val binding = SessionBindingProvider {
            SessionBinding(ByteArray(32) { 3 }, ByteArray(32) { 4 }, ByteArray(0))
        }
    }
}
