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
package com.automatethethings.xkey.ble

import android.app.KeyguardManager
import android.app.NotificationManager
import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothGattCharacteristic
import android.bluetooth.BluetoothGattServer
import android.bluetooth.BluetoothGattServerCallback
import android.bluetooth.BluetoothProfile
import android.content.Context
import android.os.Looper
import android.util.Base64
import android.util.Log
import com.automatethethings.xkey.audit.AuditLogDao
import com.automatethethings.xkey.audit.AuditLogger
import com.automatethethings.xkey.crypto.KeystoreManager
import com.automatethethings.xkey.crypto.SoftwareKeyStore
import com.automatethethings.xkey.crypto.UserKeyKind
import com.automatethethings.xkey.enterprise.EffectivePolicy
import com.automatethethings.xkey.enterprise.appliedPolicy
import com.automatethethings.xkey.enterprise.enterprisePolicyFlow
import com.automatethethings.xkey.enterprise.noEnterprisePolicy
import com.automatethethings.xkey.enterprise.policyOf
import com.automatethethings.xkey.policy.PhonePolicy
import com.automatethethings.xkey.protocol.ErrorCodes
import com.automatethethings.xkey.protocol.MethodNames
import com.automatethethings.xkey.protocol.RequestHandler
import com.automatethethings.xkey.remote.BidirectionalMessageRouter
import com.automatethethings.xkey.settings.CertificateAuthoritySource
import com.automatethethings.xkey.settings.TrustedComputingSettingsData
import com.automatethethings.xkey.settings.TrustedComputingSettingsRepository
import com.automatethethings.xkey.storage.XKeyDatabase
import com.automatethethings.xkey.storage.dao.KeyDao
import com.automatethethings.xkey.storage.dao.KeyPolicyDao
import com.automatethethings.xkey.storage.entity.KeyEntity
import com.automatethethings.xkey.testing.ReleaseMocks
import com.automatethethings.xkey.testing.ThreadWait
import io.mockk.coEvery
import io.mockk.every
import io.mockk.mockk
import io.mockk.mockkConstructor
import io.mockk.mockkObject
import io.mockk.mockkStatic
import io.mockk.verify
import java.security.KeyStore
import java.security.SecureRandom
import java.security.Security
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicReference
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.test.UnconfinedTestDispatcher
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.setMain
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test

/**
 * The check of a desktop at an operation it asks for over BLE. The desktop is
 * simulated with a software TPM; its frames go through the server's own GATT
 * callback, and the real [RequestHandler] and stores decide.
 *
 * An operation the desktop's requirements cover waits, when its recorded check
 * is not enough, for the desktop's answer to one request on the same session.
 */
@OptIn(ExperimentalCoroutinesApi::class)
@Suppress("DEPRECATION")
class GattServerDesktopCheckTest {

    private companion object {
        const val ADDRESS = "AA:BB:CC:DD:EE:FF"
        const val KEY = "hw-ec"
        const val ACCEPTED_MINUTES = 5

        /** The operation the tests ask for; the key use requirement covers it. */
        const val OPERATION = MethodNames.LOCAL_GET_PUBLIC_KEY
        const val OPERATION_PARAMS = """{"keyId":"$KEY","format":"der"}"""

        fun ByteArray.hex(): String = joinToString("") { "%02x".format(it) }
    }

    @get:Rule
    val releaseMocks = ReleaseMocks()

    private lateinit var context: Context
    private lateinit var keystore: KeystoreManager
    private lateinit var gatt: BluetoothGattServer
    private lateinit var device: BluetoothDevice
    private lateinit var controlPoint: BluetoothGattCharacteristic
    private lateinit var server: GattServer

    /** Where the server reads the enterprise policy unless a test replaces it. */
    private lateinit var policyOfTheApp: () -> Flow<EffectivePolicy>
    private lateinit var signals: TrackingDispatcher
    private lateinit var link: NoiseInitiatorSession
    private lateinit var keyHex: String
    private lateinit var desktop: EnrolledDesktop
    private var settings = TrustedComputingSettingsData(
        enabled = true, caSource = CertificateAuthoritySource.THIS_DEVICE
    )
    private var addedProvider = false

    /** Every fragment the server sent, and how many of its messages the desktop has read. */
    private val fragments = CopyOnWriteArrayList<ByteArray>()
    private var read = 0

    /** The params of every request the phone sent the desktop. */
    private val asked = mutableListOf<JSONObject>()
    private var nextId = 1_000L

    @Suppress("UNCHECKED_CAST")
    private fun <T> audit(name: String): AtomicReference<T?> =
        AuditLogger::class.java.getDeclaredField(name).apply { isAccessible = true }.get(AuditLogger) as AtomicReference<T?>

    @Before
    fun setUp() {
        addedProvider = Security.addProvider(BouncyCastleProvider()) != -1
        NoiseTestKeyStore.install()
        mockAndroid()
        mockKeys()

        link = NoiseInitiatorSession(ByteArray(32).also { SecureRandom().nextBytes(it) })
        keyHex = link.getLocalStaticPublicKey().hex()
        desktop = EnrolledDesktop(keyHex)
        setRequirements(forKeyUse = true)

        val handler = RequestHandler(
            context = context,
            keystoreManager = keystore,
            biometricLauncher = null,
            sessionAuthManager = null,
            pairedDeviceRepository = desktop.paired,
            pinManager = mockk(relaxed = true),
            trustedComputingSettings = { TrustedComputingSettingsData() }
        )
        val tcSettings = mockk<TrustedComputingSettingsRepository>()
        coEvery { tcSettings.getSettings() } answers { settings }
        server = GattServer(
            context,
            handler,
            messageRouter = BidirectionalMessageRouter(handler),
            pairingCallback = mockk(),
            pairedDeviceRepository = desktop.paired,
            trustedComputingSettingsRepository = tcSettings,
            enrolledDeviceRepository = desktop.enrolled,
        )
        policyOfTheApp = server.enterprisePolicy
        server.enterprisePolicy = { noEnterprisePolicy() }
        signals = trackScope(server)
        setField("gattServer", gatt)
        val response = mockk<BluetoothGattCharacteristic>(relaxed = true)
        every { response.setValue(any<ByteArray>()) } answers {
            fragments.add(firstArg<ByteArray>().copyOf())
            true
        }
        setField("responseCharacteristic", response)
    }

    @After
    fun tearDown() {
        server.destroy()
        awaitScopeFinished(server)
        audit<AuditLogDao>("daoRef").set(null)
        audit<CoroutineScope>("scopeRef").set(null)
        Dispatchers.resetMain()
        if (addedProvider) Security.removeProvider(BouncyCastleProvider.PROVIDER_NAME)
    }

    // ---------------------------------------------------------------------
    // The recorded check
    // ---------------------------------------------------------------------

    @Test
    fun `a check within the accepted age serves the operation and sends nothing`() {
        desktop.enroll()
        desktop.recordCheck(recordedCheckDate(ACCEPTED_MINUTES - 1))

        assertServed(operation())

        assertEquals("nothing is asked", 0, asked.size)
        assertKeyUses(1)
    }

    // ---------------------------------------------------------------------
    // A new check at the operation
    // ---------------------------------------------------------------------

    @Test
    fun `an operation with an older check waits for one new check on its own session and is served`() {
        desktop.enroll()
        desktop.recordCheck(recordedCheckDate(ACCEPTED_MINUTES + 1))
        val before = recordedCheckDate(minutes = 0)

        assertServed(operation())

        assertEquals("one request", 1, asked.size)
        assertEquals("a 32-byte nonce", 32, nonceOf(asked.single()).size)
        assertTrue("the new check is recorded", desktop.stored.lastAttestationTime!! >= before)
        assertKeyUses(1)

        assertServed(operation())
        assertEquals("the recorded check covers the next operation", 1, asked.size)
    }

    @Test
    fun `an operation with no check recorded in this pairing is served on a new one`() {
        desktop.enroll()
        desktop.recordCheck(recordedCheckDate(1))
        desktop.pairAgain()
        setRequirements(forKeyUse = true)
        desktop.enroll()

        assertServed(operation())

        assertEquals("one request", 1, asked.size)
        assertKeyUses(1)
    }

    @Test
    fun `an operation whose new check is not verified is refused`() {
        listOf<Pair<String, (JSONObject) -> JSONObject>>(
            "another TPM's quote" to { p -> JSONObject().put("result", desktop.quoteFor(p, from = EnrolledDesktop.otherTpm)) },
            "a result that is not an object" to { _ -> JSONObject().put("result", "tpm") }
        ).forEach { (what, answer) ->
            desktop.enroll()
            desktop.recordCheck(recordedCheckDate(ACCEPTED_MINUTES + 1))
            asked.clear()

            assertRefused(what, operation(answer = answer))

            assertEquals("$what: one request", 1, asked.size)
            assertEquals("$what: no check is left", null, desktop.stored.lastAttestationTime)
        }
        assertKeyUses(0)
    }

    /** The server reads the policy where the app does. */
    @Test
    fun `an operation of a desktop whose PCR bank the policy does not allow is refused and asks nothing`() {
        mockkStatic("com.automatethethings.xkey.enterprise.EnterprisePolicyFlowKt")
        every { enterprisePolicyFlow(context) } returns
            policyOf(appliedPolicy(PhonePolicy(allowedPcrBanks = setOf("sha384"))))
        server.enterprisePolicy = policyOfTheApp
        desktop.enroll()
        desktop.recordCheck(recordedCheckDate(ACCEPTED_MINUTES + 1))

        assertRefused("SHA-384 alone is allowed", operation())

        assertEquals("nothing is asked", 0, asked.size)
        assertEquals("no check is left", null, desktop.stored.lastAttestationTime)
        assertEquals(
            "quote bank sha256 is not allowed by the policy (allowed: sha384)",
            desktop.stored.lastRejectedCheckReason
        )
        assertKeyUses(0)
    }

    @Test
    fun `an operation whose new check fails is refused and the earlier check stays`() {
        desktop.enroll()
        val earlier = recordedCheckDate(ACCEPTED_MINUTES + 1)
        desktop.recordCheck(earlier)

        val answer = operation { JSONObject().put("error", JSONObject().put("code", -32010).put("message", "no TPM")) }

        assertRefused("an error answer", answer)
        assertEquals("one request", 1, asked.size)
        assertEquals(earlier, desktop.stored.lastAttestationTime)
        assertKeyUses(0)
    }

    @Test
    fun `an operation whose desktop is unpaired while the check waits is not answered and uses no key`() {
        desktop.enroll()
        send(OPERATION, OPERATION_PARAMS)
        assertEquals(MethodNames.REMOTE_GET_ATTESTATION_QUOTE, nextMessage().getString("method"))

        desktop.paired.removeDevice(keyHex)
        ThreadWait.until("the session ends") { getField<NoiseSession?>("noiseSession") == null }
        server.destroy()
        awaitScopeFinished(server)

        assertEquals("nothing follows the request", read, messages().size)
        assertKeyUses(0)
    }

    // ---------------------------------------------------------------------
    // A fresh check at every operation
    // ---------------------------------------------------------------------

    @Test
    fun `with a fresh check at every operation each one sends its own request with its own nonce`() {
        desktop.enroll()
        desktop.recordCheck(recordedCheckDate(minutes = 0))
        setRequirements(forKeyUse = true, freshCheck = true)

        assertServed(operation())
        assertServed(operation())

        assertEquals("one request for each operation", 2, asked.size)
        assertNotEquals(asked[0].getString("nonce"), asked[1].getString("nonce"))
        assertKeyUses(2)
    }

    // ---------------------------------------------------------------------
    // Nothing is asked
    // ---------------------------------------------------------------------

    @Test
    fun `an operation the requirements do not cover sends no request`() {
        desktop.enroll()
        listOf(false, true).forEach { freshCheck ->
            setRequirements(forKeyUse = false, freshCheck = freshCheck)
            assertServed(operation())
        }

        setRequirements(forKeyUse = true, freshCheck = true)
        assertServed(operation(MethodNames.PING, "{}"))

        assertEquals("nothing is asked", 0, asked.size)
    }

    @Test
    fun `with a server configured no request is sent`() {
        desktop.enroll()
        settings = settings.copy(
            caSource = CertificateAuthoritySource.XKMS, xkmsEndpoint = "https://xkms.example.com"
        )

        assertRefused("no recent check", operation())
        desktop.recordCheck(recordedCheckDate(1))
        setRequirements(forKeyUse = true, freshCheck = true)
        assertRefused("a fresh check at every operation", operation())

        assertEquals("nothing is asked", 0, asked.size)
        assertKeyUses(0)
    }

    @Test
    fun `a desktop that never enrolled is sent no request`() {
        assertRefused("never enrolled", operation())

        assertEquals("nothing is asked", 0, asked.size)
        assertKeyUses(0)
    }

    // ---------------------------------------------------------------------
    // The simulated desktop
    // ---------------------------------------------------------------------

    /**
     * Asks the phone for [method] and answers each request the phone sends
     * meanwhile with [answer], given its params, until the operation is
     * answered. Returns that answer; nothing else may follow it.
     */
    private fun operation(
        method: String = OPERATION,
        params: String = OPERATION_PARAMS,
        answer: (JSONObject) -> JSONObject = { JSONObject().put("result", desktop.quoteFor(it)) }
    ): JSONObject {
        val id = send(method, params)
        while (true) {
            val message = nextMessage()
            if (!message.has("method")) {
                assertEquals("the operation's own answer: $message", id, message.getLong("id"))
                assertEquals("nothing else is sent", read, messages().size)
                return message
            }
            assertEquals(MethodNames.REMOTE_GET_ATTESTATION_QUOTE, message.getString("method"))
            val request = message.getJSONObject("params")
            asked += request
            write(answer(request).put("jsonrpc", "2.0").put("id", message.get("id")))
        }
    }

    /** Sends a request over the session, which the first one opens. Returns its id. */
    private fun send(method: String, params: String): Long {
        if (getField<NoiseSession?>("noiseSession") == null) runBlocking { connect() }
        val id = nextId++
        write(JSONObject().put("jsonrpc", "2.0").put("id", id).put("method", method).put("params", JSONObject(params)))
        return id
    }

    private fun nextMessage(): JSONObject {
        ThreadWait.until("message ${read + 1} reaches the desktop") { messages().size > read }
        return JSONObject(String(link.decrypt(messages()[read++]), Charsets.UTF_8))
    }

    /** The complete encrypted messages the server sent so far. */
    private fun messages(): List<ByteArray> {
        val reassembler = FragmentReassembler()
        return fragments.mapNotNull { reassembler.addFragment(it) }
    }

    private fun write(message: JSONObject) {
        Fragmenter(200).fragment(link.encrypt(message.toString().toByteArray())).forEach {
            callback.onCharacteristicWriteRequest(device, 1, controlPoint, false, false, 0, it)
        }
    }

    private fun nonceOf(params: JSONObject): ByteArray =
        java.util.Base64.getDecoder().decode(params.getString("nonce"))

    // ---------------------------------------------------------------------
    // Helpers
    // ---------------------------------------------------------------------

    /** Stores the desktop's settings: whether key use needs a check, and which. */
    private fun setRequirements(forKeyUse: Boolean, freshCheck: Boolean = false) {
        desktop.paired.updateDeviceSettings(
            keyHex,
            requireAttestationForKeyUse = forKeyUse,
            requireAttestationForKeyAttestation = true,
            attestationGracePeriodMinutes = ACCEPTED_MINUTES,
            freshCheckForEveryOperation = freshCheck
        )
    }

    private fun assertServed(answer: JSONObject) {
        assertFalse("$answer", answer.has("error"))
        assertTrue("$answer", answer.has("result"))
    }

    private fun assertRefused(what: String, answer: JSONObject) {
        assertEquals(
            "$what: $answer", ErrorCodes.DEVICE_ATTESTATION_REQUIRED, answer.optJSONObject("error")?.getInt("code")
        )
    }

    private fun assertKeyUses(count: Int) = verify(exactly = count) { keystore.getPublicKeyDER(KEY, any(), any()) }

    private fun mockAndroid() {
        mockkStatic(Log::class)
        every { Log.v(any(), any<String>()) } returns 0
        every { Log.d(any(), any<String>()) } returns 0
        every { Log.i(any(), any<String>()) } returns 0
        every { Log.w(any(), any<String>()) } returns 0
        every { Log.e(any(), any<String>()) } returns 0
        every { Log.d(any(), any<String>(), any()) } returns 0
        every { Log.i(any(), any<String>(), any()) } returns 0
        every { Log.w(any(), any<String>(), any()) } returns 0
        every { Log.e(any(), any<String>(), any()) } returns 0
        mockkStatic(Base64::class)
        every { Base64.encodeToString(any(), any()) } answers { java.util.Base64.getEncoder().encodeToString(firstArg()) }
        every { Base64.decode(any<String>(), any()) } answers { java.util.Base64.getDecoder().decode(firstArg<String>()) }
        mockkStatic(Looper::class)
        every { Looper.getMainLooper() } returns mockk(relaxed = true)
        Dispatchers.setMain(UnconfinedTestDispatcher())

        context = mockk(relaxed = true)
        every { context.applicationContext } returns context
        every { context.getSystemService(Context.KEYGUARD_SERVICE) } returns mockk<KeyguardManager>(relaxed = true)
        every { context.getSystemService(NotificationManager::class.java) } returns mockk<NotificationManager>(relaxed = true)

        gatt = mockk(relaxed = true)
        every { gatt.notifyCharacteristicChanged(any(), any(), any()) } returns true
        device = mockk(relaxed = true)
        every { device.address } returns ADDRESS
        controlPoint = mockk(relaxed = true)
        every { controlPoint.uuid } returns GattServer.CONTROL_POINT_UUID
    }

    /** One hardware key the desktop may use, and stores that hold nothing else. */
    private fun mockKeys() {
        val keyDao = mockk<KeyDao>(relaxed = true)
        coEvery { keyDao.getByKeyId(any()) } returns null
        coEvery { keyDao.getByKeyId(KEY) } returns KeyEntity(
            keyId = KEY, keyType = "signing", algorithm = "ES256", label = "ec", keySizeBits = 256, source = "local"
        )
        val database = mockk<XKeyDatabase>(relaxed = true)
        every { database.keyDao() } returns keyDao
        every { database.keyPolicyDao() } returns mockk<KeyPolicyDao>(relaxed = true) {
            coEvery { deletion(any()) } returns null
            coEvery { policyRow(any()) } returns null
        }
        mockkObject(XKeyDatabase.Companion)
        every { XKeyDatabase.getInstance(any()) } returns database
        audit<AuditLogDao>("daoRef").set(mockk(relaxed = true))
        audit<CoroutineScope>("scopeRef").set(CoroutineScope(Dispatchers.Unconfined))

        // SoftwareKeyStore's default cipher opens AndroidKeyStore on construction.
        mockkStatic(KeyStore::class)
        every { KeyStore.getInstance("AndroidKeyStore") } returns mockk(relaxed = true)
        mockkConstructor(SoftwareKeyStore::class)
        every { anyConstructed<SoftwareKeyStore>().get(any()) } returns null

        keystore = mockk(relaxed = true)
        every { keystore.exportKind(any()) } returns UserKeyKind.GENERAL
        every { keystore.rowKeyKind(any(), any(), any(), any()) } returns UserKeyKind.GENERAL
        every { keystore.getPublicKeyDER(KEY, any(), any()) } returns ByteArray(91) { 0x45 }
        every { keystore.getCOSEPublicKey(KEY, any()) } returns ByteArray(77) { 0x46 }
    }

    /** Installs a confirmed session with the paired desktop, as a completed connection leaves it. */
    private suspend fun connect() {
        val session = NoiseSession().also { it.loadStaticKey(context) }
        val msg2 = session.processHandshakeMessage(link.createHandshakeMessage1())
            ?: throw AssertionError("the responder produced no msg2")
        link.processHandshakeMessage2(msg2)
        session.processHandshakeMessage(link.createHandshakeMessage3())
        link.finalizeHandshake()

        callback.onConnectionStateChange(device, 0, BluetoothProfile.STATE_CONNECTED)
        signals.eventually("the connect is handled") { server.connectionState.value == ConnectionState.Connecting }
        setField("connectedDevice", device)
        setField("noiseSession", session)
        setField("establishedSession", session)
        setField("remotePublicKeyHex", keyHex)
        setField("authenticatedPeerKeyHex", keyHex)
        setField("identityExchangeComplete", true)
        setField("pairingConfirmed", true)
        getField<ConcurrentHashMap<String, Int>>("deviceMtu")[ADDRESS] = 247
        getField<ConcurrentHashMap<String, FragmentReassembler>>("fragmentBuffer")[ADDRESS] = FragmentReassembler()
        getField<ConcurrentHashMap<String, Boolean>>("notificationEnabled")[ADDRESS] = true
        getField<ConcurrentHashMap<String, CompletableDeferred<Unit>>>("notificationReady")[ADDRESS] =
            CompletableDeferred(Unit)
        getField<MutableStateFlow<ConnectionState>>("_connectionState").value =
            ConnectionState.Connected("desk", ADDRESS)
    }

    private val callback: BluetoothGattServerCallback
        get() = getField("gattCallback")

    private fun setField(name: String, value: Any?) {
        GattServer::class.java.getDeclaredField(name).apply { isAccessible = true }.set(server, value)
    }

    @Suppress("UNCHECKED_CAST")
    private fun <T> getField(name: String): T =
        GattServer::class.java.getDeclaredField(name).apply { isAccessible = true }.get(server) as T
}
