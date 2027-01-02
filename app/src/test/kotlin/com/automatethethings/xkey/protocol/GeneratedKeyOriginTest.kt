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
import com.automatethethings.xkey.ble.NoiseSession
import com.automatethethings.xkey.ble.NoiseTestKeyStore
import com.automatethethings.xkey.crypto.KeySecurityLevel
import com.automatethethings.xkey.crypto.KeystoreManager
import com.automatethethings.xkey.crypto.SoftwareKeyStore
import com.automatethethings.xkey.remote.BidirectionalMessageRouter
import com.automatethethings.xkey.settings.BiometricAuthMode
import com.automatethethings.xkey.settings.BiometricSettingsData
import com.automatethethings.xkey.settings.DeviceLookup
import com.automatethethings.xkey.settings.InMemorySharedPreferences
import com.automatethethings.xkey.settings.PairedDeviceData
import com.automatethethings.xkey.settings.PairedDeviceRepository
import com.automatethethings.xkey.storage.KeyPolicyStore
import com.automatethethings.xkey.storage.XKeyDatabase
import com.automatethethings.xkey.storage.dao.KeyDao
import com.automatethethings.xkey.storage.dao.KeyPolicyDao
import com.automatethethings.xkey.storage.entity.KeyEntity
import com.automatethethings.xkey.tcp.TcpHsmServer
import com.automatethethings.xkey.testing.ReleaseMocks
import com.automatethethings.xkey.transport.DesktopPeer
import com.automatethethings.xkey.transport.ServedConnections
import com.automatethethings.xkey.transport.StreamPairingSession
import com.automatethethings.xkey.usb.UsbAccessoryServer
import io.mockk.coEvery
import io.mockk.every
import io.mockk.just
import io.mockk.mockk
import io.mockk.mockkConstructor
import io.mockk.mockkObject
import io.mockk.mockkStatic
import io.mockk.runs
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.util.concurrent.ConcurrentHashMap
import kotlin.coroutines.CoroutineContext
import kotlin.coroutines.EmptyCoroutineContext
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.test.UnconfinedTestDispatcher
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.test.setMain
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

/**
 * The `source` stored with a `local.generateKey` key is the origin of the
 * session its request arrived on, for each kind of key row: "remote_usb" over
 * USB, "remote_ble" over Bluetooth, over TCP and for a request with no session.
 */
@OptIn(ExperimentalCoroutinesApi::class)
class GeneratedKeyOriginTest {

    @get:Rule
    val releaseMocks = ReleaseMocks()

    @get:Rule
    val tmp = TemporaryFolder()

    private lateinit var context: Context
    private lateinit var handler: RequestHandler

    /** The source of each stored row, by key id. */
    private val sources = ConcurrentHashMap<String, String>()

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
        NoiseTestKeyStore.install()

        val keyDao = mockk<KeyDao>(relaxed = true)
        coEvery { keyDao.getByKeyId(any()) } returns null
        val policies = mockk<KeyPolicyDao>(relaxed = true)
        coEvery { policies.deletion(any()) } returns null
        coEvery { policies.policyRow(any()) } returns null
        coEvery { policies.insertKey(any()) } answers {
            val row = firstArg<KeyEntity>()
            sources[row.keyId] = row.source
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

        // An exportable key is held here, not in the Keystore.
        mockkConstructor(SoftwareKeyStore::class)
        every { anyConstructed<SoftwareKeyStore>().get(any()) } returns null
        every { anyConstructed<SoftwareKeyStore>().contains(any()) } returns false
        every { anyConstructed<SoftwareKeyStore>().put(any()) } just runs

        val keystore = mockk<KeystoreManager>(relaxed = true)
        coEvery { keystore.generateKeyForAlgorithm(any(), any(), any(), any(), any()) } returns EC_SPKI
        every { keystore.generateMlDsaKey(any(), any(), any(), any(), any()) } returns ByteArray(32) { 7 }
        every { keystore.generalKeySecurityLevel(any()) } returns KeySecurityLevel.TEE

        context = mockk(relaxed = true)
        every { context.filesDir } returns tmp.root
        every { context.applicationContext } returns context
        every { context.getSystemService(Context.KEYGUARD_SERVICE) } returns mockk<KeyguardManager>(relaxed = true)
        every { context.getSystemService(NotificationManager::class.java) } returns
            mockk<NotificationManager>(relaxed = true)
        mockkStatic(BiometricManager::class)
        every { BiometricManager.from(any()) } returns mockk(relaxed = true)
        val device = mockk<PairedDeviceData>(relaxed = true) {
            every { deviceName } returns "Desktop"
            every { requireAttestationForKeyUse } returns false
        }
        val pairedDevices = mockk<PairedDeviceRepository>()
        every { pairedDevices.lookupDevice(any()) } returns DeviceLookup.Paired(device)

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
    fun tearDown() = Dispatchers.resetMain()

    @Test
    fun `a symmetric key made over USB is stored as remote_usb`() = assertStored("AES-256", "remote_usb", USB)

    @Test
    fun `an asymmetric key made over USB is stored as remote_usb`() = assertStored("ES256", "remote_usb", USB)

    @Test
    fun `an ML-DSA key made over USB is stored as remote_usb`() = assertStored("ML-DSA-65", "remote_usb", USB)

    @Test
    fun `a symmetric key made on a default session is stored as remote_ble`() =
        assertStored("AES-256", "remote_ble", DEFAULT)

    @Test
    fun `an asymmetric key made on a default session is stored as remote_ble`() =
        assertStored("ES256", "remote_ble", DEFAULT)

    @Test
    fun `an ML-DSA key made on a default session is stored as remote_ble`() =
        assertStored("ML-DSA-65", "remote_ble", DEFAULT)

    @Test
    fun `an exportable AES key made over USB is stored as remote_usb`() =
        assertStored("AES-256", "remote_usb", USB, exportable = true)

    @Test
    fun `an exportable HMAC key made over USB is stored as remote_usb`() =
        assertStored("HMAC-SHA256", "remote_usb", USB, exportable = true)

    @Test
    fun `an exportable AES key made on a default session is stored as remote_ble`() =
        assertStored("AES-256", "remote_ble", DEFAULT, exportable = true)

    @Test
    fun `an exportable HMAC key made on a default session is stored as remote_ble`() =
        assertStored("HMAC-SHA256", "remote_ble", DEFAULT, exportable = true)

    @Test
    fun `a key made by a request with no session is stored as remote_ble`() =
        assertStored("ES256", "remote_ble", EmptyCoroutineContext)

    @Test
    fun `a key made on a session the phone opened is stored as remote_ble`() = runTest {
        val request = JSONObject()
            .put("jsonrpc", "2.0")
            .put("id", 1)
            .put("method", MethodNames.LOCAL_GENERATE_KEY)
            .put("params", params("ES256"))
        assertMade(JSONObject(String(handler.handleRawRequest(request.toString().toByteArray(), binding, PEER))))
        assertEquals("remote_ble", sources[KEY_ID])
    }

    @Test
    fun `a desktop on the USB server makes keys stored as remote_usb`() {
        val repo = PairedDeviceRepository(InMemorySharedPreferences())
        val server = UsbAccessoryServer(
            requestHandler = handler,
            messageRouter = BidirectionalMessageRouter(handler),
            pairedDeviceRepository = repo,
            detachWatcher = mockk(relaxed = true),
        )
        assertStoredThrough(pairingSessionOf(server), repo, "remote_usb")
    }

    @Test
    fun `a desktop on the TCP server makes keys stored as remote_ble`() {
        val repo = PairedDeviceRepository(InMemorySharedPreferences())
        val server = TcpHsmServer(
            requestHandler = handler,
            messageRouter = BidirectionalMessageRouter(handler),
            pairedDeviceRepository = repo,
        )
        assertStoredThrough(pairingSessionOf(server), repo, "remote_ble")
    }

    private fun assertStored(
        algorithm: String,
        source: String,
        session: CoroutineContext,
        exportable: Boolean = false
    ) = runTest {
        val request = JSONObject()
            .put("jsonrpc", "2.0")
            .put("id", 1)
            .put("method", MethodNames.LOCAL_GENERATE_KEY)
            .put("params", params(algorithm).put("exportable", exportable))
        assertMade(withContext(session) { JSONObject(String(handler.handleRawRequest(request.toString().toByteArray()))) })
        assertEquals(source, sources[KEY_ID])
    }

    /** A paired desktop completes the handshake on [pairing] over loopback and makes one key of each kind. */
    private fun assertStoredThrough(pairing: StreamPairingSession, repo: PairedDeviceRepository, source: String) {
        val connections = ServedConnections()
        try {
            ServerSocket(0, 1, InetAddress.getLoopbackAddress()).use { listener ->
                DesktopPeer(Socket(listener.inetAddress, listener.localPort).apply { soTimeout = TIMEOUT_MS }).use { desktop ->
                    repo.addDevice(desktop.publicKeyHex, "desktop")
                    val accepted = connections.track(listener.accept())
                    val connected = CompletableDeferred<Unit>()
                    connections.scope.launch {
                        pairing.serve(
                            input = accepted.getInputStream(),
                            output = accepted.getOutputStream(),
                            noiseSession = NoiseSession().also { it.loadStaticKey(context) },
                            connectionId = "test:desktop",
                            isActive = { !accepted.isClosed },
                            onConnected = { connected.complete(Unit) },
                        )
                    }
                    desktop.handshake()
                    runBlocking { withTimeout(TIMEOUT_MS.toLong()) { connected.await() } }

                    for (algorithm in listOf("AES-256", "ES256", "ML-DSA-65")) {
                        sources.clear()
                        assertMade(desktop.request(MethodNames.LOCAL_GENERATE_KEY, params = params(algorithm)))
                        assertEquals(algorithm, source, sources[KEY_ID])
                    }
                }
            }
        } finally {
            connections.end()
        }
    }

    /** The session [server] built for its connections, with the origin it chose. */
    private fun pairingSessionOf(server: Any): StreamPairingSession =
        server.javaClass.getDeclaredField("pairingSession").apply { isAccessible = true }.get(server) as StreamPairingSession

    private fun params(algorithm: String): JSONObject = JSONObject()
        .put("keyId", KEY_ID)
        .put("algorithm", algorithm)
        .put("requireUserVerification", false)

    private fun assertMade(response: JSONObject) = assertFalse(response.toString(), response.has("error"))

    private companion object {
        const val PEER = "aa01"
        const val KEY_ID = "k"
        const val TIMEOUT_MS = 10_000

        /** A real P-256 SubjectPublicKeyInfo. */
        val EC_SPKI: ByteArray = KeyPairGenerator.getInstance("EC").apply { initialize(256) }
            .generateKeyPair().public.encoded

        val binding = SessionBindingProvider {
            SessionBinding(ByteArray(32) { 3 }, ByteArray(32) { 4 }, ByteArray(0))
        }

        val USB = RequestHandler.servedConnection(
            binding, PEER, "test:usb", keySource = RequestHandler.KEY_SOURCE_REMOTE_USB
        )
        val DEFAULT = RequestHandler.servedConnection(binding, PEER, "test:default")
    }
}
