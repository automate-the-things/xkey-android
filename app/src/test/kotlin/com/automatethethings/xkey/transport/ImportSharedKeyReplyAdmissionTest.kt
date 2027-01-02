/*
 * Copyright (c) 2025 Automate The Things, LLC
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package com.automatethethings.xkey.transport

import android.app.KeyguardManager
import android.app.NotificationManager
import android.content.Context
import android.os.Looper
import android.util.Log
import com.automatethethings.xkey.audit.AuditLogEntity
import com.automatethethings.xkey.audit.AuditLogger
import com.automatethethings.xkey.ble.NoiseSession
import com.automatethethings.xkey.ble.NoiseTestKeyStore
import com.automatethethings.xkey.crypto.KeystoreManager
import com.automatethethings.xkey.crypto.SoftwareKey
import com.automatethethings.xkey.crypto.SoftwareKeyStore
import com.automatethethings.xkey.crypto.UserKeyKind
import com.automatethethings.xkey.protocol.ErrorCodes
import com.automatethethings.xkey.protocol.MethodNames
import com.automatethethings.xkey.protocol.RequestHandler
import com.automatethethings.xkey.remote.SharePermissionLedger
import com.automatethethings.xkey.settings.InMemorySharedPreferences
import com.automatethethings.xkey.settings.PairedDeviceRepository
import com.automatethethings.xkey.storage.XKeyDatabase
import com.automatethethings.xkey.storage.dao.KeyDao
import com.automatethethings.xkey.storage.dao.KeyPolicyDao
import com.automatethethings.xkey.storage.dao.KeySharingPolicyDao
import com.automatethethings.xkey.storage.entity.KeyEntity
import com.automatethethings.xkey.storage.entity.SharingPolicyType
import io.mockk.coEvery
import io.mockk.every
import io.mockk.just
import io.mockk.mockk
import io.mockk.mockkConstructor
import io.mockk.mockkObject
import io.mockk.mockkStatic
import io.mockk.runs
import com.automatethethings.xkey.testing.releaseMocks
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.security.KeyStore
import java.util.Base64
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicInteger
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.asCoroutineDispatcher
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.setMain
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

/**
 * A `local.importSharedKey` reply served over a stream transport (TCP and
 * USB share [StreamPairingSession]) is admitted only while the key's sharing
 * permission is unchanged since the handler decided it: a revoke that
 * commits while the reply waits for admission refuses the reply, so the
 * key's material never reaches the desktop.
 *
 * The real [RequestHandler] answers, over a real Noise session on a loopback
 * socket; only the database, the software key store and the Android edges
 * are mocked, as in ImportSharedKeyRefusalTest.
 */
@OptIn(ExperimentalCoroutinesApi::class)
class ImportSharedKeyReplyAdmissionTest {

    private lateinit var context: Context
    private lateinit var repo: PairedDeviceRepository
    private lateinit var keyDao: KeyDao
    private lateinit var handler: RequestHandler
    private lateinit var pairing: StreamPairingSession
    private lateinit var mainThread: ExecutorService
    private lateinit var listener: ServerSocket
    private val connections = ServedConnections()
    private val scope = connections.scope

    /** The exported key's id, of this test alone, so no other test's baseline hides a leak. */
    private val sharedKey = "shared-sym-${java.util.UUID.randomUUID()}"

    /** The key's sharing policy as the store holds it now. */
    @Volatile
    private var policy = SharingPolicyType.ALL_PEERS

    /** Every success=false key export record. */
    private val refusalsAudited = AtomicInteger()

    /** The error message of every success=false key export record. */
    private val refusalMessages = java.util.concurrent.CopyOnWriteArrayList<String?>()

    @Before
    fun setUp() {
        NoiseTestKeyStore.install()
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

        mockkStatic(Looper::class)
        every { Looper.getMainLooper() } returns mockk(relaxed = true)
        mockkStatic(android.util.Base64::class)
        every { android.util.Base64.encodeToString(any(), any()) } answers {
            Base64.getEncoder().encodeToString(firstArg<ByteArray>())
        }
        mockkObject(AuditLogger)
        every { AuditLogger["log"](any<AuditLogEntity>()) } answers {
            val entry = firstArg<AuditLogEntity>()
            if (!entry.success) {
                refusalMessages += entry.errorMessage
                refusalsAudited.incrementAndGet()
            }
            Unit
        }
        every { AuditLogger.logDeviceUnpaired(any(), any()) } just runs

        mainThread = Executors.newSingleThreadExecutor()
        Dispatchers.setMain(mainThread.asCoroutineDispatcher())

        keyDao = mockk(relaxed = true)
        coEvery { keyDao.getByKeyId(any()) } returns null
        coEvery { keyDao.getByKeyId(sharedKey) } answers { row(policy) }
        val policies = mockk<KeyPolicyDao>(relaxed = true) {
            coEvery { deletion(any()) } returns null
            coEvery { policyRow(any()) } returns null
        }
        val grants = mockk<KeySharingPolicyDao>(relaxed = true)
        coEvery { grants.isKeySharedWithPeer(any(), any()) } returns false
        coEvery { grants.isPeerGranted(any(), any()) } returns false
        val database = mockk<XKeyDatabase>(relaxed = true)
        every { database.keyDao() } returns keyDao
        every { database.keyPolicyDao() } returns policies
        every { database.keySharingPolicyDao() } returns grants
        mockkObject(XKeyDatabase.Companion)
        every { XKeyDatabase.getInstance(any()) } returns database

        mockkStatic(KeyStore::class)
        every { KeyStore.getInstance("AndroidKeyStore") } returns mockk(relaxed = true)
        mockkConstructor(SoftwareKeyStore::class)
        every { anyConstructed<SoftwareKeyStore>().get(any()) } returns null
        every { anyConstructed<SoftwareKeyStore>().get(sharedKey) } answers {
            SoftwareKey(
                keyId = sharedKey,
                algorithm = "AES",
                keyType = "symmetric",
                keySize = 256,
                exportable = true,
                shareable = true,
                material = secret()
            )
        }
        every { anyConstructed<SoftwareKeyStore>().contains(any()) } returns false

        context = mockk(relaxed = true)
        every { context.filesDir } returns java.nio.file.Files.createTempDirectory("xkey-files").toFile().apply { deleteOnExit() }
        every { context.applicationContext } returns context
        every { context.getSystemService(Context.KEYGUARD_SERVICE) } returns mockk<KeyguardManager>(relaxed = true)
        every { context.getSystemService(NotificationManager::class.java) } returns
            mockk<NotificationManager>(relaxed = true)

        repo = PairedDeviceRepository(InMemorySharedPreferences())
        val keystoreManager = mockk<KeystoreManager>(relaxed = true)
        every { keystoreManager.getPublicKeyPEM(any(), any(), any()) } returns null
        every { keystoreManager.exportKind(any()) } returns UserKeyKind.GENERAL
        every { keystoreManager.rowKeyKind(any(), any(), any(), any()) } returns UserKeyKind.GENERAL
        handler = RequestHandler(
            context = context,
            keystoreManager = keystoreManager,
            biometricLauncher = null,
            sessionAuthManager = null,
            pairedDeviceRepository = repo
        )
        pairing = StreamPairingSession(
            requestHandler = handler,
            messageRouter = null,
            pairingCallback = null,
            pairedDeviceRepository = repo,
            transportLabel = "TEST",
        )
        connections.track(pairing)
        listener = ServerSocket(0, 1, InetAddress.getLoopbackAddress())
    }

    @After
    fun tearDown() {
        connections.end()
        listener.close()
        Dispatchers.resetMain()
        mainThread.shutdownNow()
        releaseMocks()
    }

    /** The key is shared with every peer: the reply carries its material. */
    @Test
    fun aGrantedExportReplyCarriesTheMaterial() = runBlocking<Unit> {
        val desktop = connectPaired()

        val reply = withContext(Dispatchers.IO) { desktop.request(MethodNames.LOCAL_IMPORT_SHARED_KEY, 1, params()) }

        assertEquals(Base64.getEncoder().encodeToString(secret()), reply.getJSONObject("result").getString("wrapped_key"))
    }

    /**
     * The handler decided and built the reply while the key was shared; the
     * key is made private while the reply waits for admission. Admission
     * refuses the reply: the desktop gets a denial, never the material, and
     * the connection goes on.
     */
    @Test
    fun anExportReplyWhoseKeyTurnsPrivateBeforeAdmissionCarriesNoMaterial() = runBlocking<Unit> {
        val desktop = connectPaired()
        revokeOnce { pairing.beforeAdmissionForTest = it }

        val reply = withContext(Dispatchers.IO) { desktop.request(MethodNames.LOCAL_IMPORT_SHARED_KEY, 1, params()) }
        pairing.beforeAdmissionForTest = null

        assertNoMaterial(reply)
        assertEquals("the held reply must be denied: $reply", ErrorCodes.OPERATION_DENIED, reply.optJSONObject("error")?.optInt("code"))
        assertEquals("the denial answers the request", 1, reply.optInt("id"))
        assertConnectionGoesOn(desktop)
    }

    /**
     * The revoke commits while the reply waits for the connection's send
     * lock: admission still refuses it.
     */
    @Test
    fun anExportReplyRevokedWhileWaitingOnTheSendLockCarriesNoMaterial() = runBlocking<Unit> {
        val desktop = connectPaired()
        revokeOnce { pairing.beforeSendLockForTest = it }

        val reply = withContext(Dispatchers.IO) { desktop.request(MethodNames.LOCAL_IMPORT_SHARED_KEY, 1, params()) }
        pairing.beforeSendLockForTest = null

        assertNoMaterial(reply)
        assertEquals("the held reply must be denied: $reply", ErrorCodes.OPERATION_DENIED, reply.optJSONObject("error")?.optInt("code"))
        assertConnectionGoesOn(desktop)
    }

    /**
     * A revoke that commits after the reply was admitted does not refuse it:
     * the reply was sent under the permission it was decided with.
     */
    @Test
    fun aRevokeAfterAdmissionDoesNotRefuseTheReply() = runBlocking<Unit> {
        val desktop = connectPaired()
        revokeOnce { pairing.afterAdmissionForTest = it }

        val reply = withContext(Dispatchers.IO) { desktop.request(MethodNames.LOCAL_IMPORT_SHARED_KEY, 1, params()) }
        pairing.afterAdmissionForTest = null

        assertEquals(Base64.getEncoder().encodeToString(secret()), reply.getJSONObject("result").getString("wrapped_key"))
        assertEquals("an admitted reply is not audited as refused", 0, refusalsAudited.get())
    }

    /** A reply refused at admission leaves a refused key export record. */
    @Test
    fun aReplyRefusedAtAdmissionIsAuditedAsRefused() = runBlocking<Unit> {
        val desktop = connectPaired()
        revokeOnce { pairing.beforeAdmissionForTest = it }

        withContext(Dispatchers.IO) { desktop.request(MethodNames.LOCAL_IMPORT_SHARED_KEY, 1, params()) }
        pairing.beforeAdmissionForTest = null

        assertEquals("one refused export record: $refusalMessages", 1, refusalsAudited.get())
        assertTrue(
            "the record names the revoke: $refusalMessages",
            refusalMessages.single()?.contains("revoked before the reply was sent") == true
        )
    }

    /** The ledger holds no baseline once a reply was sent or refused. */
    @Test
    fun theLedgerRetainsNothingAfterASentOrRefusedReply() = runBlocking<Unit> {
        val before = SharePermissionLedger.retainedKeyCount()
        val desktop = connectPaired()

        withContext(Dispatchers.IO) { desktop.request(MethodNames.LOCAL_IMPORT_SHARED_KEY, 1, params()) }
        assertEquals("a sent reply leaves no baseline", before, SharePermissionLedger.retainedKeyCount())

        revokeOnce { pairing.beforeAdmissionForTest = it }
        withContext(Dispatchers.IO) { desktop.request(MethodNames.LOCAL_IMPORT_SHARED_KEY, 2, params()) }
        pairing.beforeAdmissionForTest = null
        assertEquals("a refused reply leaves no baseline", before, SharePermissionLedger.retainedKeyCount())
    }

    /**
     * A handler call outside a transport's reply scope cannot export: the
     * reply could not be checked at admission, so the handler refuses.
     */
    @Test
    fun anExportOutsideAReplyScopeIsRefused() = runBlocking<Unit> {
        val peer = "bb22".repeat(16)
        repo.addDevice(peer, "direct")

        val raw = withContext(
            RequestHandler.servedConnection(
                com.automatethethings.xkey.protocol.SessionBindingProvider { null },
                peer,
                "test:direct"
            )
        ) {
            handler.handleRawRequest(
                com.automatethethings.xkey.protocol.Request(
                    id = 7,
                    method = MethodNames.LOCAL_IMPORT_SHARED_KEY,
                    params = params()
                ).toJson()
            )
        }
        val reply = JSONObject(String(raw, Charsets.UTF_8))

        assertNoMaterial(reply)
        assertEquals("an unscoped export must be denied: $reply", ErrorCodes.OPERATION_DENIED, reply.optJSONObject("error")?.optInt("code"))
    }

    private fun params() = JSONObject().put("key_id", sharedKey)

    /**
     * Installs, through [install], a hook that on its first call makes the key
     * private through the sharing ledger, as every app writer does.
     */
    private fun revokeOnce(install: (suspend () -> Unit) -> Unit) {
        val done = CompletableDeferred<Unit>()
        install {
            if (done.complete(Unit)) {
                SharePermissionLedger.revoking(sharedKey) { policy = SharingPolicyType.PRIVATE }
            }
        }
    }

    private fun assertNoMaterial(reply: JSONObject) {
        val text = reply.toString()
        assertFalse("wrapped_key reached the desktop after the revoke: $text", "wrapped_key" in text)
        assertFalse("the key's material reached the desktop", Base64.getEncoder().encodeToString(secret()) in text)
    }

    /** A later request on the same connection is still answered. */
    private suspend fun assertConnectionGoesOn(desktop: DesktopPeer) {
        val next = withContext(Dispatchers.IO) { desktop.request(MethodNames.LOCAL_IMPORT_SHARED_KEY, 2, params()) }
        assertEquals("the connection must go on after a refused reply: $next", 2, next.optInt("id"))
        assertEquals(ErrorCodes.OPERATION_DENIED, next.optJSONObject("error")?.optInt("code"))
    }

    /** Pairs a desktop, connects it, completes the handshake and waits for the session. */
    private suspend fun connectPaired(): DesktopPeer {
        val socket = Socket(listener.inetAddress, listener.localPort)
        val desktop = DesktopPeer(socket)
        repo.addDevice(desktop.publicKeyHex, "desktop")
        val accepted = connections.track(listener.accept())
        val noise = NoiseSession().also { it.loadStaticKey(context) }
        val connected = CompletableDeferred<Unit>()
        scope.launch {
            runCatching {
                pairing.serve(
                    input = accepted.getInputStream(),
                    output = accepted.getOutputStream(),
                    noiseSession = noise,
                    connectionId = "test:${java.util.UUID.randomUUID()}",
                    isActive = { !accepted.isClosed },
                    onConnected = { connected.complete(Unit) },
                )
            }
            accepted.close()
        }
        withContext(Dispatchers.IO) { desktop.handshake() }
        withTimeout(TIMEOUT_MS) { connected.await() }
        return desktop
    }

    private fun row(policy: SharingPolicyType) = KeyEntity(
        keyId = sharedKey,
        keyType = "symmetric",
        algorithm = "AES",
        label = sharedKey,
        keySizeBits = 256,
        exportable = true,
        shareable = true,
        sharingPolicy = policy,
        source = "software"
    )

    private companion object {
        const val TIMEOUT_MS = 10_000L

        fun secret() = ByteArray(32) { (0x40 + it).toByte() }
    }
}
