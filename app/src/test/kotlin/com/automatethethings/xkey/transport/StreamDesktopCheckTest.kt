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
package com.automatethethings.xkey.transport

import android.app.KeyguardManager
import android.app.NotificationManager
import android.content.Context
import android.os.Looper
import android.util.Base64
import android.util.Log
import com.automatethethings.xkey.audit.AuditLogDao
import com.automatethethings.xkey.audit.AuditLogger
import com.automatethethings.xkey.ble.EnrolledDesktop
import com.automatethethings.xkey.ble.EnrollmentRequester
import com.automatethethings.xkey.ble.NoiseInitiatorSession
import com.automatethethings.xkey.ble.NoiseSession
import com.automatethethings.xkey.ble.NoiseTestKeyStore
import com.automatethethings.xkey.ble.recordedCheckDate
import com.automatethethings.xkey.crypto.KeystoreManager
import com.automatethethings.xkey.crypto.SoftwareKeyStore
import com.automatethethings.xkey.crypto.UserKeyKind
import com.automatethethings.xkey.policy.PhonePolicy
import com.automatethethings.xkey.protocol.AttestationHelper
import com.automatethethings.xkey.protocol.ErrorCodes
import com.automatethethings.xkey.protocol.MethodNames
import com.automatethethings.xkey.protocol.RequestHandler
import com.automatethethings.xkey.remote.BidirectionalMessageRouter
import com.automatethethings.xkey.settings.DeviceLookup
import com.automatethethings.xkey.settings.TrustedComputingSettingsData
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
import java.io.IOException
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.security.KeyStore
import java.security.SecureRandom
import java.security.Security
import java.util.UUID
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.asCoroutineDispatcher
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.setMain
import kotlinx.coroutines.withTimeout
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test

/**
 * The check of a desktop at an operation it asks for over a stream transport,
 * TCP or USB. The desktop is simulated with a software TPM behind a paired
 * session on loopback; the real [RequestHandler], [AttestationHelper] and
 * stores decide.
 *
 * An operation the desktop's requirements cover waits, when its recorded check
 * is not enough, for the desktop's answer to one request on its own connection.
 */
@OptIn(ExperimentalCoroutinesApi::class)
class StreamDesktopCheckTest {

    @get:Rule
    val releaseMocks = ReleaseMocks()

    private lateinit var context: Context
    private lateinit var keystore: KeystoreManager
    private lateinit var handler: RequestHandler
    private lateinit var router: BidirectionalMessageRouter
    private lateinit var mainThread: ExecutorService
    private lateinit var listener: ServerSocket
    private lateinit var desktop: EnrolledDesktop
    private lateinit var checks: AttestationHelper
    private val privateKey = ByteArray(32).also { SecureRandom().nextBytes(it) }

    /** Read first in [setUp], after the log and the key store are mocked. */
    private val keyHex by lazy {
        NoiseInitiatorSession(privateKey).getLocalStaticPublicKey().joinToString("") { "%02x".format(it) }
    }
    private val connections = ServedConnections()
    private var serverConfigured = false
    private var addedProvider = false

    @Suppress("UNCHECKED_CAST")
    private fun <T> audit(name: String): AtomicReference<T?> =
        AuditLogger::class.java.getDeclaredField(name).apply { isAccessible = true }.get(AuditLogger) as AtomicReference<T?>

    @Before
    fun setUp() {
        addedProvider = Security.addProvider(BouncyCastleProvider()) != -1
        NoiseTestKeyStore.install()
        mockAndroid()
        mockKeys()

        desktop = EnrolledDesktop(keyHex)
        setRequirements(forKeyUse = true)
        checks = AttestationHelper(
            pairedDevices = { desktop.paired },
            enrolledDevices = { desktop.enrolled },
            serverConfigured = { serverConfigured },
            allowedPcrBanks = { PhonePolicy.PCR_BANKS }
        )
        handler = RequestHandler(
            context = context,
            keystoreManager = keystore,
            biometricLauncher = null,
            sessionAuthManager = null,
            pairedDeviceRepository = desktop.paired,
            pinManager = mockk(relaxed = true),
            trustedComputingSettings = { TrustedComputingSettingsData() }
        )
        router = BidirectionalMessageRouter(handler)
        listener = ServerSocket(0, 2, InetAddress.getLoopbackAddress())
    }

    @After
    fun tearDown() {
        connections.end()
        listener.close()
        audit<AuditLogDao>("daoRef").set(null)
        audit<CoroutineScope>("scopeRef").set(null)
        Dispatchers.resetMain()
        mainThread.shutdownNow()
        if (addedProvider) Security.removeProvider(BouncyCastleProvider.PROVIDER_NAME)
    }

    // ---------------------------------------------------------------------
    // The recorded check
    // ---------------------------------------------------------------------

    @Test
    fun `a check within the accepted age serves the operation and sends nothing`() {
        desktop.enroll()
        desktop.recordCheck(recordedCheckDate(ACCEPTED_MINUTES - 1))
        val peer = connect()

        assertServed(peer.operation())

        assertEquals("nothing is asked", 0, peer.asked.size)
        assertKeyUses(1)
    }

    // ---------------------------------------------------------------------
    // A new check at the operation
    // ---------------------------------------------------------------------

    @Test
    fun `an operation with an older check waits for one new check on its own connection and is served`() {
        desktop.enroll()
        desktop.recordCheck(recordedCheckDate(ACCEPTED_MINUTES + 1))
        val before = recordedCheckDate(minutes = 0)
        val other = connect()
        val peer = connect()

        assertServed(peer.operation())

        assertEquals("one request", 1, peer.asked.size)
        val nonce = java.util.Base64.getDecoder().decode(peer.asked.single().getString("nonce"))
        assertEquals("a 32-byte nonce", 32, nonce.size)
        assertTrue("the new check is recorded", desktop.stored.lastAttestationTime!! >= before)
        assertKeyUses(1)

        assertServed(peer.operation())
        assertEquals("the recorded check covers the next operation", 1, peer.asked.size)
        other.desktop.assertNoFrame()
    }

    @Test
    fun `an operation with no check recorded or one dated later than now is served on a new one`() {
        desktop.enroll()
        desktop.recordCheck(recordedCheckDate(1))
        desktop.pairAgain()
        setRequirements(forKeyUse = true)
        desktop.enroll()
        assertNull(desktop.stored.lastAttestationTime)
        val peer = connect()

        assertServed(peer.operation())
        assertEquals("no check recorded: one request", 1, peer.asked.size)

        desktop.recordCheck(recordedCheckDate(minutes = -2))
        assertServed(peer.operation())
        assertEquals("a later date: one more request", 2, peer.asked.size)
        assertKeyUses(2)
    }

    @Test
    fun `an operation whose new check is not verified is refused`() {
        desktop.enroll()
        val peer = connect()
        listOf<Pair<String, (JSONObject) -> JSONObject>>(
            "another TPM's quote" to { p -> result(desktop.quoteFor(p, from = EnrolledDesktop.otherTpm)) },
            "a result that is not an object" to { _ -> result("tpm") }
        ).forEachIndexed { i, (what, answer) ->
            desktop.enroll()
            desktop.recordCheck(recordedCheckDate(ACCEPTED_MINUTES + 1))

            assertRefused(what, peer.operation(answer))

            assertEquals("$what: one request", i + 1, peer.asked.size)
            assertNull("$what: no check is left", desktop.stored.lastAttestationTime)
        }
        assertKeyUses(0)
    }

    @Test
    fun `an operation whose desktop answers with an error is refused and the earlier check stays`() {
        desktop.enroll()
        val earlier = recordedCheckDate(ACCEPTED_MINUTES + 1)
        desktop.recordCheck(earlier)
        val peer = connect()

        val answer = peer.operation {
            JSONObject().put("error", JSONObject().put("code", -32010).put("message", "no TPM"))
        }

        assertRefused("an error answer", answer)
        assertEquals("one request", 1, peer.asked.size)
        assertEquals(earlier, desktop.stored.lastAttestationTime)
        assertKeyUses(0)
    }

    @Test
    fun `an operation whose desktop does not answer in time is refused and the earlier check stays`() {
        desktop.enroll()
        val earlier = recordedCheckDate(ACCEPTED_MINUTES + 1)
        desktop.recordCheck(earlier)
        val peer = connect(session().also { it.checkRequestTimeoutMs = 0 })

        peer.send()
        val request = peer.nextQuoteRequest()

        assertRefused("no answer", peer.desktop.readEncrypted())
        assertEquals("nothing waits for the answer any more", 0, pendingResponses().size)

        // An answer that comes too late settles nothing, and the session goes on.
        peer.answer(request, result(desktop.quoteFor(request.getJSONObject("params"))))
        peer.send()
        peer.nextQuoteRequest()
        assertRefused("no answer to the next one", peer.desktop.readEncrypted())
        assertEquals(earlier, desktop.stored.lastAttestationTime)
        assertKeyUses(0)
    }

    @Test
    fun `an operation refused on one connection leaves the next one its own check`() {
        desktop.enroll()
        val peer = connect()
        assertRefused("no TPM", peer.operation { JSONObject().put("error", JSONObject().put("code", -32010).put("message", "no TPM")) })

        assertServed(peer.operation())

        assertEquals("one request for each", 2, peer.asked.size)
        assertKeyUses(1)
    }

    // ---------------------------------------------------------------------
    // Two connections of one desktop
    // ---------------------------------------------------------------------

    @Test
    fun `operations on two connections share the check one of them asks for`() {
        desktop.enroll()
        val carrying = connect()
        val waiting = connect()
        carrying.send()
        val request = carrying.nextQuoteRequest()
        waiting.send()
        awaitWaiters(2)

        carrying.answer(request, result(desktop.quoteFor(request.getJSONObject("params"))))

        assertServed(carrying.desktop.readEncrypted())
        assertServed(waiting.desktop.readEncrypted())
        assertKeyUses(2)
    }

    @Test
    fun `the end of the connection a check runs on refuses every operation that waits for it`() {
        desktop.enroll()
        val earlier = recordedCheckDate(ACCEPTED_MINUTES + 1)
        desktop.recordCheck(earlier)
        val carrying = connect()
        val waiting = connect()
        carrying.send()
        carrying.nextQuoteRequest()
        waiting.send()
        awaitWaiters(2)

        carrying.close()

        assertRefused("the connection ended", waiting.desktop.readEncrypted())
        ThreadWait.until("nobody waits any more") { handler.desktopCheckWaitersForTest(keyHex) == 0 }
        assertEquals("the earlier check stays", earlier, desktop.stored.lastAttestationTime)
        assertEquals("nothing waits for the answer any more", 0, pendingResponses().size)
        assertKeyUses(0)

        assertServed(waiting.operation())
        assertEquals("the next operation asks on its own connection", 1, waiting.asked.size)
    }

    // ---------------------------------------------------------------------
    // A check that ends between the first look at the record and the new check
    // ---------------------------------------------------------------------

    @Test
    fun `an operation is served by a check that ended after it first looked and sends nothing`() {
        desktop.enroll()
        desktop.recordCheck(recordedCheckDate(ACCEPTED_MINUTES + 1))
        val peer = connect()
        val between = onceAfterFirstLook { desktop.recordCheck(recordedCheckDate(1)) }

        assertServed(peer.operation())

        assertTrue("the check ended in between", between.get())
        assertEquals("nothing is asked", 0, peer.asked.size)
        assertKeyUses(1)
    }

    @Test
    fun `a fresh check at every operation asks also when a check ended after the first look`() {
        desktop.enroll()
        desktop.recordCheck(recordedCheckDate(ACCEPTED_MINUTES + 1))
        setRequirements(forKeyUse = true, freshCheck = true)
        val peer = connect()
        val between = onceAfterFirstLook { desktop.recordCheck(recordedCheckDate(1)) }

        assertServed(peer.operation())

        assertTrue("the check ended in between", between.get())
        assertEquals("one request", 1, peer.asked.size)
    }

    @Test
    fun `an operation asks when the fresh check was chosen after the first look`() {
        desktop.enroll()
        desktop.recordCheck(recordedCheckDate(ACCEPTED_MINUTES + 1))
        val peer = connect()
        val between = onceAfterFirstLook {
            desktop.recordCheck(recordedCheckDate(1))
            setRequirements(forKeyUse = true, freshCheck = true)
        }

        assertServed(peer.operation())

        assertTrue("the choice was made in between", between.get())
        assertEquals("one request", 1, peer.asked.size)
    }

    @Test
    fun `an operation asks when only the accepted age grew after the first look`() {
        desktop.enroll()
        desktop.recordCheck(recordedCheckDate(ACCEPTED_MINUTES + 1))
        val peer = connect()
        val between = onceAfterFirstLook { setRequirements(forKeyUse = true, minutes = ACCEPTED_MINUTES * 4) }

        assertServed(peer.operation())

        assertTrue("the age grew in between", between.get())
        assertEquals("one request", 1, peer.asked.size)
    }

    @Test
    fun `an operation asks when the record cannot be read a second time`() {
        desktop.enroll()
        desktop.recordCheck(recordedCheckDate(ACCEPTED_MINUTES + 1))
        val peer = connect()
        val unreadable = AtomicBoolean(false)
        val between = onceAfterFirstLook {
            desktop.recordCheck(recordedCheckDate(1))
            unreadable.set(true)
        }
        every { desktop.paired.lookupDevice(any()) } answers {
            if (unreadable.getAndSet(false)) DeviceLookup.Unreadable(IOException("unreadable")) else callOriginal()
        }

        assertServed(peer.operation())

        assertTrue("the check ended in between", between.get())
        assertFalse("the second read failed", unreadable.get())
        assertEquals("one request", 1, peer.asked.size)
    }

    @Test
    fun `a check the user asks for runs also when another one ended just before it`() {
        desktop.enroll()
        desktop.recordCheck(recordedCheckDate(ACCEPTED_MINUTES + 1))
        val between = onceAfterFirstLook { desktop.recordCheck(recordedCheckDate(1)) }
        val outcome = AttestationHelper.AttestationResult.Verified(recordedCheckDate(0))
        var runs = 0
        val check: suspend () -> AttestationHelper.AttestationResult = { runs++; outcome }

        assertEquals(outcome, runBlocking { handler.checkDesktopNow(desktop.stored, check) })
        assertTrue("the other check ended in between", between.get())
        assertEquals("the check ran", 1, runs)

        assertEquals(outcome, runBlocking { handler.checkDesktopNow(desktop.stored, check) })
        assertEquals("it runs again with a recent check recorded", 2, runs)
    }

    /**
     * Runs [change] once, when the next check looks up the desktop's pairing:
     * the record was read by then and the new check is not registered yet.
     * Returns whether it ran.
     */
    private fun onceAfterFirstLook(change: () -> Unit): AtomicBoolean {
        val ran = AtomicBoolean(false)
        mockkObject(desktop.paired)
        every { desktop.paired.pairingGeneration(any()) } answers {
            // Set first: the change can ask for the pairing itself.
            if (ran.compareAndSet(false, true)) change()
            callOriginal()
        }
        return ran
    }

    // ---------------------------------------------------------------------
    // A fresh check at every operation
    // ---------------------------------------------------------------------

    @Test
    fun `with a fresh check at every operation each one sends its own request with its own nonce`() {
        desktop.enroll()
        desktop.recordCheck(recordedCheckDate(minutes = 0))
        setRequirements(forKeyUse = true, freshCheck = true)
        val first = connect()
        val second = connect()

        first.send()
        val request = first.nextQuoteRequest()
        assertServed(second.operation())
        first.answer(request, result(desktop.quoteFor(request.getJSONObject("params"))))
        assertServed(first.desktop.readEncrypted())
        assertServed(first.operation())

        assertEquals("one request for the second connection's", 1, second.asked.size)
        assertEquals("one for the first's next", 1, first.asked.size)
        val nonces = listOf(request.getJSONObject("params"), second.asked.single(), first.asked.single())
            .map { it.getString("nonce") }
        assertEquals("$nonces", 3, nonces.toSet().size)
        assertKeyUses(3)
    }

    // ---------------------------------------------------------------------
    // Nothing is asked
    // ---------------------------------------------------------------------

    @Test
    fun `an operation the requirements do not cover sends no request`() {
        desktop.enroll()
        val peer = connect()
        listOf(false, true).forEach { freshCheck ->
            setRequirements(forKeyUse = false, freshCheck = freshCheck)
            assertServed(peer.operation())
        }

        assertEquals("nothing is asked", 0, peer.asked.size)
    }

    @Test
    fun `with a server configured no request is sent`() {
        desktop.enroll()
        serverConfigured = true
        val peer = connect()

        assertRefused("no recent check", peer.operation())
        desktop.recordCheck(recordedCheckDate(1))
        setRequirements(forKeyUse = true, freshCheck = true)
        assertRefused("a fresh check at every operation", peer.operation())

        assertEquals("nothing is asked", 0, peer.asked.size)
        assertKeyUses(0)
    }

    @Test
    fun `a desktop that completed no ceremony is sent no request`() {
        val peer = connect()

        assertRefused("never enrolled", peer.operation())

        assertEquals("nothing is asked", 0, peer.asked.size)
        peer.desktop.assertNoFrame()
        assertKeyUses(0)
    }

    @Test
    fun `a session that cannot make a check refuses the operation and sends no request`() {
        desktop.enroll()
        val sessions = mapOf(
            "no way to check" to session(check = null),
            "no router for the answer" to session(messageRouter = null)
        )
        sessions.forEach { (what, session) ->
            val peer = connect(session)
            assertRefused(what, peer.operation())
            assertEquals("$what: nothing is asked", 0, peer.asked.size)
        }
        assertKeyUses(0)
    }

    // ---------------------------------------------------------------------
    // The simulated desktop
    // ---------------------------------------------------------------------

    private fun session(
        messageRouter: BidirectionalMessageRouter? = router,
        check: (suspend (String, EnrollmentRequester) -> AttestationHelper.AttestationResult)? = checks::checkDesktop
    ) = StreamPairingSession(
        requestHandler = handler,
        messageRouter = messageRouter,
        pairingCallback = null,
        pairedDeviceRepository = desktop.paired,
        transportLabel = "TEST",
        checkDesktop = check
    )

    /** Connects the paired desktop over loopback, on a stream session of its own unless one is given. */
    private fun connect(session: StreamPairingSession = session()): Peer = runBlocking {
        val socket = Socket(listener.inetAddress, listener.localPort)
        socket.soTimeout = ThreadWait.HANG_GUARD_MILLIS.toInt()
        val accepted = connections.track(listener.accept())
        val connected = CompletableDeferred<Unit>()
        connections.scope.launch {
            runCatching {
                session.serve(
                    input = accepted.getInputStream(),
                    output = accepted.getOutputStream(),
                    noiseSession = NoiseSession().also { it.loadStaticKey(context) },
                    connectionId = "test:${UUID.randomUUID()}",
                    isActive = { !accepted.isClosed },
                    onConnected = { connected.complete(Unit) }
                )
            }
            accepted.close()
        }
        val peer = Peer(DesktopPeer(socket, privateKey), socket)
        peer.desktop.handshake()
        withTimeout(ThreadWait.HANG_GUARD_MILLIS) { connected.await() }
        peer
    }

    /** The desktop's end of one connection. */
    private inner class Peer(val desktop: DesktopPeer, private val socket: Socket) {
        /** The params of every request the phone sent while [operation] waited. */
        val asked = mutableListOf<JSONObject>()
        private var nextId = 1_000L

        /** Asks the phone for the operation. Returns the request's id. */
        fun send(): Long {
            val id = nextId++
            write(JSONObject().put("id", id).put("method", OPERATION).put("params", JSONObject(OPERATION_PARAMS)))
            return id
        }

        /**
         * Asks for the operation and answers each request the phone sends
         * meanwhile with [answer], given its params. Returns the operation's
         * own answer.
         */
        fun operation(
            answer: (JSONObject) -> JSONObject = { result(this@StreamDesktopCheckTest.desktop.quoteFor(it)) }
        ): JSONObject {
            val id = send()
            while (true) {
                val message = desktop.readEncrypted()
                if (!message.has("method")) {
                    assertEquals("the operation's own answer: $message", id, message.getLong("id"))
                    return message
                }
                assertEquals(MethodNames.REMOTE_GET_ATTESTATION_QUOTE, message.getString("method"))
                val params = message.getJSONObject("params")
                asked += params
                answer(message, answer(params))
            }
        }

        fun nextQuoteRequest(): JSONObject = desktop.readEncrypted().also {
            assertEquals("$it", MethodNames.REMOTE_GET_ATTESTATION_QUOTE, it.optString("method"))
        }

        fun answer(request: JSONObject, answer: JSONObject) = write(answer.put("id", request.get("id")))

        fun close() = socket.close()

        private fun write(message: JSONObject) =
            desktop.send(desktop.noise.encrypt(message.put("jsonrpc", "2.0").toString().toByteArray()))
    }

    // ---------------------------------------------------------------------
    // Helpers
    // ---------------------------------------------------------------------

    /** Stores the desktop's settings: whether key use needs a check, and which. */
    private fun setRequirements(forKeyUse: Boolean, freshCheck: Boolean = false, minutes: Int = ACCEPTED_MINUTES) {
        desktop.paired.updateDeviceSettings(
            keyHex,
            requireAttestationForKeyUse = forKeyUse,
            requireAttestationForKeyAttestation = true,
            attestationGracePeriodMinutes = minutes,
            freshCheckForEveryOperation = freshCheck
        )
    }

    private fun awaitWaiters(count: Int) =
        ThreadWait.until("$count operations wait for the check") { handler.desktopCheckWaitersForTest(keyHex) == count }

    private fun pendingResponses(): Map<*, *> = BidirectionalMessageRouter::class.java
        .getDeclaredField("pendingResponses").apply { isAccessible = true }.get(router) as Map<*, *>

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
        mainThread = Executors.newSingleThreadExecutor()
        Dispatchers.setMain(mainThread.asCoroutineDispatcher())

        context = mockk(relaxed = true)
        every { context.applicationContext } returns context
        every { context.getSystemService(Context.KEYGUARD_SERVICE) } returns mockk<KeyguardManager>(relaxed = true)
        every { context.getSystemService(NotificationManager::class.java) } returns mockk<NotificationManager>(relaxed = true)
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

    private companion object {
        const val KEY = "hw-ec"
        const val ACCEPTED_MINUTES = 5

        /** The operation the tests ask for; the key use requirement covers it. */
        const val OPERATION = MethodNames.LOCAL_GET_PUBLIC_KEY
        const val OPERATION_PARAMS = """{"keyId":"$KEY","format":"der"}"""

        fun result(value: Any): JSONObject = JSONObject().put("result", value)
    }
}
