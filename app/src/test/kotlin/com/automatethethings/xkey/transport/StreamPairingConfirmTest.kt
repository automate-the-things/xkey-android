/*
 * Copyright (c) 2026 Jeremy Hahn
 * Copyright (c) 2026 Automate The Things, LLC
 *
 * This file is part of xkey-android.
 *
 * xkey-android is dual-licensed:
 *
 * 1. GNU Affero General Public License v3.0 (AGPL-3.0)
 *    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
 *
 * 2. Commercial License
 *    Contact licensing@automatethethings.com for commercial licensing options.
 */

package com.automatethethings.xkey.transport

import android.content.Context
import android.content.SharedPreferences
import android.util.Log
import com.automatethethings.xkey.audit.AuditLogger
import com.automatethethings.xkey.ble.NewDevicePairingGate
import com.automatethethings.xkey.ble.NoiseSession
import com.automatethethings.xkey.ble.NoiseTestKeyStore
import com.automatethethings.xkey.ble.PairingConfirmationCallback
import com.automatethethings.xkey.ble.PairingPromptUnavailableException
import com.automatethethings.xkey.ble.sessionBinding
import com.automatethethings.xkey.lock.appSealed
import com.automatethethings.xkey.protocol.AttestTranscript
import com.automatethethings.xkey.protocol.ErrorCodes
import com.automatethethings.xkey.protocol.RequestHandler
import com.automatethethings.xkey.protocol.TransportMethods
import com.automatethethings.xkey.settings.CertificateAuthoritySource
import com.automatethethings.xkey.settings.InMemorySharedPreferences
import com.automatethethings.xkey.settings.PairedDeviceRemovalListener
import com.automatethethings.xkey.settings.PairedDeviceRepository
import com.automatethethings.xkey.settings.TrustedComputingPolicy
import com.automatethethings.xkey.settings.TrustedComputingSettingsData
import io.mockk.coEvery
import io.mockk.coVerify
import io.mockk.every
import io.mockk.just
import io.mockk.mockk
import io.mockk.mockkObject
import io.mockk.mockkStatic
import io.mockk.runs
import com.automatethethings.xkey.testing.releaseMocks
import io.mockk.verify
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import kotlin.concurrent.thread
import kotlin.coroutines.EmptyCoroutineContext
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.asCoroutineDispatcher
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.setMain
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.withTimeoutOrNull
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

/**
 * pairing.confirm and the unpaired gate of a [StreamPairingSession], over a
 * loopback socket against [DesktopPeer]: the user's decision table, the key
 * a desktop CLAIMS in its params against the key its handshake
 * AUTHENTICATES, and the PAIRING_REQUIRED answer every other request gets
 * before pairing, with its `id` and `generation` echoed; and the new-device
 * gate the TCP and USB transports put in front of the prompt.
 */
@OptIn(ExperimentalCoroutinesApi::class)
class StreamPairingConfirmTest {

    private companion object {
        const val TIMEOUT_MS = 10_000L
        const val HELD_MS = 300L
        const val DEVICE_NAME = "build-desktop"
        val TC_ENABLED = TrustedComputingSettingsData(
            enabled = true,
            caSource = CertificateAuthoritySource.THIS_DEVICE,
        )
    }

    private lateinit var context: Context
    private lateinit var repo: PairedDeviceRepository
    private lateinit var requestHandler: RequestHandler
    private lateinit var family: TransportMethods
    private lateinit var pairing: StreamPairingSession
    private lateinit var mainThread: ExecutorService
    private lateinit var listener: ServerSocket
    private val connections = ServedConnections()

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
        mockkObject(AuditLogger)
        every { AuditLogger.logDeviceUnpaired(any(), any()) } just runs
        every { AuditLogger.logPairingDenied(any(), any(), any()) } just runs
        mainThread = Executors.newSingleThreadExecutor()
        Dispatchers.setMain(mainThread.asCoroutineDispatcher())

        context = mockk(relaxed = true)
        repo = PairedDeviceRepository(InMemorySharedPreferences())
        requestHandler = mockk(relaxed = true)
        coEvery { requestHandler.handleRawRequest(any<ByteArray>()) } answers {
            val id = JSONObject(String(firstArg<ByteArray>())).optLong("id")
            """{"jsonrpc":"2.0","id":$id,"result":{"ok":true}}""".toByteArray()
        }
        family = mockk(relaxed = true)
        every { family.handles(any()) } answers { firstArg<String>().startsWith("test.") }
        // A relaxed mock would otherwise return a mocked CoroutineContext in place of the interface default.
        every { family.routingContext() } returns EmptyCoroutineContext
        listener = ServerSocket(0, 4, InetAddress.getLoopbackAddress())
    }

    @After
    fun tearDown() {
        connections.end()
        listener.close()
        Dispatchers.resetMain()
        mainThread.shutdownNow()
        releaseMocks()
    }

    // ---------------------------------------------------------------------
    // The user's decision
    // ---------------------------------------------------------------------

    /**
     * An approved pairing.confirm prompts with the claimed device name, the
     * first 16 hex characters of the handshake key and the SAS the desktop
     * derives from its own end; the answer is success with the phone's name,
     * and the device is stored under the handshake key.
     */
    @Test
    fun anApprovedConfirmPromptsWithTheDesktopsSasAndStoresTheDevice() = runBlocking {
        val callback = RecordingCallback(approve = true)
        val desktop = pairedOver(callback)

        val reply = desktop.raw(confirmText(id = 21, generation = 210, key = desktop.publicKeyHex))

        assertEquals(
            listOf(listOf(DEVICE_NAME, desktop.publicKeyHex.take(16), desktopSas(desktop))),
            callback.prompts,
        )
        assertEquals(21L, reply.getLong("id"))
        assertEquals(210L, reply.getLong("generation"))
        val result = reply.getJSONObject("result")
        assertTrue(result.getBoolean("confirmed"))
        assertEquals(phoneModelName(), result.getString("deviceName"))
        assertEquals(DEVICE_NAME, repo.getDevice(desktop.publicKeyHex)?.deviceName)
        assertEquals(desktop.publicKeyHex, pairing.confirmedPeerKeyHex())

        val after = desktop.request("local.getCapabilities", id = 22)
        assertTrue(after.getJSONObject("result").getBoolean("ok"))
    }

    /** The claimed key is compared without regard to case; the device is stored lowercase. */
    @Test
    fun anUppercaseClaimedKeyIsAccepted() = runBlocking {
        val callback = RecordingCallback(approve = true)
        val desktop = pairedOver(callback)

        val reply = desktop.raw(confirmText(id = 23, generation = 230, key = desktop.publicKeyHex.uppercase()))

        assertTrue(reply.getJSONObject("result").getBoolean("confirmed"))
        assertEquals(1, callback.prompts.size)
        assertTrue(repo.isDeviceKnown(desktop.publicKeyHex))
        assertFalse(repo.isDeviceKnown(desktop.publicKeyHex.uppercase()))
    }

    /**
     * A pairing.confirm whose claimed key is not the handshake key is
     * refused before any prompt, stores nothing, and ends the connection.
     */
    @Test
    fun aClaimedKeyThatIsNotTheHandshakeKeyIsRejectedWithoutAPrompt() = runBlocking {
        val callback = RecordingCallback(approve = true)
        val desktop = pairedOver(callback)
        val other = "ab".repeat(32)

        val reply = desktop.raw(confirmText(id = 24, generation = 240, key = other))

        assertError(reply, id = 24, generation = 240, code = ErrorCodes.PAIRING_REJECTED)
        assertTrue(callback.prompts.isEmpty())
        assertFalse(repo.isDeviceKnown(desktop.publicKeyHex))
        assertFalse(repo.isDeviceKnown(other))
        assertNull(pairing.confirmedConnection())
        desktop.assertClosedByPhone()
    }

    /** The user declines: PAIRING_REJECTED, nothing stored, and the connection closes after the answer. */
    @Test
    fun aDeclinedConfirmIsRejectedStoresNothingAndCloses() = runBlocking {
        val callback = RecordingCallback(approve = false)
        val desktop = pairedOver(callback)

        val reply = desktop.raw(confirmText(id = 25, generation = 250, key = desktop.publicKeyHex))

        assertError(reply, id = 25, generation = 250, code = ErrorCodes.PAIRING_REJECTED)
        assertEquals("Pairing rejected by user", reply.getJSONObject("error").getString("message"))
        assertEquals(1, callback.prompts.size)
        assertFalse(repo.isDeviceKnown(desktop.publicKeyHex))
        assertNull(pairing.confirmedConnection())
        desktop.assertClosedByPhone()
    }

    /**
     * No screen can show the question: PAIRING_REJECTED with a message that
     * says nobody was asked and what to do, nothing stored, and the
     * connection closes after the answer.
     */
    @Test
    fun aConfirmNobodyCouldBeAskedAboutSaysSoStoresNothingAndCloses() = runBlocking {
        val desktop = pairedOver(NoScreenCallback())

        val reply = desktop.raw(confirmText(id = 30, generation = 300, key = desktop.publicKeyHex))

        assertError(reply, id = 30, generation = 300, code = ErrorCodes.PAIRING_REJECTED)
        assertEquals(
            "Nobody could be asked about this pairing: unlock the phone and open xKey, then try again",
            reply.getJSONObject("error").getString("message"),
        )
        assertFalse(repo.isDeviceKnown(desktop.publicKeyHex))
        assertNull(pairing.confirmedConnection())
        desktop.assertClosedByPhone()
    }

    /**
     * Another desktop's connection takes over after the user approved and
     * before the approval is written: the approval writes nothing and leaves
     * the newer connection as it is.
     */
    @Test
    fun anApprovalOvertakenByANewConnectionChangesNothingOfIt() = runBlocking {
        val hold = Hold()
        val old = pairedOver(approvalHeldAt(hold))
        old.sendConfirm()
        hold.awaitReached()

        val next = newDesktop()
        repo.addDevice(next.publicKeyHex, "next")
        val connected = serveNext(pairing)
        next.handshake()
        withTimeout(TIMEOUT_MS) { connected.await() }
        assertEquals(next.publicKeyHex, pairing.confirmedPeerKeyHex())
        hold.release()
        awaitMainThread()

        assertFalse("the old approval writes no record", repo.isDeviceKnown(old.publicKeyHex))
        assertTrue(repo.isDeviceKnown(next.publicKeyHex))
        assertEquals("the newer connection stays confirmed", next.publicKeyHex, pairing.confirmedPeerKeyHex())
        verify(exactly = 0) { requestHandler.setConnectedDevicePublicKeyHex(old.publicKeyHex, any()) }
    }

    /** The same when the connection ended and no other came. */
    @Test
    fun anApprovalOfAConnectionThatEndedWritesNothing() = runBlocking {
        val hold = Hold()
        val desktop = pairedOver(approvalHeldAt(hold))
        desktop.sendConfirm()
        hold.awaitReached()

        // A frame that does not decrypt ends the connection at once.
        desktop.send(ByteArray(48))
        desktop.assertClosedByPhone()
        hold.release()
        awaitMainThread()

        assertFalse("nothing is stored", repo.isDeviceKnown(desktop.publicKeyHex))
        assertNull(pairing.confirmedConnection())
        verify(exactly = 0) { requestHandler.setConnectedDevicePublicKeyHex(any(), any()) }
    }

    /**
     * A connection that completes its handshake while an approval is being
     * written waits for it: the approval takes effect whole or not at all.
     */
    @Test
    fun aNewConnectionWaitsForAnApprovalThatIsBeingWritten() = runBlocking {
        val hold = Hold()
        val approved = AtomicBoolean()
        val store = InMemorySharedPreferences()
        repo = PairedDeviceRepository(object : SharedPreferences by store {
            override fun edit(): SharedPreferences.Editor {
                if (approved.compareAndSet(true, false)) hold.reach()
                return store.edit()
            }
        })
        val old = pairedOver(RecordingCallback(approve = true))
        val next = newDesktop()
        val connected = serveNext(pairing)
        next.exchangeIdentity()
        next.sendMsg1AndReadMsg2()
        approved.set(true)
        old.sendConfirm()
        hold.awaitReached()

        next.sendMsg3()
        val overtook = withTimeoutOrNull(HELD_MS) {
            while (pairing.connectedPeerKeyHex == old.publicKeyHex) delay(10)
        } != null
        hold.release()

        assertFalse("the new connection waits for the approval", overtook)
        withTimeout(TIMEOUT_MS) { connected.await() }
        assertTrue("the approval took effect whole", repo.isDeviceKnown(old.publicKeyHex))
        verify(exactly = 1) { requestHandler.setConnectedDevicePublicKeyHex(old.publicKeyHex, any()) }
        assertEquals(next.publicKeyHex, pairing.connectedPeerKeyHex)
        assertNull("the new connection is unconfirmed", pairing.confirmedConnection())
    }

    /**
     * The desktop was unpaired just before the approval is written, and the
     * connection hears of the removal only afterwards: the store knows of the
     * removal, so the approval writes and confirms nothing. The desktop is
     * told that it is not paired, and the connection ends.
     */
    @Test
    fun anUnpairingHeardOfAfterTheApprovalTakesTheRecordBack() = runBlocking {
        val hold = Hold()
        val slow = PairedDeviceRemovalListener { hold.reach() }
        // Listeners are told in the order they were added: this one, then the connection.
        PairedDeviceRepository.addRemovalListener(slow)
        try {
            val callback = RecordingCallback(approve = true)
            val desktop = pairedOver(callback)
            val removal = thread { repo.removeDevice(desktop.publicKeyHex) }
            hold.awaitReached()
            val reply = desktop.raw(confirmText(id = 31, generation = 310, key = desktop.publicKeyHex))
            assertError(reply, id = 31, generation = 310, code = ErrorCodes.PAIRING_REQUIRED)
            assertEquals("the user was asked", 1, callback.prompts.size)
            assertFalse("the approval wrote nothing", repo.isDeviceKnown(desktop.publicKeyHex))
            assertNull("the approval confirmed nothing", pairing.confirmedConnection())

            hold.release()
            removal.join(TIMEOUT_MS)

            assertFalse("the removal came through", removal.isAlive)
            assertFalse("the record is gone", repo.isDeviceKnown(desktop.publicKeyHex))
            assertNull(pairing.confirmedConnection())
            desktop.assertClosedByPhone()
        } finally {
            hold.release()
            PairedDeviceRepository.removeRemovalListener(slow)
        }
    }

    /**
     * The removal of the key a desktop authenticated with wins against an
     * approval that is under way, also when the desktop named another key and
     * the connection is over before the removal is told: the desktop stays
     * unknown.
     */
    @Test
    fun anUnpairingToldAfterTheConnectionEndedStillWins() = runBlocking {
        val hold = Hold()
        val slow = PairedDeviceRemovalListener { hold.reach() }
        PairedDeviceRepository.addRemovalListener(slow)
        try {
            val callback = RecordingCallback(approve = true)
            val named = named(callback)
            val desktop = named.desktop
            val removal = thread { repo.removeDevice(desktop.publicKeyHex) }
            hold.awaitReached()
            val reply = desktop.raw(confirmText(id = 31, generation = 310, key = desktop.publicKeyHex))
            assertEquals("the user was asked", 1, callback.prompts.size)
            assertFalse("the approval writes nothing", repo.isDeviceKnown(desktop.publicKeyHex))
            assertError(reply, id = 31, generation = 310, code = ErrorCodes.PAIRING_REQUIRED)
            // An approval that confirms nothing ends the connection.
            desktop.assertClosedByPhone()
            withTimeout(TIMEOUT_MS) { while (pairing.connectedPeerKeyHex != null) delay(10) }

            hold.release()
            removal.join(TIMEOUT_MS)

            assertFalse("the removal came through", removal.isAlive)
            assertFalse("the desktop stays unknown", repo.isDeviceKnown(desktop.publicKeyHex))
            assertTrue("the named desktop's record stays", repo.isDeviceKnown(named.key))
        } finally {
            hold.release()
            PairedDeviceRepository.removeRemovalListener(slow)
        }
    }

    /**
     * A desktop names one key and authenticates with another, which the user
     * approves. Unpairing the named key ends the connection. The record of
     * the authenticated key stays, and so do its grants: they are dropped
     * when a removal of that key is told, and none is.
     */
    @Test
    fun unpairingTheKeyADesktopOnlyNamedLeavesTheRecordOfItsOwnKey() = runBlocking {
        val told = CopyOnWriteArrayList<String>()
        val listener = PairedDeviceRemovalListener { told += it }
        PairedDeviceRepository.addRemovalListener(listener)
        try {
            val named = named(RecordingCallback(approve = true))
            val desktop = named.desktop
            val reply = desktop.raw(confirmText(id = 31, generation = 310, key = desktop.publicKeyHex))
            assertTrue(reply.getJSONObject("result").getBoolean("confirmed"))
            val pairingOfItsOwn = repo.pairingGeneration(desktop.publicKeyHex)

            repo.removeDevice(named.key)

            desktop.assertClosedByPhone()
            assertNull("the connection has ended", pairing.confirmedConnection())
            assertFalse("the named key is unpaired", repo.isDeviceKnown(named.key))
            assertTrue("the authenticated key stays paired", repo.isDeviceKnown(desktop.publicKeyHex))
            assertEquals("in the same pairing", pairingOfItsOwn, repo.pairingGeneration(desktop.publicKeyHex))
            assertEquals("only the named key's grants go", listOf(named.key), told.toList())
        } finally {
            PairedDeviceRepository.removeRemovalListener(listener)
        }
    }

    /** No approval UI means nothing can grant trust. */
    @Test
    fun aSessionWithoutACallbackRejectsStoresNothingAndCloses() = runBlocking {
        val desktop = pairedOver(callback = null)

        val reply = desktop.raw(confirmText(id = 26, generation = 260, key = desktop.publicKeyHex))

        assertError(reply, id = 26, generation = 260, code = ErrorCodes.PAIRING_REJECTED)
        assertEquals(
            "Nobody could be asked about this pairing: unlock the phone and open xKey, then try again",
            reply.getJSONObject("error").getString("message"),
        )
        assertFalse(repo.isDeviceKnown(desktop.publicKeyHex))
        assertNull(pairing.confirmedConnection())
        desktop.assertClosedByPhone()
    }

    /**
     * A desktop already in the store is confirmed by its handshake with no
     * prompt; its pairing.confirm is answered by `confirmAlreadyPaired` and
     * the connection stays open.
     */
    @Test
    fun anAlreadyPairedDesktopIsConfirmedAtTheHandshakeWithoutAPrompt() = runBlocking {
        val callback = RecordingCallback(approve = false)
        val desktop = newDesktop()
        repo.addDevice(desktop.publicKeyHex, "known")
        val phone = serve(callback)
        desktop.handshake()
        withTimeout(TIMEOUT_MS) { phone.await() }
        assertEquals(desktop.publicKeyHex, pairing.confirmedPeerKeyHex())

        val reply = desktop.raw(confirmText(id = 27, generation = 270, key = desktop.publicKeyHex))

        assertEquals(27L, reply.getLong("id"))
        assertEquals(270L, reply.getLong("generation"))
        val result = reply.getJSONObject("result")
        assertTrue(result.getBoolean("confirmed"))
        assertEquals(phoneModelName(), result.getString("deviceName"))
        assertTrue(callback.prompts.isEmpty())
        assertEquals("known", repo.getDevice(desktop.publicKeyHex)?.deviceName)
        val after = desktop.request("local.getCapabilities", id = 28)
        assertTrue(after.getJSONObject("result").getBoolean("ok"))
    }

    /** A pairing.confirm with no params is answered PAIRING_REQUIRED and ends the connection. */
    @Test
    fun aConfirmWithoutParamsGetsPairingRequiredAndCloses() = runBlocking {
        val callback = RecordingCallback(approve = true)
        val desktop = pairedOver(callback)

        val reply = desktop.raw("""{"jsonrpc":"2.0","id":29,"generation":290,"method":"pairing.confirm"}""")

        assertError(reply, id = 29, generation = 290, code = ErrorCodes.PAIRING_REQUIRED)
        assertTrue(callback.prompts.isEmpty())
        assertFalse(repo.isDeviceKnown(desktop.publicKeyHex))
        desktop.assertClosedByPhone()
    }

    /** Params without `publicKeyHex` are invalid: PAIRING_REQUIRED, and the connection ends. */
    @Test
    fun aConfirmWithInvalidParamsGetsPairingRequiredAndCloses() = runBlocking {
        val callback = RecordingCallback(approve = true)
        val desktop = pairedOver(callback)

        val reply = desktop.raw(
            """{"jsonrpc":"2.0","id":30,"generation":300,"method":"pairing.confirm",""" +
                """"params":{"deviceName":"$DEVICE_NAME"}}"""
        )

        assertError(reply, id = 30, generation = 300, code = ErrorCodes.PAIRING_REQUIRED)
        assertTrue(callback.prompts.isEmpty())
        assertFalse(repo.isDeviceKnown(desktop.publicKeyHex))
        desktop.assertClosedByPhone()
    }

    /**
     * A second pairing.confirm on a connection whose first is still waiting
     * for the user is refused with PAIRING_REJECTED, and the connection ends
     * once the first is answered.
     */
    @Test
    fun aSecondConfirmWhileTheFirstWaitsIsRejected() = runBlocking {
        val prompted = CompletableDeferred<Unit>()
        val decision = CompletableDeferred<Boolean>()
        val callback = object : PairingConfirmationCallback {
            override suspend fun onPairingConfirmationRequired(deviceName: String, publicKeyFingerprint: String) =
                false

            override suspend fun onPairingConfirmationRequired(
                deviceName: String,
                publicKeyFingerprint: String,
                shortAuthString: String,
            ): Boolean {
                prompted.complete(Unit)
                return decision.await()
            }
        }
        val desktop = pairedOver(callback)
        desktop.send(desktop.noise.encrypt(confirmText(id = 31, generation = 310, key = desktop.publicKeyHex).toByteArray()))
        withTimeout(TIMEOUT_MS) { prompted.await() }

        val second = pairing.interceptOrRoute(
            confirmText(id = 32, generation = 320, key = desktop.publicKeyHex).toByteArray()
        )

        assertError(JSONObject(String(second!!, Charsets.UTF_8)), id = 32, generation = 320, code = ErrorCodes.PAIRING_REJECTED)
        decision.complete(true)
        val first = desktop.readEncrypted()
        assertEquals(31L, first.getLong("id"))
        desktop.assertClosedByPhone()
    }

    // ---------------------------------------------------------------------
    // The gate before pairing
    // ---------------------------------------------------------------------

    /** A normal request before pairing: PAIRING_REQUIRED, `id` and `generation` echoed, the handler untouched. */
    @Test
    fun aRequestBeforePairingGetsPairingRequired() = runBlocking {
        val desktop = pairedOver(RecordingCallback(approve = true))

        val reply = desktop.raw("""{"jsonrpc":"2.0","id":41,"generation":410,"method":"local.getCapabilities"}""")

        assertError(reply, id = 41, generation = 410, code = ErrorCodes.PAIRING_REQUIRED)
        coVerify(exactly = 0) { requestHandler.handleRawRequest(any<ByteArray>()) }
        verify(exactly = 0) { family.handles(any()) }
        coVerify(exactly = 0) { family.handle(any()) }
    }

    /** A transport-family method is gated too: the family is never asked. */
    @Test
    fun aTransportMethodBeforePairingGetsPairingRequired() = runBlocking {
        val desktop = pairedOver(RecordingCallback(approve = true))

        val reply = desktop.raw("""{"jsonrpc":"2.0","id":42,"generation":420,"method":"test.list"}""")

        assertError(reply, id = 42, generation = 420, code = ErrorCodes.PAIRING_REQUIRED)
        verify(exactly = 0) { family.handles(any()) }
        coVerify(exactly = 0) { family.handle(any()) }
        coVerify(exactly = 0) { requestHandler.handleRawRequest(any<ByteArray>()) }
    }

    /**
     * A request whose id is a numeric string is gated with the id read as
     * its number. (A non-numeric string id is answered with id -1: Response
     * ids are numbers.)
     */
    @Test
    fun aStringIdRequestBeforePairingGetsPairingRequired() = runBlocking {
        val desktop = pairedOver(RecordingCallback(approve = true))

        val reply = desktop.raw("""{"jsonrpc":"2.0","id":"43","generation":430,"method":"local.getCapabilities"}""")

        assertError(reply, id = 43, generation = 430, code = ErrorCodes.PAIRING_REQUIRED)
        coVerify(exactly = 0) { requestHandler.handleRawRequest(any<ByteArray>()) }
        coVerify(exactly = 0) { family.handle(any()) }
    }

    /** A response frame before pairing belongs to no request: it is answered with nothing. */
    @Test
    fun aResponseBeforePairingGetsNoReply() = runBlocking {
        val desktop = pairedOver(RecordingCallback(approve = true))

        desktop.send(desktop.noise.encrypt("""{"jsonrpc":"2.0","id":44,"result":{}}""".toByteArray()))

        desktop.assertNoFrame()
        coVerify(exactly = 0) { requestHandler.handleRawRequest(any<ByteArray>()) }
        val reply = desktop.raw("""{"jsonrpc":"2.0","id":45,"generation":450,"method":"local.getCapabilities"}""")
        assertError(reply, id = 45, generation = 450, code = ErrorCodes.PAIRING_REQUIRED)
    }

    // ---------------------------------------------------------------------
    // The new-device gate (trustNewDevices), built the way the TCP and USB
    // transports build their callback: NewDevicePairingGate.guarding(prompt)
    // ---------------------------------------------------------------------

    /**
     * With trusted computing on and trustNewDevices off, a first-time
     * pairing.confirm is refused before the prompt: PAIRING_REJECTED, one
     * pairing-denied audit row, nothing stored, and the connection ends.
     */
    @Test
    fun aFirstTimeConfirmTheGateRefusesIsRejectedWithoutAPrompt() = runBlocking {
        val prompt = RecordingCallback(approve = true)
        val gate = NewDevicePairingGate { TC_ENABLED.copy(trustNewDevices = false) }
        val desktop = pairedOver(gate.guarding(prompt))

        val reply = desktop.raw(confirmText(id = 51, generation = 510, key = desktop.publicKeyHex))

        assertError(reply, id = 51, generation = 510, code = ErrorCodes.PAIRING_REJECTED)
        assertTrue(prompt.prompts.isEmpty())
        assertFalse(repo.isDeviceKnown(desktop.publicKeyHex))
        assertNull(pairing.confirmedConnection())
        verify(exactly = 1) {
            AuditLogger.logPairingDenied(
                desktop.publicKeyHex.take(16),
                DEVICE_NAME,
                TrustedComputingPolicy.REASON_NEW_DEVICES_NOT_TRUSTED,
            )
        }
        desktop.assertClosedByPhone()
    }

    /**
     * The gate comes before the question whether a screen is there: its
     * refusal is the same with no screen, and only a pairing it allows is
     * answered that nobody could be asked.
     */
    @Test
    fun theGateRefusesBeforeAScreenIsLookedFor() = runBlocking {
        for (trusted in listOf(false, true)) {
            val prompt = NoScreenCallback()
            val gate = NewDevicePairingGate { TC_ENABLED.copy(trustNewDevices = trusted) }
            val desktop = pairedOver(gate.guarding(prompt))

            val reply = desktop.raw(confirmText(id = 55, generation = 550, key = desktop.publicKeyHex))

            assertError(reply, id = 55, generation = 550, code = ErrorCodes.PAIRING_REJECTED)
            assertEquals(if (trusted) 1 else 0, prompt.lookedFor.get())
            assertEquals(
                trusted,
                reply.getJSONObject("error").getString("message") == PairingPromptUnavailableException.MESSAGE,
            )
            assertFalse(repo.isDeviceKnown(desktop.publicKeyHex))
            // The gate's one row is the first round's.
            verify(exactly = 1) { AuditLogger.logPairingDenied(any(), any(), any()) }
            verify(exactly = 1) {
                AuditLogger.logPairingDenied(any(), DEVICE_NAME, TrustedComputingPolicy.REASON_NEW_DEVICES_NOT_TRUSTED)
            }
            desktop.assertClosedByPhone()
        }
    }

    /** With trustNewDevices on, the gate leaves a first-time pairing to the user's prompt. */
    @Test
    fun aFirstTimeConfirmTheGateAllowsReachesThePrompt() = runBlocking {
        val prompt = RecordingCallback(approve = true)
        val gate = NewDevicePairingGate { TC_ENABLED.copy(trustNewDevices = true) }
        val desktop = pairedOver(gate.guarding(prompt))

        val reply = desktop.raw(confirmText(id = 52, generation = 520, key = desktop.publicKeyHex))

        assertTrue(reply.getJSONObject("result").getBoolean("confirmed"))
        assertEquals(1, prompt.prompts.size)
        assertTrue(repo.isDeviceKnown(desktop.publicKeyHex))
        verify(exactly = 0) { AuditLogger.logPairingDenied(any(), any(), any()) }
    }

    /**
     * A desktop already paired is confirmed at its handshake and never put to
     * the gate, even with trustNewDevices off: the settings are not read and
     * its pairing.confirm is answered confirmed.
     */
    @Test
    fun aKnownDesktopIsNeverPutToTheGate() = runBlocking {
        val prompt = RecordingCallback(approve = false)
        val settingsReads = AtomicInteger()
        val gate = NewDevicePairingGate {
            settingsReads.incrementAndGet()
            TC_ENABLED.copy(trustNewDevices = false)
        }
        val desktop = newDesktop()
        repo.addDevice(desktop.publicKeyHex, "known")
        val phone = serve(gate.guarding(prompt))
        desktop.handshake()
        withTimeout(TIMEOUT_MS) { phone.await() }
        assertEquals(desktop.publicKeyHex, pairing.confirmedPeerKeyHex())

        val reply = desktop.raw(confirmText(id = 53, generation = 530, key = desktop.publicKeyHex))

        assertTrue(reply.getJSONObject("result").getBoolean("confirmed"))
        assertEquals(0, settingsReads.get())
        assertTrue(prompt.prompts.isEmpty())
        verify(exactly = 0) { AuditLogger.logPairingDenied(any(), any(), any()) }
        val after = desktop.request("local.getCapabilities", id = 54)
        assertTrue(after.getJSONObject("result").getBoolean("ok"))
    }

    // ---------------------------------------------------------------------
    // Helpers
    // ---------------------------------------------------------------------

    /** Records every prompt as `[deviceName, keyPrefix, sas]` and answers [approve]. */
    private class RecordingCallback(private val approve: Boolean) : PairingConfirmationCallback {
        val prompts = CopyOnWriteArrayList<List<String>>()

        override suspend fun onPairingConfirmationRequired(deviceName: String, publicKeyFingerprint: String): Boolean {
            prompts += listOf(deviceName, publicKeyFingerprint)
            return approve
        }

        override suspend fun onPairingConfirmationRequired(
            deviceName: String,
            publicKeyFingerprint: String,
            shortAuthString: String,
        ): Boolean {
            prompts += listOf(deviceName, publicKeyFingerprint, shortAuthString)
            return approve
        }
    }

    /** Finds no screen to show the question on, and counts how often one was looked for. */
    private class NoScreenCallback : PairingConfirmationCallback {
        val lookedFor = AtomicInteger()

        override suspend fun onPairingConfirmationRequired(deviceName: String, publicKeyFingerprint: String): Boolean {
            lookedFor.incrementAndGet()
            throw PairingPromptUnavailableException()
        }
    }

    /** A point the first thread that reaches it stops at until it is released. */
    private class Hold {
        private val reached = CountDownLatch(1)
        private val released = CountDownLatch(1)

        fun reach() {
            if (reached.count == 0L) return
            reached.countDown()
            released.await(TIMEOUT_MS * 2, TimeUnit.MILLISECONDS)
        }

        fun awaitReached() = assertTrue("the hold is reached", reached.await(TIMEOUT_MS, TimeUnit.MILLISECONDS))

        fun release() = released.countDown()
    }

    /**
     * Approves, and stops at [hold] where the phone asks whether the app has
     * sealed: after the approval and before it takes effect.
     */
    private fun approvalHeldAt(hold: Hold): PairingConfirmationCallback {
        val callback = RecordingCallback(approve = true)
        mockkStatic("com.automatethethings.xkey.lock.AppSealStateKt")
        every { appSealed() } answers {
            if (callback.prompts.isNotEmpty()) hold.reach()
            false
        }
        return callback
    }

    /** Sends the desktop's own pairing.confirm and does not wait for the answer. */
    private fun DesktopPeer.sendConfirm() =
        send(noise.encrypt(confirmText(id = 31, generation = 310, key = publicKeyHex).toByteArray()))

    /** Requests run on the main thread, so what it was doing is done once it takes the next task. */
    private fun awaitMainThread() {
        mainThread.submit {}.get(TIMEOUT_MS, TimeUnit.MILLISECONDS)
    }

    /** An unknown desktop, handshaken and connected but not yet confirmed. */
    private suspend fun pairedOver(callback: PairingConfirmationCallback?): DesktopPeer {
        val desktop = newDesktop()
        val connected = serve(callback)
        desktop.handshake()
        withTimeout(TIMEOUT_MS) { connected.await() }
        assertNull(pairing.confirmedConnection())
        return desktop
    }

    /** An unpaired [desktop] whose identity message named [key], the key of another, paired desktop. */
    private class Named(val desktop: DesktopPeer, val key: String)

    /** Like [pairedOver], for a desktop that names the key of another desktop, which is paired. */
    private suspend fun named(callback: PairingConfirmationCallback): Named {
        val other = newDesktop()
        connections.track(listener.accept())
        other.close()
        repo.addDevice(other.publicKeyHex, "other")
        val desktop = newDesktop()
        val connected = serve(callback)
        desktop.send(byteArrayOf(0x01) + other.noise.getLocalStaticPublicKey())
        assertEquals("the other desktop has no fingerprint", listOf<Byte>(0x00), desktop.read().toList())
        desktop.sendMsg1AndReadMsg2()
        desktop.sendMsg3()
        withTimeout(TIMEOUT_MS) { connected.await() }
        return Named(desktop, other.publicKeyHex)
    }

    private fun desktopSas(desktop: DesktopPeer): String =
        AttestTranscript.shortAuthString(desktop.noise.sessionBinding())

    private fun newDesktop(): DesktopPeer = DesktopPeer(Socket(listener.inetAddress, listener.localPort))

    /** Sends [json] exactly as written and returns the decrypted reply. */
    private fun DesktopPeer.raw(json: String): JSONObject {
        send(noise.encrypt(json.toByteArray()))
        return readEncrypted()
    }

    private fun confirmText(id: Long, generation: Long, key: String) =
        """{"jsonrpc":"2.0","id":$id,"generation":$generation,"method":"pairing.confirm",""" +
            """"params":{"publicKeyHex":"$key","deviceName":"$DEVICE_NAME"}}"""

    private fun assertError(reply: JSONObject, id: Long, generation: Long, code: Int) {
        assertEquals("id of $reply", id, reply.getLong("id"))
        assertEquals("generation of $reply", generation, reply.getLong("generation"))
        assertFalse("no result in $reply", reply.has("result"))
        assertEquals("code of $reply", code, reply.getJSONObject("error").getInt("code"))
    }

    /** Builds the session with [callback], accepts the next connection and serves it; completes on connect. */
    private suspend fun serve(callback: PairingConfirmationCallback?): CompletableDeferred<Unit> {
        pairing = StreamPairingSession(
            requestHandler = requestHandler,
            messageRouter = null,
            pairingCallback = callback,
            pairedDeviceRepository = repo,
            transportLabel = "TEST",
            transportMethods = listOf(family),
        )
        return serveNext(connections.track(pairing))
    }

    /** Accepts the next connection and serves it on [session]; completes on connect. */
    private suspend fun serveNext(session: StreamPairingSession): CompletableDeferred<Unit> {
        val accepted = connections.track(listener.accept())
        val noise = NoiseSession().also { it.loadStaticKey(context) }
        val connected = CompletableDeferred<Unit>()
        connections.scope.launch {
            runCatching {
                session.serve(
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
        return connected
    }
}
