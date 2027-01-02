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

import android.content.Context
import android.os.SystemClock
import android.util.Log
import com.automatethethings.xkey.applock.AppLockState
import com.automatethethings.xkey.audit.AuditLogger
import com.automatethethings.xkey.ble.NoiseSession
import com.automatethethings.xkey.ble.NoiseTestKeyStore
import com.automatethethings.xkey.ble.PairingConfirmationCallback
import com.automatethethings.xkey.crypto.AppDataKey
import com.automatethethings.xkey.crypto.AppSealKeyring
import com.automatethethings.xkey.lock.AppLock
import com.automatethethings.xkey.lock.AppSeal
import com.automatethethings.xkey.lock.AppSealState
import com.automatethethings.xkey.lock.LockReason
import com.automatethethings.xkey.lock.SealReason
import com.automatethethings.xkey.password.PasswordRepository
import com.automatethethings.xkey.password.PasswordVault
import com.automatethethings.xkey.password.VaultAttempts
import com.automatethethings.xkey.password.VaultKeyring
import com.automatethethings.xkey.password.VaultUnlockLimits
import com.automatethethings.xkey.pin.FakeLockoutClock
import com.automatethethings.xkey.protocol.ErrorCodes
import com.automatethethings.xkey.protocol.RequestHandler
import com.automatethethings.xkey.settings.InMemorySharedPreferences
import com.automatethethings.xkey.settings.PairedDeviceRepository
import com.automatethethings.xkey.storage.SealStore
import com.automatethethings.xkey.testing.releaseMocks
import com.automatethethings.xkey.testing.unlockAppLockForTest
import com.automatethethings.xkey.usb.PasswordStoreMethods
import com.automatethethings.xkey.usb.SealStoreMethods
import io.mockk.coEvery
import io.mockk.confirmVerified
import io.mockk.every
import io.mockk.mockk
import io.mockk.mockkObject
import io.mockk.mockkStatic
import io.mockk.verify
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.security.MessageDigest
import java.util.UUID
import java.util.concurrent.CopyOnWriteArraySet
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.asCoroutineDispatcher
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.setMain
import kotlinx.coroutines.withTimeout
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

/**
 * A sealed app refuses what a [StreamPairingSession] answers itself, with
 * OPERATION_DENIED "App is sealed": every password store and seal store
 * method, the status and lock ones included, and pairing.confirm from any
 * peer. The session is served over a loopback socket, as the TCP transport
 * (no store methods) and the USB transport (both store families) build it.
 */
@OptIn(ExperimentalCoroutinesApi::class)
class StreamPairingSessionSealedTest {

    private companion object {
        const val TIMEOUT_MS = 10_000L
        const val TCP = "TCP"
        const val USB = "USB"
        const val SEALED = "App is sealed"
        const val LOCKED = "phone app is locked"

        val STORE_METHODS = listOf(
            PasswordStoreMethods.PASSWORD_ADD,
            PasswordStoreMethods.PASSWORD_GET,
            PasswordStoreMethods.PASSWORD_LIST,
            PasswordStoreMethods.PASSWORD_UPDATE,
            PasswordStoreMethods.PASSWORD_DELETE,
            PasswordStoreMethods.PASSWORD_GENERATE,
            PasswordStoreMethods.PASSWORD_STORE_UNLOCK,
            PasswordStoreMethods.PASSWORD_STORE_LOCK,
            PasswordStoreMethods.PASSWORD_STORE_STATUS,
            SealStoreMethods.SEAL_STORE_PUT,
            SealStoreMethods.SEAL_STORE_GET,
            SealStoreMethods.SEAL_STORE_DELETE,
            SealStoreMethods.SEAL_STORE_LIST,
            SealStoreMethods.SEAL_STORE_RESEAL,
            SealStoreMethods.SEAL_STORE_STATUS,
        )
    }

    private lateinit var context: Context
    private lateinit var repo: PairedDeviceRepository
    private lateinit var passwords: PasswordRepository
    private lateinit var factors: VaultKeyring
    private lateinit var attempts: VaultAttempts

    /** Every subject a vault's records were asked for. */
    private val subjects = CopyOnWriteArraySet<String>()
    private lateinit var sealStore: SealStore
    private lateinit var pairing: StreamPairingSession
    private lateinit var mainThread: ExecutorService
    private lateinit var listener: ServerSocket
    private val connections = ServedConnections()
    private val keyring = mockk<AppSealKeyring>()
    private var nextId = 1L

    /** The data key the installed keyring holds; null while sealed. */
    @Volatile
    private var held: AppDataKey? = null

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
        mockkStatic(SystemClock::class)
        every { SystemClock.elapsedRealtime() } returns 0L
        mockkObject(AuditLogger)
        every { AuditLogger.logDeviceUnpaired(any(), any()) } returns Unit
        every { AuditLogger.logPairingDenied(any(), any(), any()) } returns Unit
        every { AuditLogger.logAppSealed(any()) } returns Unit
        every { AuditLogger.logAppLocked(any()) } returns Unit
        every { AuditLogger.logLockedRequestAllowed(any()) } returns Unit
        mainThread = Executors.newSingleThreadExecutor()
        Dispatchers.setMain(mainThread.asCoroutineDispatcher())

        context = mockk(relaxed = true)
        repo = PairedDeviceRepository(InMemorySharedPreferences())
        passwords = mockk(relaxed = true)
        factors = mockk(relaxed = true)
        coEvery { factors.list() } returns emptyList()
        attempts = mockk(relaxed = true)
        sealStore = mockk(relaxed = true)
        listener = ServerSocket(0, 4, InetAddress.getLoopbackAddress())

        every { keyring.dataKey } answers { held }
        every { keyring.seal() } answers {
            held = null
            true
        }
        AppSealKeyring.uninstallForTest()
        AppSealKeyring.install(keyring)
        unlockAppLockForTest()
    }

    @After
    fun tearDown() {
        connections.end()
        listener.close()
        AppSealKeyring.uninstallForTest()
        AppSeal.resetForTest()
        AppLockState.requestsAllowedWhileLocked = false
        AppLock.resetForTest()
        Dispatchers.resetMain()
        mainThread.shutdownNow()
        releaseMocks()
    }

    // ---------------------------------------------------------------------
    // The store methods (USB)
    // ---------------------------------------------------------------------

    @Test
    fun `sealed, PasswordStoreStatus over USB is refused`() = runBlocking { assertStoreMethodRefused("PasswordStoreStatus") }

    @Test
    fun `sealed, PasswordStoreLock over USB is refused`() = runBlocking { assertStoreMethodRefused("PasswordStoreLock") }

    @Test
    fun `sealed, SealStoreStatus over USB is refused`() = runBlocking { assertStoreMethodRefused("SealStoreStatus") }

    @Test
    fun `sealed, every store method is refused as sealed, unread`() = runBlocking {
        val desktop = connectPaired(USB, Prompt())

        for (method in STORE_METHODS) assertSealed(method, desktop.call(method))

        confirmVerified(passwords, factors, attempts, sealStore)
    }

    /** Sealing also locks: the answer is still the sealed one, whatever the policy allows while locked. */
    @Test
    fun `sealed and locked, every store method is refused as sealed, with the policy off and on`() = runBlocking {
        AppLock.machine.lock(LockReason.ACTION)
        val desktop = connectPaired(USB, Prompt())

        for (allowed in listOf(false, true)) {
            AppLockState.requestsAllowedWhileLocked = allowed
            for (method in STORE_METHODS) assertSealed("$method, policy $allowed", desktop.call(method))
        }

        confirmVerified(passwords, factors, attempts, sealStore)
        verify(exactly = 0) { AuditLogger.logLockedRequestAllowed(any()) }
    }

    @Test
    fun `locked but not sealed, status is answered and a read is refused as locked`() = runBlocking {
        held = mockk()
        AppLock.machine.lock(LockReason.ACTION)
        val desktop = connectPaired(USB, Prompt())

        for (method in listOf("PasswordStoreStatus", "SealStoreStatus")) {
            val reply = desktop.call(method)
            assertTrue("$method: $reply", reply.get("result") is JSONObject)
        }
        val refused = desktop.call("PasswordGet").getJSONObject("error")
        assertEquals(ErrorCodes.OPERATION_DENIED, refused.getInt("code"))
        assertEquals(LOCKED, refused.getString("message"))
    }

    // ---------------------------------------------------------------------
    // The desktop's own vault (USB)
    // ---------------------------------------------------------------------

    @Test
    fun `a paired desktop's session opens the vault named by the SHA-256 of its static key`() = runBlocking {
        held = mockk()
        val desktop = connectPaired(USB, Prompt())

        val status = desktop.call("PasswordStoreStatus").getJSONObject("result")

        assertFalse("a bound vault without a factor is not locked: $status", status.getBoolean("is_locked"))
        assertEquals(setOf(sha256Hex(desktop.publicKeyHex)), subjects.toSet())
    }

    @Test
    fun `a new desktop reaches no vault before it is confirmed, and its own after`() = runBlocking {
        held = mockk()
        val desktop = connect(USB, Prompt())

        val before = desktop.call("PasswordStoreStatus")
        assertTrue("answered before the desktop was confirmed: $before", before.has("error"))
        assertEquals(emptySet<String>(), subjects.toSet())

        assertTrue(desktop.confirm().getJSONObject("result").getBoolean("confirmed"))
        assertFalse(desktop.call("PasswordStoreStatus").getJSONObject("result").getBoolean("is_locked"))
        assertEquals(setOf(sha256Hex(desktop.publicKeyHex)), subjects.toSet())
    }

    /** The lower-case hex SHA-256 of the bytes [hex] stands for. */
    private fun sha256Hex(hex: String): String {
        val bytes = hex.chunked(2).map { it.toInt(16).toByte() }.toByteArray()
        return MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }
    }

    // ---------------------------------------------------------------------
    // pairing.confirm (TCP and USB)
    // ---------------------------------------------------------------------

    @Test
    fun `sealed, pairing confirm from a new desktop over TCP is refused and the connection closes`() =
        runBlocking { assertNewDesktopRefused(TCP) }

    @Test
    fun `sealed, pairing confirm from a new desktop over USB is refused and the connection closes`() =
        runBlocking { assertNewDesktopRefused(USB) }

    @Test
    fun `sealed, pairing confirm from a paired desktop over TCP is refused and the connection stays`() =
        runBlocking { assertPairedDesktopRefused(TCP) }

    @Test
    fun `sealed, pairing confirm from a paired desktop over USB is refused and the connection stays`() =
        runBlocking { assertPairedDesktopRefused(USB) }

    /** Without the seal these get PAIRING_REQUIRED: the refusal comes before the parameters are read. */
    @Test
    fun `sealed, a pairing confirm without params is refused as sealed`() = runBlocking {
        val prompt = Prompt()
        val desktop = connect(TCP, prompt)

        val reply = desktop.raw("""{"jsonrpc":"2.0","id":29,"generation":290,"method":"pairing.confirm"}""")

        assertSealed("pairing.confirm", reply, id = 29, generation = 290)
        assertEquals(0, prompt.asked.get())
        desktop.assertClosedByPhone()
    }

    @Test
    fun `the app seals while the prompt is open, over TCP, and the approval changes nothing`() =
        runBlocking { assertApprovalAfterSealRefused(TCP) }

    @Test
    fun `the app seals while the prompt is open, over USB, and the approval changes nothing`() =
        runBlocking { assertApprovalAfterSealRefused(USB) }

    @Test
    fun `unsealed, pairing confirm prompts, stores and confirms`() = runBlocking {
        held = mockk()
        val prompt = Prompt()
        val desktop = connect(TCP, prompt)

        assertTrue(desktop.confirm().getJSONObject("result").getBoolean("confirmed"))

        assertEquals(1, prompt.asked.get())
        assertTrue(repo.isDeviceKnown(desktop.publicKeyHex))
        assertEquals(desktop.publicKeyHex, pairing.confirmedPeerKeyHex())
    }

    // ---------------------------------------------------------------------
    // The seal timeout, and no keyring
    // ---------------------------------------------------------------------

    @Test
    fun `an elapsed seal timeout seals before PasswordStoreStatus is served`() = runBlocking {
        val advance = startSealTimeout()
        val desktop = connectPaired(USB, Prompt())
        assertFalse(desktop.call("PasswordStoreStatus").has("error"))

        advance()

        assertSealed("PasswordStoreStatus", desktop.call("PasswordStoreStatus"))
        assertEquals(SealReason.TIMEOUT, AppSeal.state.reason)
    }

    @Test
    fun `an elapsed seal timeout seals before pairing confirm is served`() = runBlocking {
        val advance = startSealTimeout()
        val prompt = Prompt()
        val desktop = connect(TCP, prompt)

        advance()

        assertSealed("pairing.confirm", desktop.confirm())
        assertEquals(SealReason.TIMEOUT, AppSeal.state.reason)
        assertEquals(0, prompt.asked.get())
    }

    @Test
    fun `no keyring installed, requests are served and the seal state is not touched`() = runBlocking {
        AppSealKeyring.uninstallForTest()
        mockkObject(AppSeal)
        val desktop = connect(USB, Prompt())

        assertTrue(desktop.confirm().getJSONObject("result").getBoolean("confirmed"))
        assertFalse(desktop.call("PasswordStoreStatus").has("error"))
        assertFalse(desktop.call("SealStoreStatus").has("error"))

        verify(exactly = 0) { AppSeal.sealedForRequest() }
        verify(exactly = 0) { AppSeal.checkTimeout() }
    }

    // ---------------------------------------------------------------------
    // Helpers
    // ---------------------------------------------------------------------

    private suspend fun assertStoreMethodRefused(method: String) {
        val desktop = connectPaired(USB, Prompt())
        assertSealed(method, desktop.call(method))
        confirmVerified(passwords, factors, attempts, sealStore)
    }

    private suspend fun assertNewDesktopRefused(transport: String) {
        val prompt = Prompt()
        val desktop = connect(transport, prompt)

        assertSealed("pairing.confirm", desktop.confirm())

        assertEquals("no prompt while sealed", 0, prompt.asked.get())
        assertFalse(repo.isDeviceKnown(desktop.publicKeyHex))
        assertNull(pairing.confirmedConnection())
        desktop.assertClosedByPhone()
    }

    private suspend fun assertPairedDesktopRefused(transport: String) {
        val prompt = Prompt()
        val desktop = connectPaired(transport, prompt)

        assertSealed("pairing.confirm", desktop.confirm())

        assertEquals(0, prompt.asked.get())
        assertEquals("the record is unchanged", "known", repo.getDevice(desktop.publicKeyHex)?.deviceName)
        assertEquals("still confirmed", desktop.publicKeyHex, pairing.confirmedPeerKeyHex())
        held = mockk()
        assertTrue(
            "answered on the same connection once unsealed",
            desktop.confirm().getJSONObject("result").getBoolean("confirmed"),
        )
    }

    private suspend fun assertApprovalAfterSealRefused(transport: String) {
        held = mockk()
        val prompt = Prompt { held = null }
        val desktop = connect(transport, prompt)

        assertSealed("pairing.confirm", desktop.confirm())

        assertEquals("the prompt was open when the app sealed", 1, prompt.asked.get())
        assertFalse(repo.isDeviceKnown(desktop.publicKeyHex))
        assertNull(pairing.confirmedConnection())
        desktop.assertClosedByPhone()
    }

    /** Unseals with a one-hour seal timeout; the returned function lets it elapse. */
    private fun startSealTimeout(): () -> Unit {
        val now = java.util.concurrent.atomic.AtomicLong(1_000L)
        held = mockk()
        AppLock.resetForTest(clock = { now.get() })
        AppSeal.start(AppSealState(clock = { now.get() }, bootCount = { 1 }))
        AppSeal.state.markUnsealed()
        AppSeal.sealTimeoutMs = TimeUnit.HOURS.toMillis(1)
        return { now.addAndGet(TimeUnit.MINUTES.toMillis(61)) }
    }

    /** Approves every prompt, after running [whileOpen]. */
    private class Prompt(private val whileOpen: () -> Unit = {}) : PairingConfirmationCallback {
        val asked = AtomicInteger()

        override suspend fun onPairingConfirmationRequired(deviceName: String, publicKeyFingerprint: String): Boolean {
            asked.incrementAndGet()
            whileOpen()
            return true
        }

        override suspend fun onPairingConfirmationRequired(
            deviceName: String,
            publicKeyFingerprint: String,
            shortAuthString: String,
        ): Boolean = onPairingConfirmationRequired(deviceName, publicKeyFingerprint)
    }

    private fun assertSealed(what: String, reply: JSONObject, id: Long = nextId - 1, generation: Long = id * 10) {
        assertFalse("$what answered while sealed: $reply", reply.has("result"))
        val error = reply.getJSONObject("error")
        assertEquals("$what: code of $reply", ErrorCodes.OPERATION_DENIED, error.getInt("code"))
        assertEquals("$what: message", SEALED, error.getString("message"))
        assertEquals("$what: id", id, reply.getLong("id"))
        assertEquals("$what: generation", generation, reply.getLong("generation"))
    }

    private fun DesktopPeer.confirm(): JSONObject =
        call("pairing.confirm", """{"publicKeyHex":"$publicKeyHex","deviceName":"build-desktop"}""")

    private fun DesktopPeer.call(method: String, params: String = "{}"): JSONObject {
        val id = nextId++
        return raw("""{"jsonrpc":"2.0","id":$id,"generation":${id * 10},"method":"$method","params":$params}""")
    }

    /** Sends [json] exactly as written and returns the decrypted reply. */
    private fun DesktopPeer.raw(json: String): JSONObject {
        send(noise.encrypt(json.toByteArray()))
        return readEncrypted()
    }

    /** A desktop already in the store, so its handshake confirms the connection. */
    private suspend fun connectPaired(transport: String, prompt: Prompt): DesktopPeer =
        connect(transport, prompt) { repo.addDevice(it.publicKeyHex, "known") }

    /** A desktop with its handshake done, over a session built as [transport] builds it. */
    private suspend fun connect(transport: String, prompt: Prompt, before: (DesktopPeer) -> Unit = {}): DesktopPeer {
        val desktop = DesktopPeer(Socket(listener.inetAddress, listener.localPort))
        before(desktop)
        // Not bound here: the session names the vault once the desktop is confirmed.
        val vault = PasswordVault(attempts, { VaultUnlockLimits(5, 60) }, FakeLockoutClock()) { subject ->
            subjects += subject
            factors
        }
        val session = StreamPairingSession(
            requestHandler = mockk<RequestHandler>(relaxed = true),
            messageRouter = null,
            pairingCallback = prompt,
            pairedDeviceRepository = repo,
            transportLabel = transport,
            transportMethods = if (transport == USB) {
                listOf(PasswordStoreMethods(passwords, vault), SealStoreMethods(sealStore))
            } else {
                emptyList()
            },
        )
        pairing = session
        connections.track(session)
        val accepted = connections.track(listener.accept())
        val noise = NoiseSession().also { it.loadStaticKey(context) }
        val connected = CompletableDeferred<Unit>()
        connections.scope.launch {
            runCatching {
                session.serve(
                    input = accepted.getInputStream(),
                    output = accepted.getOutputStream(),
                    noiseSession = noise,
                    connectionId = "test:${UUID.randomUUID()}",
                    isActive = { !accepted.isClosed },
                    onConnected = { connected.complete(Unit) },
                )
            }
            accepted.close()
        }
        desktop.handshake()
        withTimeout(TIMEOUT_MS) { connected.await() }
        return desktop
    }
}
