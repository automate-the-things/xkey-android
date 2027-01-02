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

package com.automatethethings.xkey.ble

import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothGattCharacteristic
import android.bluetooth.BluetoothGattDescriptor
import android.bluetooth.BluetoothGattServer
import android.bluetooth.BluetoothGattServerCallback
import android.bluetooth.BluetoothProfile
import android.content.Context
import android.content.SharedPreferences
import android.util.Log
import com.automatethethings.xkey.audit.AuditLogger
import com.automatethethings.xkey.lock.appSealed
import com.automatethethings.xkey.protocol.ErrorCodes
import com.automatethethings.xkey.protocol.RequestHandler
import com.automatethethings.xkey.protocol.Response
import com.automatethethings.xkey.protocol.RpcId
import com.automatethethings.xkey.remote.BidirectionalMessageRouter
import com.automatethethings.xkey.remote.ConnectionChangedException
import com.automatethethings.xkey.remote.DesktopKeyShare
import com.automatethethings.xkey.remote.DesktopShareDecision
import com.automatethethings.xkey.remote.SharePermissionLedger
import com.automatethethings.xkey.remote.ShareSession
import com.automatethethings.xkey.remote.SharedKeyStore
import com.automatethethings.xkey.remote.sendOnBoundSession
import com.automatethethings.xkey.settings.InMemorySharedPreferences
import com.automatethethings.xkey.settings.PairedDeviceRemovalListener
import com.automatethethings.xkey.settings.PairedDeviceRepository
import com.automatethethings.xkey.settings.PeerNotPairedException
import com.automatethethings.xkey.settings.CertificateAuthoritySource
import com.automatethethings.xkey.settings.TrustedComputingPolicy
import com.automatethethings.xkey.settings.TrustedComputingSettingsData
import com.automatethethings.xkey.settings.TrustedComputingSettingsRepository
import io.mockk.clearMocks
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
import java.io.IOException
import java.lang.reflect.InvocationTargetException
import java.security.SecureRandom
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import kotlin.concurrent.thread
import kotlin.coroutines.CoroutineContext
import kotlin.coroutines.intrinsics.suspendCoroutineUninterceptedOrReturn
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Job
import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotSame
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Before
import org.junit.Test

/**
 * A desktop that is already paired is confirmed when its reconnect handshake
 * completes, so the replies to the phone's own requests reach the response
 * router instead of being refused as unpaired (#59). An unknown
 * desktop stays gated until `pairing.confirm`, and a removal during the
 * handshake confirms nothing. A `pairing.confirm` on the adopted session is
 * answered confirmed without a prompt; an unknown desktop's still
 * asks the user, and a revoked session's is not answered.
 *
 * The handshake's last message is driven through the server's private
 * `handleHandshakeMessage`, and frames from the desktop through
 * `handleApplicationMessage`, as the GATT callbacks reach them; the rest of
 * the connection state is installed by reflection, as in
 * [GattServerSessionRaceTest].
 */
@Suppress("DEPRECATION")
class GattServerReconnectTest {

    private companion object {
        const val ADDRESS = "AA:BB:CC:DD:EE:FF"
        const val TIMEOUT_MS = 5_000L
        const val LINK_MTU = 247
        const val SHARE_TIMEOUT_MS = 1_000L
        const val HELD_MS = 300L

        /** Longer than the 500 ms after which the server once dropped a refused session, sent or not. */
        const val REFUSAL_DELAY_MS = 800L
        const val PEM = "-----BEGIN PUBLIC KEY-----\nMFkw\n-----END PUBLIC KEY-----\n"
        const val BACKUP_ID = 42L
        val BACKUP_REQUEST = """{"jsonrpc":"2.0","id":$BACKUP_ID,"method":"remote.backup.create","params":{}}"""
            .toByteArray()
        val BACKUP_RESPONSE = """{"jsonrpc":"2.0","id":$BACKUP_ID,"result":{"stored":true}}""".toByteArray()
        val GENERATE_KEY = """{"jsonrpc":"2.0","id":5,"method":"local.generateKey","params":{}}""".toByteArray()

        val TC_ENABLED = TrustedComputingSettingsData(
            enabled = true,
            caSource = CertificateAuthoritySource.THIS_DEVICE
        )

        fun randomKey(): ByteArray = ByteArray(32).also { SecureRandom().nextBytes(it) }

        fun ByteArray.hex(): String = joinToString("") { "%02x".format(it) }

        fun pairingConfirm(keyHex: String): ByteArray = JSONObject()
            .put("jsonrpc", "2.0")
            .put("id", 3)
            .put("method", "pairing.confirm")
            .put("params", JSONObject().put("deviceName", "desktop").put("publicKeyHex", keyHex))
            .toString()
            .toByteArray()
    }

    private lateinit var context: Context
    private lateinit var repo: PairedDeviceRepository
    private lateinit var requestHandler: RequestHandler
    private lateinit var router: BidirectionalMessageRouter
    private lateinit var callback: PairingConfirmationCallback
    private lateinit var gatt: BluetoothGattServer
    private lateinit var device: BluetoothDevice
    private lateinit var server: GattServer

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
        every { AuditLogger.logPairingApproved(any(), any(), any()) } just runs

        context = mockk(relaxed = true)
        repo = PairedDeviceRepository(InMemorySharedPreferences())
        requestHandler = mockk(relaxed = true)
        coEvery { requestHandler.handleRawRequest(any<ByteArray>()) } returns
            """{"jsonrpc":"2.0","id":5,"result":{"ok":true}}""".toByteArray()
        router = BidirectionalMessageRouter(requestHandler)
        callback = mockk()
        gatt = mockk(relaxed = true)
        every { gatt.notifyCharacteristicChanged(any(), any(), any()) } returns true
        every { gatt.notifyCharacteristicChanged(any(), any(), any(), any<ByteArray>()) } returns 0
        device = mockk(relaxed = true)
        every { device.address } returns ADDRESS
        every { device.name } returns "desktop"
        server = GattServer(
            context,
            requestHandler,
            messageRouter = router,
            pairingCallback = callback,
            pairedDeviceRepository = repo
        )
        setField("gattServer", gatt)
        setField("responseCharacteristic", mockk<BluetoothGattCharacteristic>(relaxed = true))
    }

    @After
    fun tearDown() {
        server.destroy()
        awaitScopeFinished(server)
        releaseMocks()
    }

    /**
     * The finding: a paired desktop reconnects, the phone sends it a backup
     * request, and the desktop's reply completes that request instead of
     * being refused as coming from an unpaired peer.
     */
    @Test
    fun aPairedDesktopThatReconnectsHasItsReplyDeliveredToTheRouter() = runBlocking<Unit> {
        val desktop = NoiseInitiatorSession(randomKey())
        val keyHex = desktop.getLocalStaticPublicKey().hex()
        repo.addDevice(keyHex, "desktop")

        reconnect(desktop, claimedPeerKeyHex = keyHex)

        assertEquals(true, getField<Boolean>("pairingConfirmed"))
        assertEquals(ConnectionState.Connected("desktop", ADDRESS), server.connectionState.value)
        verify { requestHandler.setConnectedDevicePublicKeyHex(keyHex) }

        val pending = CompletableDeferred<Response>()
        router.registerPendingResponse(BACKUP_ID, pending)
        server.sendOnBoundSession(BACKUP_REQUEST)
        call("handleApplicationMessage", device, desktop.encrypt(BACKUP_RESPONSE))

        val response = withTimeout(TIMEOUT_MS) { pending.await() }
        assertEquals(RpcId.of(BACKUP_ID), response.id)
        assertEquals(true, response.result?.getBoolean("stored"))
        coVerify(exactly = 0) { requestHandler.handleRawRequest(any<ByteArray>()) }
    }

    /**
     * An unknown desktop that completes a handshake is not confirmed: its
     * requests are refused and the phone sends it nothing, until the user
     * approves its `pairing.confirm`.
     */
    @Test
    fun anUnknownDesktopStaysGatedUntilPairingConfirm() = runBlocking<Unit> {
        coEvery { callback.onPairingConfirmationRequired(any(), any(), any()) } returns true
        val desktop = NoiseInitiatorSession(randomKey())
        val keyHex = desktop.getLocalStaticPublicKey().hex()
        val fragments = captureFragments()

        reconnect(desktop, claimedPeerKeyHex = keyHex)

        assertEquals(false, getField<Boolean>("pairingConfirmed"))
        verify(exactly = 0) { requestHandler.setConnectedDevicePublicKeyHex(keyHex) }
        call("handleApplicationMessage", device, desktop.encrypt(GENERATE_KEY))
        coVerify(exactly = 0) { requestHandler.handleRawRequest(any<ByteArray>()) }
        val refusal = JSONObject(String(desktop.decrypt(reassemble(fragments).single())))
        assertEquals(ErrorCodes.PAIRING_REQUIRED, refusal.getJSONObject("error").getInt("code"))
        try {
            server.sendOnBoundSession(BACKUP_REQUEST)
            fail("a send to an unconfirmed desktop must be refused")
        } catch (e: PeerNotPairedException) {
            assertEquals(keyHex, e.publicKeyHex)
        }

        call("handleApplicationMessage", device, desktop.encrypt(pairingConfirm(keyHex)))
        assertEquals(true, getField<Boolean>("pairingConfirmed"))
        call("handleApplicationMessage", device, desktop.encrypt(GENERATE_KEY))
        coVerify(exactly = 1) { requestHandler.handleRawRequest(any<ByteArray>()) }
    }


    /** A policy push before pairing.confirm is refused by the gate, never handled. */
    @Test
    fun aPolicyPushBeforePairingConfirmIsRefused() = runBlocking<Unit> {
        coEvery { callback.onPairingConfirmationRequired(any(), any(), any()) } returns true
        val desktop = NoiseInitiatorSession(randomKey())
        val keyHex = desktop.getLocalStaticPublicKey().hex()
        val fragments = captureFragments()

        reconnect(desktop, claimedPeerKeyHex = keyHex)

        val push = """{"jsonrpc":"2.0","id":6,"method":"local.setPolicy","params":{"envelope":"{}"}}"""
        call("handleApplicationMessage", device, desktop.encrypt(push.toByteArray()))
        coVerify(exactly = 0) { requestHandler.handleRawRequest(any<ByteArray>()) }
        val refusal = JSONObject(String(desktop.decrypt(reassemble(fragments).single())))
        assertEquals(ErrorCodes.PAIRING_REQUIRED, refusal.getJSONObject("error").getInt("code"))
    }

    /**
     * A server built without a paired-device repository cannot approve a
     * peer, so it serves nothing: requests are refused and pairing.confirm is
     * refused rather than answered or crashing.
     */
    @Test
    fun aServerWithoutARepositoryRefusesEveryRequest() = runBlocking<Unit> {
        server.destroy()
        awaitScopeFinished(server)
        server = GattServer(context, requestHandler, messageRouter = router, pairingCallback = callback)
        setField("gattServer", gatt)
        setField("responseCharacteristic", mockk<BluetoothGattCharacteristic>(relaxed = true))
        coEvery { callback.onPairingConfirmationRequired(any(), any(), any()) } returns true
        val desktop = NoiseInitiatorSession(randomKey())
        val keyHex = desktop.getLocalStaticPublicKey().hex()
        val fragments = captureFragments()

        reconnect(desktop, claimedPeerKeyHex = keyHex)

        call("handleApplicationMessage", device, desktop.encrypt(GENERATE_KEY))
        val refusal = JSONObject(String(desktop.decrypt(reassemble(fragments).single())))
        assertEquals(ErrorCodes.PAIRING_REQUIRED, refusal.getJSONObject("error").getInt("code"))

        call("handleApplicationMessage", device, desktop.encrypt(pairingConfirm(keyHex)))
        assertEquals(false, getField<Boolean>("pairingConfirmed"))
        call("handleApplicationMessage", device, desktop.encrypt(GENERATE_KEY))
        coVerify(exactly = 0) { requestHandler.handleRawRequest(any<ByteArray>()) }
    }

    /**
     * A desktop paired through another transport while its BLE session is
     * unconfirmed is not sent a request on that session: its reply would be
     * refused as unpaired, so the send is refused before encryption.
     */
    @Test
    fun aDesktopPairedInTheStoreButUnconfirmedOnTheSessionIsSentNothing() = runBlocking<Unit> {
        val desktop = NoiseInitiatorSession(randomKey())
        val keyHex = desktop.getLocalStaticPublicKey().hex()
        val session = reconnect(desktop, claimedPeerKeyHex = keyHex)
        repo.addDevice(keyHex, "desktop")
        val nonce = session.sendNonceForTest()

        try {
            server.sendOnBoundSession(BACKUP_REQUEST)
            fail("a send to an unconfirmed desktop must be refused")
        } catch (e: PeerNotPairedException) {
            assertEquals(keyHex, e.publicKeyHex)
        }

        assertEquals("a refused send must consume no nonce", nonce, session.sendNonceForTest())
        assertNoNotification()
    }

    /**
     * The paired desktop is removed while its reconnect handshake is in
     * progress: the session is not confirmed, the desktop is not adopted as
     * the connected peer, and no connected state is published.
     */
    @Test
    fun aRemovalDuringTheReconnectHandshakeAdoptsNothing() = runBlocking<Unit> {
        val desktop = NoiseInitiatorSession(randomKey())
        val keyHex = desktop.getLocalStaticPublicKey().hex()
        repo.addDevice(keyHex, "desktop")
        val session = startHandshake(desktop, claimedPeerKeyHex = keyHex)
        session.afterSplitForTest = { repo.removeDevice(keyHex) }

        call("handleHandshakeMessage", device, desktop.createHandshakeMessage3())

        assertEquals(false, getField<Boolean>("pairingConfirmed"))
        verify(exactly = 0) { requestHandler.setConnectedDevicePublicKeyHex(keyHex) }
        assertNotEquals(ConnectionState.Connected("desktop", ADDRESS), server.connectionState.value)
        verify(timeout = TIMEOUT_MS) { gatt.cancelConnection(device) }
        eventually("the session is torn down") { server.connectionState.value == ConnectionState.Disconnected }
        assertFalse(server.isSessionEstablished())
        assertNoNotification()
    }

    /**
     * A paired desktop that reconnects is confirmed at handshake
     * completion, and a later `pairing.confirm` (rerunning `xkey device
     * pair`) is answered confirmed with its own id, as StreamPairingSession
     * answers it, instead of reaching RequestHandler and METHOD_NOT_FOUND.
     * Nothing is prompted and the paired store is unchanged.
     */
    @Test
    fun aPairedDesktopThatReconnectsThenConfirmsIsAnsweredConfirmed() = runBlocking<Unit> {
        val desktop = NoiseInitiatorSession(randomKey())
        val keyHex = desktop.getLocalStaticPublicKey().hex()
        repo.addDevice(keyHex, "desktop")
        val stored = repo.getAllDevices()
        reconnect(desktop, claimedPeerKeyHex = keyHex)
        val fragments = captureFragments()

        call("handleApplicationMessage", device, desktop.encrypt(pairingConfirm(keyHex)))

        val answer = JSONObject(String(desktop.decrypt(reassemble(fragments).single())))
        assertFalse("pairing.confirm must not be refused: $answer", answer.has("error"))
        assertEquals(3, answer.getInt("id"))
        assertEquals(true, answer.getJSONObject("result").getBoolean("confirmed"))
        assertEquals(true, getField<Boolean>("pairingConfirmed"))
        coVerify(exactly = 0) { callback.onPairingConfirmationRequired(any(), any(), any()) }
        coVerify(exactly = 0) { requestHandler.handleRawRequest(any<ByteArray>()) }
        assertEquals(stored, repo.getAllDevices())
    }

    /**
     * An unknown desktop's `pairing.confirm` still goes to the user: a
     * refusal is answered PAIRING_REJECTED and leaves the desktop unknown
     * and the session unconfirmed.
     */
    @Test
    fun anUnknownDesktopsPairingConfirmStillAsksTheUser() = runBlocking<Unit> {
        every { AuditLogger.logPairingDenied(any(), any(), any()) } just runs
        coEvery { callback.onPairingConfirmationRequired(any(), any(), any()) } returns false
        val desktop = NoiseInitiatorSession(randomKey())
        val keyHex = desktop.getLocalStaticPublicKey().hex()
        reconnect(desktop, claimedPeerKeyHex = keyHex)
        val fragments = captureFragments()

        call("handleApplicationMessage", device, desktop.encrypt(pairingConfirm(keyHex)))

        coVerify(exactly = 1) { callback.onPairingConfirmationRequired("desktop", any(), any()) }
        val answer = JSONObject(String(desktop.decrypt(reassemble(fragments).single())))
        assertEquals(ErrorCodes.PAIRING_REJECTED, answer.getJSONObject("error").getInt("code"))
        assertEquals("Pairing rejected by user", answer.getJSONObject("error").getString("message"))
        verify(exactly = 1) { AuditLogger.logPairingDenied(keyHex, "desktop", "user_rejected") }
        assertEquals(false, getField<Boolean>("pairingConfirmed"))
        assertFalse(repo.isDeviceKnown(keyHex))
        coVerify(exactly = 0) { requestHandler.handleRawRequest(any<ByteArray>()) }
        // The declined prompt schedules a disconnect; let it run while Log is still mocked.
        eventually("the declined desktop is disconnected") { getField<BluetoothDevice?>("connectedDevice") == null }
    }

    /**
     * No screen can show the question: the desktop is told that nobody was
     * asked and what to do, the one audit row says `no_screen`, nothing is
     * stored and the session stays unconfirmed.
     */
    @Test
    fun aPairingNobodyCouldBeAskedAboutSaysSo() = runBlocking<Unit> {
        coEvery { callback.onPairingConfirmationRequired(any(), any(), any()) } throws PairingPromptUnavailableException()
        assertRefusedUnasked()
    }

    /** The same for a server that was given no way to ask. */
    @Test
    fun aPairingWithoutAnyWayToAskSaysSo() = runBlocking<Unit> {
        rebuildServer(asks = null)
        assertRefusedUnasked()
    }

    private suspend fun assertRefusedUnasked() {
        every { AuditLogger.logPairingDenied(any(), any(), any()) } just runs
        val desktop = NoiseInitiatorSession(randomKey())
        val keyHex = desktop.getLocalStaticPublicKey().hex()
        reconnect(desktop, claimedPeerKeyHex = keyHex)
        val fragments = captureFragments()

        call("handleApplicationMessage", device, desktop.encrypt(pairingConfirm(keyHex)))

        val error = JSONObject(String(desktop.decrypt(reassemble(fragments).single()))).getJSONObject("error")
        assertEquals(ErrorCodes.PAIRING_REJECTED, error.getInt("code"))
        assertEquals(
            "Nobody could be asked about this pairing: unlock the phone and open xKey, then try again",
            error.getString("message")
        )
        verify(exactly = 1) { AuditLogger.logPairingDenied(any(), any(), any()) }
        verify(exactly = 1) { AuditLogger.logPairingDenied(keyHex, "desktop", "no_screen") }
        assertEquals(false, getField<Boolean>("pairingConfirmed"))
        assertFalse(repo.isDeviceKnown(keyHex))
        // The refusal schedules a disconnect; let it run while Log is still mocked.
        eventually("the refused desktop is disconnected") { getField<BluetoothDevice?>("connectedDevice") == null }
    }

    /**
     * Trusted computing on and trustNewDevices off: an unknown desktop's
     * `pairing.confirm` is answered PAIRING_REJECTED without a prompt, with
     * one pairing-denied audit row, nothing stored, and the session ended.
     */
    @Test
    fun aFirstTimePairingIsRefusedWithoutAPromptWhileNewDevicesAreNotTrusted() = runBlocking<Unit> {
        useTrustedComputing(TC_ENABLED.copy(trustNewDevices = false))
        every { AuditLogger.logPairingDenied(any(), any(), any()) } just runs
        val desktop = NoiseInitiatorSession(randomKey())
        val keyHex = desktop.getLocalStaticPublicKey().hex()
        reconnect(desktop, claimedPeerKeyHex = keyHex)
        val fragments = captureFragments()

        call("handleApplicationMessage", device, desktop.encrypt(pairingConfirm(keyHex)))

        val answer = JSONObject(String(desktop.decrypt(reassemble(fragments).single())))
        assertEquals(ErrorCodes.PAIRING_REJECTED, answer.getJSONObject("error").getInt("code"))
        coVerify(exactly = 0) { callback.onPairingConfirmationRequired(any(), any()) }
        coVerify(exactly = 0) { callback.onPairingConfirmationRequired(any(), any(), any()) }
        verify(exactly = 1) { AuditLogger.logPairingDenied(any(), any(), any()) }
        verify(exactly = 1) {
            AuditLogger.logPairingDenied(keyHex, "desktop", TrustedComputingPolicy.REASON_NEW_DEVICES_NOT_TRUSTED)
        }
        assertFalse(repo.isDeviceKnown(keyHex))
        assertEquals(false, getField<Boolean>("pairingConfirmed"))
        eventually("the refused desktop is disconnected") { getField<BluetoothDevice?>("connectedDevice") == null }
    }

    /** trustNewDevices on, or trusted computing off: the first-time pairing goes to the user as before. */
    @Test
    fun aFirstTimePairingGoesToTheUserWhenNewDevicesAreTrustedOrTrustedComputingIsOff() = runBlocking<Unit> {
        for (settings in listOf(TC_ENABLED.copy(trustNewDevices = true), TC_ENABLED.copy(enabled = false, trustNewDevices = false))) {
            useTrustedComputing(settings)
            every { AuditLogger.logPairingDenied(any(), any(), any()) } just runs
            coEvery { callback.onPairingConfirmationRequired(any(), any(), any()) } returns false
            val desktop = NoiseInitiatorSession(randomKey())
            val keyHex = desktop.getLocalStaticPublicKey().hex()
            reconnect(desktop, claimedPeerKeyHex = keyHex)
            captureFragments()

            call("handleApplicationMessage", device, desktop.encrypt(pairingConfirm(keyHex)))

            coVerify(exactly = 1) { callback.onPairingConfirmationRequired("desktop", any(), any()) }
            verify(exactly = 0) {
                AuditLogger.logPairingDenied(any(), any(), TrustedComputingPolicy.REASON_NEW_DEVICES_NOT_TRUSTED)
            }
            // The declined prompt schedules a disconnect; let it run while Log is still mocked.
            eventually("the declined desktop is disconnected") { getField<BluetoothDevice?>("connectedDevice") == null }
            clearMocks(callback)
        }
    }

    /**
     * With an onboarding setting on, a paired desktop the enrollment ceremony
     * cannot run for (another certificate authority, or none configured) is
     * refused: one enrollment refusal audited, naming the setting, and the
     * desktop unpaired.
     */
    @Test
    fun aDesktopThatCannotBeOnboardedIsRefusedAuditedAndUnpaired() = runBlocking<Unit> {
        val cases = listOf(
            TC_ENABLED.copy(caSource = CertificateAuthoritySource.XKMS, requireTrustedIDevID = true) to
                TrustedComputingPolicy.SETTING_REQUIRE_TRUSTED_IDEVID,
            TC_ENABLED.copy(requireFullAttestation = true) to
                TrustedComputingPolicy.SETTING_REQUIRE_FULL_ATTESTATION
        )
        for ((settings, setting) in cases) {
            useTrustedComputing(settings)
            every { AuditLogger.logDeviceEnrollmentRefused(any(), any(), any(), any()) } just runs
            val keyHex = randomKey().hex()
            repo.addDevice(keyHex, "desktop")
            val session = NoiseSession().also { it.loadStaticKey(context) }

            try {
                call("performPostPairingEnrollment", keyHex, "desktop", session)
                fail("a desktop that cannot be onboarded must be refused ($setting)")
            } catch (e: EnrollmentRefusedException) {
                assertTrue(e.refusal.detail, e.refusal.detail.startsWith("$setting: "))
            }

            verify(exactly = 1) { AuditLogger.logDeviceEnrollmentRefused(any(), any(), any(), any()) }
            verify(exactly = 1) {
                AuditLogger.logDeviceEnrollmentRefused(keyHex, "desktop", any(), match { it.startsWith("$setting: ") })
            }
            assertFalse("the refused desktop is unpaired ($setting)", repo.isDeviceKnown(keyHex))
            clearMocks(AuditLogger, answers = false)
        }
    }

    /** It is unpaired also when its refusal cannot be audited. */
    @Test
    fun aDesktopThatCannotBeOnboardedIsUnpairedWhenItsRefusalCannotBeAudited() = runBlocking<Unit> {
        useTrustedComputing(TC_ENABLED.copy(requireFullAttestation = true))
        every {
            AuditLogger.logDeviceEnrollmentRefused(any(), any(), any(), any())
        } throws IllegalStateException("the audit log is full")
        val keyHex = randomKey().hex()
        repo.addDevice(keyHex, "desktop")
        val session = NoiseSession().also { it.loadStaticKey(context) }

        val failure = runCatching { call("performPostPairingEnrollment", keyHex, "desktop", session) }.exceptionOrNull()

        assertEquals("the audit log is full", failure?.message)
        assertFalse("the desktop is unpaired", repo.isDeviceKnown(keyHex))
    }

    /**
     * With no onboarding setting on, or trusted computing off, the same
     * desktops are neither refused nor unpaired.
     */
    @Test
    fun aDesktopIsKeptWhenOnboardingIsNotRequiredOrTrustedComputingIsOff() = runBlocking<Unit> {
        val cases = listOf(
            TC_ENABLED.copy(caSource = CertificateAuthoritySource.XKMS),
            TC_ENABLED,
            TC_ENABLED.copy(enabled = false, caSource = CertificateAuthoritySource.XKMS, requireTrustedIDevID = true),
            TC_ENABLED.copy(enabled = false, requireFullAttestation = true)
        )
        every { AuditLogger.logDeviceEnrollmentRefused(any(), any(), any(), any()) } just runs
        for (settings in cases) {
            useTrustedComputing(settings)
            val keyHex = randomKey().hex()
            repo.addDevice(keyHex, "desktop")
            val session = NoiseSession().also { it.loadStaticKey(context) }

            call("performPostPairingEnrollment", keyHex, "desktop", session)

            assertTrue("the desktop stays paired ($settings)", repo.isDeviceKnown(keyHex))
        }
        verify(exactly = 0) { AuditLogger.logDeviceEnrollmentRefused(any(), any(), any(), any()) }
    }

    /**
     * Once the paired desktop is removed, a `pairing.confirm` on its old
     * session is not answered confirmed: nothing is sent, prompted or routed.
     */
    @Test
    fun aRevokedSessionsPairingConfirmIsNotAnswered() = runBlocking<Unit> {
        val desktop = NoiseInitiatorSession(randomKey())
        val keyHex = desktop.getLocalStaticPublicKey().hex()
        repo.addDevice(keyHex, "desktop")
        reconnect(desktop, claimedPeerKeyHex = keyHex)
        val fragments = captureFragments()
        val confirm = desktop.encrypt(pairingConfirm(keyHex))

        repo.removeDevice(keyHex)
        call("handleApplicationMessage", device, confirm)

        assertEquals(false, getField<Boolean>("pairingConfirmed"))
        assertTrue("nothing is answered on a revoked session", fragments.isEmpty())
        coVerify(exactly = 0) { callback.onPairingConfirmationRequired(any(), any(), any()) }
        coVerify(exactly = 0) { requestHandler.handleRawRequest(any<ByteArray>()) }
        assertFalse(repo.isDeviceKnown(keyHex))
    }

    // ---------------------------------------------------------------------
    // A new desktop program on a link whose session is old
    // ---------------------------------------------------------------------

    /**
     * A desktop program ended and its system kept the link up, so no
     * disconnect was seen. The next program's identity message, on the same
     * link, is answered, and its whole handshake and pairing.confirm run on
     * the MTU and the notifications the link already has.
     */
    @Test
    fun aNewDesktopOnALinkWithAnOldSessionPairsWithoutADisconnect() = runBlocking<Unit> {
        coEvery { callback.onPairingConfirmationRequired(any(), any(), any()) } returns true
        val fragments = captureFragments()
        openLink()
        val old = NoiseInitiatorSession(randomKey())
        handshakeOnLink(old, fragments)
        val oldSession = getField<NoiseSession>("noiseSession")

        val desktop = NoiseInitiatorSession(randomKey())
        val keyHex = desktop.getLocalStaticPublicKey().hex()
        handshakeOnLink(desktop, fragments)

        assertNotSame("a new session answers", oldSession, getField<NoiseSession>("noiseSession"))
        val answer = requestOnLink(desktop, pairingConfirm(keyHex), fragments)
        assertEquals(true, answer.getJSONObject("result").getBoolean("confirmed"))
        assertTrue(repo.isDeviceKnown(keyHex))
        assertFalse(repo.isDeviceKnown(old.getLocalStaticPublicKey().hex()))
        assertEquals(LINK_MTU, getField<ConcurrentHashMap<String, Int>>("deviceMtu")[ADDRESS])
        verify(exactly = 0) { gatt.cancelConnection(any()) }
    }

    /**
     * The session that replaces a confirmed one starts unconfirmed: a request
     * before its pairing.confirm is refused. The old session's sender, keys
     * and pending requests have ended.
     */
    @Test
    fun theSessionThatReplacesAConfirmedOneStartsUnconfirmed() = runBlocking<Unit> {
        coEvery { callback.onPairingConfirmationRequired(any(), any(), any()) } returns true
        val fragments = captureFragments()
        openLink()
        val old = NoiseInitiatorSession(randomKey())
        handshakeOnLink(old, fragments)
        requestOnLink(old, pairingConfirm(old.getLocalStaticPublicKey().hex()), fragments)
        assertEquals(true, getField<Boolean>("pairingConfirmed"))
        val oldSession = getField<NoiseSession>("noiseSession")
        val secrets = oldSession.secretArraysForTest().filterKeys { it == "sendKey" || it == "recvKey" }
        val sender = server.boundSender()!!.second
        val pending = CompletableDeferred<Response>()
        router.registerPendingResponse(BACKUP_ID, pending)

        val desktop = NoiseInitiatorSession(randomKey())
        handshakeOnLink(desktop, fragments)

        assertEquals(false, getField<Boolean>("pairingConfirmed"))
        assertNull("the new session confirms no one", server.confirmedConnection())
        val refusal = requestOnLink(desktop, GENERATE_KEY, fragments)
        assertEquals(ErrorCodes.PAIRING_REQUIRED, refusal.getJSONObject("error").getInt("code"))
        coVerify(exactly = 0) { requestHandler.handleRawRequest(any<ByteArray>()) }

        assertTrue("the old session's pending request has ended", pending.isCompleted)
        assertFalse("the old session's sender is dropped", server.holdsSenderForTest(oldSession))
        val outcome = runCatching { sender.sendEncryptedMessage(BACKUP_REQUEST) }
        assertTrue("got $outcome", outcome.exceptionOrNull() is IOException)
        eventually("the old session's keys are zeroed") { secrets.values.all { k -> k.all { it == 0.toByte() } } }
    }

    /** A pairing question still open for the old session ends with it, and a late yes grants nothing. */
    @Test
    fun aQuestionOpenForTheOldSessionEndsWithIt() = runBlocking<Unit> {
        val asked = CompletableDeferred<Unit>()
        val decision = CompletableDeferred<Boolean>()
        val closed = CompletableDeferred<Unit>()
        coEvery { callback.onPairingConfirmationRequired(any(), any(), any()) } coAnswers {
            asked.complete(Unit)
            try {
                decision.await()
            } finally {
                closed.complete(Unit)
            }
        }
        val fragments = captureFragments()
        openLink()
        val old = NoiseInitiatorSession(randomKey())
        val oldHex = old.getLocalStaticPublicKey().hex()
        handshakeOnLink(old, fragments)
        writeOnLink(old.encrypt(pairingConfirm(oldHex)))
        withTimeout(TIMEOUT_MS) { asked.await() }

        val desktop = NoiseInitiatorSession(randomKey())
        handshakeOnLink(desktop, fragments)

        withTimeout(TIMEOUT_MS) { closed.await() }
        decision.complete(true)
        val refusal = requestOnLink(desktop, GENERATE_KEY, fragments)
        assertEquals(ErrorCodes.PAIRING_REQUIRED, refusal.getJSONObject("error").getInt("code"))
        assertFalse(repo.isDeviceKnown(oldHex))
        assertFalse(repo.isDeviceKnown(desktop.getLocalStaticPublicKey().hex()))
    }

    /**
     * The user approved the old session, and the approval passed its last
     * check when the link restarted and another desktop paired on it. The old
     * approval then takes no effect: it writes no record, and the new
     * desktop's record, which has the same BLE address, its confirmation and
     * its key in the request handler all stay.
     */
    @Test
    fun anApprovalOvertakenByANewSessionChangesNothingOfIt() = runBlocking<Unit> {
        val asked = AtomicBoolean()
        val held = CountDownLatch(1)
        val release = CountDownLatch(1)
        coEvery { callback.onPairingConfirmationRequired(any(), any(), any()) } coAnswers {
            asked.set(true)
            true
        }
        mockkStatic("com.automatethethings.xkey.lock.AppSealStateKt")
        // Asked after the approval and before it takes effect: the first
        // approval waits here, the later ones pass.
        every { appSealed() } answers {
            if (asked.get() && held.count > 0) {
                held.countDown()
                release.await(TIMEOUT_MS * 2, TimeUnit.MILLISECONDS)
            }
            false
        }
        val approvals = CopyOnWriteArrayList<String?>()
        every { requestHandler.setConnectedDevicePublicKeyHex(any()) } answers { approvals.add(firstArg()) }
        val fragments = captureFragments()
        openLink()
        val old = NoiseInitiatorSession(randomKey())
        val oldHex = old.getLocalStaticPublicKey().hex()
        handshakeOnLink(old, fragments)
        writeOnLink(old.encrypt(pairingConfirm(oldHex)))
        assertTrue("the old approval is held", held.await(TIMEOUT_MS, TimeUnit.MILLISECONDS))
        val oldRequests = getField<ConcurrentHashMap<Job, NoiseSession>>("requestJobs").keys.toList()
        assertEquals("the old approval still runs", 1, oldRequests.size)

        val desktop = NoiseInitiatorSession(randomKey())
        val keyHex = desktop.getLocalStaticPublicKey().hex()
        handshakeOnLink(desktop, fragments)
        val answer = requestOnLink(desktop, pairingConfirm(keyHex), fragments)
        assertEquals(true, answer.getJSONObject("result").getBoolean("confirmed"))
        val session = getField<NoiseSession>("noiseSession")

        release.countDown()
        withTimeout(TIMEOUT_MS) { oldRequests.forEach { it.join() } }

        assertFalse("the old approval writes no record", repo.isDeviceKnown(oldHex))
        assertTrue("the new desktop stays paired", repo.isDeviceKnown(keyHex))
        assertSame("the new session goes on", session, getField<NoiseSession>("noiseSession"))
        assertEquals(true, getField<Boolean>("pairingConfirmed"))
        assertEquals("the handler knows the new desktop", keyHex, approvals.last())
        assertFalse("the handler never hears of the old one", oldHex in approvals)
        verify(exactly = 0) { AuditLogger.logPairingApproved(oldHex, any(), any()) }
        verify(exactly = 0) { gatt.cancelConnection(any()) }
    }

    /**
     * A new program's identity message that arrives while an approval is
     * being written waits for it: the approval takes effect whole or not at
     * all, and the new session starts after it, unconfirmed.
     */
    @Test
    fun aNewSessionWaitsForAnApprovalThatIsBeingWritten() = runBlocking<Unit> {
        val hold = AtomicBoolean()
        val held = CountDownLatch(1)
        val release = CountDownLatch(1)
        val store = InMemorySharedPreferences()
        repo = PairedDeviceRepository(object : SharedPreferences by store {
            override fun edit(): SharedPreferences.Editor {
                if (hold.compareAndSet(true, false)) {
                    held.countDown()
                    release.await(TIMEOUT_MS * 2, TimeUnit.MILLISECONDS)
                }
                return store.edit()
            }
        })
        rebuildServer()
        coEvery { callback.onPairingConfirmationRequired(any(), any(), any()) } returns true
        val fragments = captureFragments()
        openLink()
        val old = NoiseInitiatorSession(randomKey())
        val oldHex = old.getLocalStaticPublicKey().hex()
        handshakeOnLink(old, fragments)
        val oldSession = getField<NoiseSession>("noiseSession")
        hold.set(true)
        writeOnLink(old.encrypt(pairingConfirm(oldHex)))
        assertTrue("the approval is being written", held.await(TIMEOUT_MS, TimeUnit.MILLISECONDS))

        val desktop = NoiseInitiatorSession(randomKey())
        val answered = reassemble(fragments).size
        writeOnLink(identityOf(desktop))
        Thread.sleep(HELD_MS)
        val meanwhile = getField<NoiseSession?>("noiseSession")
        release.countDown()
        assertSame("the old session is not replaced meanwhile", oldSession, meanwhile)

        eventually("a new session has started") {
            getField<NoiseSession?>("noiseSession").let { it != null && it !== oldSession }
        }
        eventually("the new session answers the identity") {
            reassemble(fragments).drop(answered).any { it.contentEquals(byteArrayOf(0x00)) }
        }
        assertEquals("the new session is unconfirmed", false, getField<Boolean>("pairingConfirmed"))
        assertTrue("the approval took effect whole", repo.isDeviceKnown(oldHex))
    }

    /**
     * Unpairing wins over an approval that is being written, also when it
     * comes from inside that step: here the record the pairing replaces is
     * reported as removed, and whoever hears of it unpairs the new desktop.
     */
    @Test
    fun anUnpairingFromInsideTheApprovalWins() = runBlocking<Unit> {
        coEvery { callback.onPairingConfirmationRequired(any(), any(), any()) } returns true
        val desktop = NoiseInitiatorSession(randomKey())
        val keyHex = desktop.getLocalStaticPublicKey().hex()
        val replacedHex = randomKey().hex()
        repo.addDevice(replacedHex, "replaced", ADDRESS)
        val unpairs = PairedDeviceRemovalListener { if (it == replacedHex) repo.removeDevice(keyHex) }
        PairedDeviceRepository.addRemovalListener(unpairs)
        try {
            val fragments = captureFragments()
            openLink()
            handshakeOnLink(desktop, fragments)
            val answered = reassemble(fragments).size

            writeOnLink(desktop.encrypt(pairingConfirm(keyHex)))

            verify(timeout = TIMEOUT_MS) { gatt.cancelConnection(device) }
            assertFalse("the record is gone", repo.isDeviceKnown(keyHex))
            assertEquals("the session is unconfirmed", false, getField<Boolean>("pairingConfirmed"))
            assertEquals("nothing is confirmed to the desktop", answered, reassemble(fragments).size)
            verify(exactly = 0) { requestHandler.setConnectedDevicePublicKeyHex(keyHex) }
        } finally {
            PairedDeviceRepository.removeRemovalListener(unpairs)
        }
    }

    /**
     * The removal took the record out just before the approval wrote it, and
     * the server hears of the removal only afterwards: the store knows of the
     * removal, so the approval writes no record and the desktop is told that
     * it is not paired. The session ends when the server hears of it.
     */
    @Test
    fun anUnpairingHeardOfAfterTheApprovalTakesTheRecordBack() = runBlocking<Unit> {
        coEvery { callback.onPairingConfirmationRequired(any(), any(), any()) } returns true
        val desktop = NoiseInitiatorSession(randomKey())
        val keyHex = desktop.getLocalStaticPublicKey().hex()
        val removed = CountDownLatch(1)
        val tell = CountDownLatch(1)
        val first = AtomicBoolean(true)
        val slow = PairedDeviceRemovalListener {
            if (it == keyHex && first.compareAndSet(true, false)) {
                removed.countDown()
                tell.await(TIMEOUT_MS * 2, TimeUnit.MILLISECONDS)
            }
        }
        // Listeners are told in the order they were added: this one, then the server.
        PairedDeviceRepository.addRemovalListener(slow)
        try {
            rebuildServer()
            val fragments = captureFragments()
            openLink()
            handshakeOnLink(desktop, fragments)
            val removal = thread { repo.removeDevice(keyHex) }
            assertTrue(removed.await(TIMEOUT_MS, TimeUnit.MILLISECONDS))
            val answered = reassemble(fragments).size
            writeOnLink(desktop.encrypt(pairingConfirm(keyHex)))
            val answer = JSONObject(String(desktop.decrypt(frameAt(answered, fragments))))
            assertFalse("nothing is confirmed to the desktop", answer.has("result"))
            assertEquals(ErrorCodes.PAIRING_REQUIRED, answer.getJSONObject("error").getInt("code"))
            coVerify(exactly = 1) { callback.onPairingConfirmationRequired(any(), any(), any()) }
            assertFalse("the approval wrote nothing", repo.isDeviceKnown(keyHex))

            tell.countDown()
            removal.join(TIMEOUT_MS)

            assertFalse("the removal came through", removal.isAlive)
            assertFalse("the record is gone", repo.isDeviceKnown(keyHex))
            assertEquals("the session is unconfirmed", false, getField<Boolean>("pairingConfirmed"))
            verify(timeout = TIMEOUT_MS) { gatt.cancelConnection(device) }
        } finally {
            tell.countDown()
            PairedDeviceRepository.removeRemovalListener(slow)
        }
    }

    /**
     * The desktop is unpaired while the user is asked about it, and the
     * server hears of the removal only after the link has gone: the approval
     * leaves no record, so the next connection finds the desktop unknown and
     * asks again.
     */
    @Test
    fun anUnpairingHeardOfAfterTheLinkHasGoneLeavesTheDesktopUnknown() = runBlocking<Unit> {
        val key = randomKey()
        val keyHex = NoiseInitiatorSession(key).getLocalStaticPublicKey().hex()
        val removed = CountDownLatch(1)
        val tell = CountDownLatch(1)
        val first = AtomicBoolean(true)
        val slow = PairedDeviceRemovalListener {
            if (it == keyHex && first.compareAndSet(true, false)) {
                removed.countDown()
                tell.await(TIMEOUT_MS * 2, TimeUnit.MILLISECONDS)
            }
        }
        var removal: Thread? = null
        coEvery { callback.onPairingConfirmationRequired(any(), any(), any()) } answers {
            if (removal == null) {
                removal = thread { repo.removeDevice(keyHex) }
                removed.await(TIMEOUT_MS, TimeUnit.MILLISECONDS)
            }
            true
        }
        // Listeners are told in the order they were added: this one, then the server.
        PairedDeviceRepository.addRemovalListener(slow)
        try {
            rebuildServer()
            val fragments = captureFragments()
            openLink()
            val desktop = NoiseInitiatorSession(key)
            handshakeOnLink(desktop, fragments)
            writeOnLink(desktop.encrypt(pairingConfirm(keyHex)))
            assertTrue("the record is removed", removed.await(TIMEOUT_MS, TimeUnit.MILLISECONDS))
            eventually("the approval has ended") {
                getField<ConcurrentHashMap<Job, NoiseSession>>("requestJobs").isEmpty()
            }

            linkCallback().onConnectionStateChange(device, 0, BluetoothProfile.STATE_DISCONNECTED)
            eventually("the link has gone") { getField<NoiseSession?>("noiseSession") == null }
            tell.countDown()
            removal!!.join(TIMEOUT_MS)
            assertFalse("the removal came through", removal!!.isAlive)

            assertFalse("the desktop is unknown", repo.isDeviceKnown(keyHex))
            openLink()
            val again = NoiseInitiatorSession(key)
            handshakeOnLink(again, fragments)
            assertEquals("a reconnect confirms nothing", false, getField<Boolean>("pairingConfirmed"))
            val answer = requestOnLink(again, pairingConfirm(keyHex), fragments)
            assertEquals(true, answer.getJSONObject("result").getBoolean("confirmed"))
            coVerify(exactly = 2) { callback.onPairingConfirmationRequired(any(), any(), any()) }
        } finally {
            tell.countDown()
            PairedDeviceRepository.removeRemovalListener(slow)
        }
    }

    /**
     * A desktop that names a paired key in its identity message and then
     * authenticates with its own is refused before anybody is asked: nothing
     * is stored for it, and the record of the key it named stays.
     */
    @Test
    fun aDesktopThatNamedAnotherKeyIsRefusedAndLeavesNoRecord() = runBlocking<Unit> {
        every { AuditLogger.logPairingDenied(any(), any(), any()) } just runs
        coEvery { callback.onPairingConfirmationRequired(any(), any(), any()) } returns true
        val named = NoiseInitiatorSession(randomKey())
        val namedHex = named.getLocalStaticPublicKey().hex()
        repo.addDevice(namedHex, "named", ADDRESS)
        val desktop = NoiseInitiatorSession(randomKey())
        val keyHex = desktop.getLocalStaticPublicKey().hex()
        val fragments = captureFragments()
        openLink()
        handshakeOnLink(desktop, fragments, identityOf(named))
        val answered = reassemble(fragments).size

        writeOnLink(desktop.encrypt(pairingConfirm(keyHex)))
        eventually("the request has ended") {
            (reassemble(fragments).size > answered || getField<NoiseSession?>("noiseSession") == null) &&
                getField<ConcurrentHashMap<Job, NoiseSession>>("requestJobs").isEmpty()
        }

        assertFalse("nothing is stored for the desktop", repo.isDeviceKnown(keyHex))
        assertTrue("the named desktop stays paired", repo.isDeviceKnown(namedHex))
        val error = JSONObject(String(desktop.decrypt(frameAt(answered, fragments)))).getJSONObject("error")
        assertEquals(ErrorCodes.PAIRING_REJECTED, error.getInt("code"))
        assertEquals("Claimed public key does not match the authenticated peer", error.getString("message"))
        verify(exactly = 1) { AuditLogger.logPairingDenied(any(), any(), any()) }
        verify(exactly = 1) { AuditLogger.logPairingDenied(keyHex, "desktop", "public_key_mismatch") }
        coVerify(exactly = 0) { callback.onPairingConfirmationRequired(any(), any(), any()) }
        assertEquals(false, getField<Boolean>("pairingConfirmed"))
    }

    /**
     * An enrollment is refused after its desktop was unpaired and paired
     * again: the later pairing stays, also when the store could not be read
     * as the enrollment began.
     */
    @Test
    fun aRefusedEnrollmentLeavesALaterPairing() = runBlocking<Unit> {
        every { AuditLogger.logDeviceEnrollmentRefused(any(), any(), any(), any()) } just runs
        coEvery { callback.onPairingConfirmationRequired(any(), any(), any()) } returns true
        for (unreadable in listOf(false, true)) {
            val store = InMemorySharedPreferences()
            // While set, a read from inside the enrollment fails: up to its
            // refusal, which finds the store readable again.
            val failing = AtomicBoolean(unreadable)
            repo = PairedDeviceRepository(object : SharedPreferences by store {
                override fun getString(key: String, defValue: String?): String? {
                    if (failing.get() &&
                        Throwable().stackTrace.any { it.methodName == "performPostPairingEnrollment" }
                    ) {
                        throw SecurityException("the key store is busy")
                    }
                    return store.getString(key, defValue)
                }
            })
            val approved = AtomicBoolean()
            val held = CountDownLatch(1)
            val release = CountDownLatch(1)
            every { AuditLogger.logPairingApproved(any(), any(), any()) } answers { approved.set(true) }
            useTrustedComputing(TC_ENABLED.copy(requireFullAttestation = true)) {
                // The enrollment's own read, on its thread: a cancelled
                // enrollment that is past it goes on to its refusal.
                if (approved.get() && held.count > 0) {
                    held.countDown()
                    release.await(TIMEOUT_MS * 2, TimeUnit.MILLISECONDS)
                }
            }
            val desktop = NoiseInitiatorSession(randomKey())
            val keyHex = desktop.getLocalStaticPublicKey().hex()
            reconnect(desktop, claimedPeerKeyHex = keyHex)
            captureFragments()
            call("handleApplicationMessage", device, desktop.encrypt(pairingConfirm(keyHex)))
            assertTrue("the enrollment has begun", held.await(TIMEOUT_MS, TimeUnit.MILLISECONDS))
            val refused = repo.pairingGeneration(keyHex)

            repo.removeDevice(keyHex)
            repo.addDevice(keyHex, "desktop")
            val later = repo.pairingGeneration(keyHex)
            assertNotEquals(refused, later)
            // Who deletes a desktop's grants does so when told of its removal.
            val told = CopyOnWriteArrayList<String>()
            val listener = PairedDeviceRemovalListener { told.add(it) }
            PairedDeviceRepository.addRemovalListener(listener)
            try {
                failing.set(false)
                release.countDown()
                eventually("the enrollment has ended") {
                    getField<ConcurrentHashMap<Job, NoiseSession>>("requestJobs").isEmpty()
                }
            } finally {
                PairedDeviceRepository.removeRemovalListener(listener)
            }

            assertEquals("unreadable: $unreadable", later, repo.pairingGeneration(keyHex))
            assertEquals("its grants stay", emptyList<String>(), told.toList())
            server.destroy()
            awaitScopeFinished(server)
        }
    }

    /**
     * The refusal of a pairing waits for the desktop's notifications as long
     * as every answer does: the refused session is not dropped under it.
     */
    @Test
    fun aRefusalWaitsForTheDesktopsNotifications() = runBlocking<Unit> {
        coEvery { callback.onPairingConfirmationRequired(any(), any(), any()) } returns false
        assertRefusalWaitsForNotifications("Pairing rejected by user")
    }

    /** The same for a refusal without a question. */
    @Test
    fun aRefusalByTheNewDeviceGateWaitsForTheDesktopsNotifications() = runBlocking<Unit> {
        useTrustedComputing(TC_ENABLED.copy(trustNewDevices = false))
        assertRefusalWaitsForNotifications("This phone does not pair with new devices")
    }

    private fun assertRefusalWaitsForNotifications(message: String) {
        val denied = CountDownLatch(1)
        every { AuditLogger.logPairingDenied(any(), any(), any()) } answers { denied.countDown() }
        val fragments = captureFragments()
        openLink()
        val desktop = NoiseInitiatorSession(randomKey())
        handshakeOnLink(desktop, fragments)
        val answered = reassemble(fragments).size
        writeCccd(enable = false)
        writeOnLink(desktop.encrypt(pairingConfirm(desktop.getLocalStaticPublicKey().hex())))
        assertTrue("the pairing is refused", denied.await(TIMEOUT_MS, TimeUnit.MILLISECONDS))
        Thread.sleep(REFUSAL_DELAY_MS)
        assertEquals("nothing is sent without notifications", answered, reassemble(fragments).size)

        writeCccd(enable = true)

        val error = JSONObject(String(desktop.decrypt(frameAt(answered, fragments)))).getJSONObject("error")
        assertEquals(ErrorCodes.PAIRING_REJECTED, error.getInt("code"))
        assertEquals(message, error.getString("message"))
        eventually("the refused session is dropped") { getField<NoiseSession?>("noiseSession") == null }
    }

    /**
     * The desktop never turns its notifications on: the refused session
     * stays while its refusal waits for them, and is dropped once the
     * attempt to send it has failed.
     */
    @Test
    fun aRefusedSessionIsDroppedWhenItsRefusalCannotBeSent() = runBlocking<Unit> {
        val denied = CountDownLatch(1)
        every { AuditLogger.logPairingDenied(any(), any(), any()) } answers { denied.countDown() }
        coEvery { callback.onPairingConfirmationRequired(any(), any(), any()) } returns false
        rebuildServer(readyTimeoutMs = 2 * REFUSAL_DELAY_MS)
        val fragments = captureFragments()
        openLink()
        val desktop = NoiseInitiatorSession(randomKey())
        handshakeOnLink(desktop, fragments)
        val session = getField<NoiseSession>("noiseSession")
        val answered = reassemble(fragments).size
        writeCccd(enable = false)

        writeOnLink(desktop.encrypt(pairingConfirm(desktop.getLocalStaticPublicKey().hex())))
        assertTrue("the pairing is refused", denied.await(TIMEOUT_MS, TimeUnit.MILLISECONDS))
        Thread.sleep(REFUSAL_DELAY_MS)

        assertSame("the session stays while its refusal waits", session, getField<NoiseSession?>("noiseSession"))
        eventually("the refused session is dropped") { getField<NoiseSession?>("noiseSession") == null }
        assertEquals("the refusal was not sent", answered, reassemble(fragments).size)
        assertNull(getField<BluetoothDevice?>("connectedDevice"))
    }

    /**
     * A retry reads the refused session, fails to decrypt on it and waits to
     * start anew just as the refused session is being dropped: it is
     * answered and pairs.
     */
    @Test
    fun aRetryOvertakenByTheEndOfTheRefusedSessionPairs() = runBlocking<Unit> {
        assertRetryDuringTheCleanupPairs { cleanupGoesOn, retry ->
            retry()
            cleanupGoesOn()
        }
    }

    /** The same when the session is dropped before the retry gets to decrypt on it. */
    @Test
    fun aRetryThatFindsItsSessionDroppedBeforeItDecryptsPairs() = runBlocking<Unit> {
        assertRetryDuringTheCleanupPairs { cleanupGoesOn, retry ->
            // The cleanup now waits for the Noise lock first, the retry behind it.
            val noise = getField<Mutex>("noiseMutex")
            noise.lock()
            cleanupGoesOn()
            Thread.sleep(HELD_MS)
            retry()
            noise.unlock()
        }
    }

    /**
     * Refuses a first desktop and holds the end of its session; [order] then
     * lets that go on and the next program's identity message come in.
     */
    private suspend fun assertRetryDuringTheCleanupPairs(
        order: suspend (cleanupGoesOn: () -> Unit, retry: () -> Unit) -> Unit
    ) {
        every { AuditLogger.logPairingDenied(any(), any(), any()) } just runs
        val asked = AtomicBoolean()
        coEvery { callback.onPairingConfirmationRequired(any(), any(), any()) } answers { !asked.compareAndSet(false, true) }
        val fragments = captureFragments()
        openLink()
        val refused = NoiseInitiatorSession(randomKey())
        val refusedHex = refused.getLocalStaticPublicKey().hex()
        handshakeOnLink(refused, fragments)
        val old = getField<NoiseSession>("noiseSession")
        val state = getField<Mutex>("stateMutex")
        state.lock()
        val refusal = requestOnLink(refused, pairingConfirm(refusedHex), fragments)
        assertEquals(ErrorCodes.PAIRING_REJECTED, refusal.getJSONObject("error").getInt("code"))
        // The refused session's end now waits for the state lock.
        Thread.sleep(REFUSAL_DELAY_MS)
        assertSame("the refused session is still there", old, getField<NoiseSession?>("noiseSession"))

        val desktop = NoiseInitiatorSession(randomKey())
        val answered = reassemble(fragments).size
        order({ state.unlock() }) {
            writeOnLink(identityOf(desktop))
            Thread.sleep(HELD_MS)
        }

        assertArrayEquals("the identity is answered", byteArrayOf(0x00), frameAt(answered, fragments))
        shakeHandsOnLink(desktop, fragments)
        val keyHex = desktop.getLocalStaticPublicKey().hex()
        val answer = requestOnLink(desktop, pairingConfirm(keyHex), fragments)
        assertEquals(true, answer.getJSONObject("result").getBoolean("confirmed"))
        assertTrue(repo.isDeviceKnown(keyHex))
        assertFalse(repo.isDeviceKnown(refusedHex))
        assertEquals(LINK_MTU, getField<ConcurrentHashMap<String, Int>>("deviceMtu")[ADDRESS])
    }

    /**
     * An identity message starts nothing once its session was replaced by a
     * newer one, and nothing on a link that has ended, also when the same
     * device has a new one.
     */
    @Test
    fun aLateIdentityMessageLeavesANewerSessionAndANewLinkAlone() = runBlocking<Unit> {
        val fragments = captureFragments()
        openLink()
        handshakeOnLink(NoiseInitiatorSession(randomKey()), fragments)
        val old = getField<NoiseSession>("noiseSession")
        val oldLink = getField<CoroutineContext>("sessionQueue")
        handshakeOnLink(NoiseInitiatorSession(randomKey()), fragments)
        val newer = getField<NoiseSession>("noiseSession")
        assertNotSame(old, newer)
        val late = identityOf(NoiseInitiatorSession(randomKey()))

        assertEquals(false, withContext(oldLink) { call("startAgainForIdentity", device, old, late) })
        assertEquals(false, withContext(oldLink) { call("startAgainForIdentity", device, null, late) })
        assertSame("the newer session goes on", newer, getField<NoiseSession>("noiseSession"))

        linkCallback().onConnectionStateChange(device, 0, BluetoothProfile.STATE_DISCONNECTED)
        eventually("the link has gone") { getField<NoiseSession?>("noiseSession") == null }
        for (session in listOf(old, newer, null)) {
            assertEquals(false, withContext(oldLink) { call("startAgainForIdentity", device, session, late) })
        }
        assertNull("nothing starts on a link that ended", getField<NoiseSession?>("noiseSession"))

        openLink()
        eventually("the new link has a session") { getField<NoiseSession?>("noiseSession") != null }
        val onNewLink = getField<NoiseSession>("noiseSession")
        for (session in listOf(newer, onNewLink, null)) {
            assertEquals(false, withContext(oldLink) { call("startAgainForIdentity", device, session, late) })
        }
        assertSame("the new link's session goes on", onNewLink, getField<NoiseSession>("noiseSession"))
    }

    /** Nor does it on a link whose input has ended while its last events are still handled. */
    @Test
    fun anIdentityMessageOnADrainingLinkStartsNothing() = runBlocking<Unit> {
        val fragments = captureFragments()
        openLink()
        handshakeOnLink(NoiseInitiatorSession(randomKey()), fragments)
        val session = getField<NoiseSession>("noiseSession")
        val link = getField<CoroutineContext>("sessionQueue")
        val inputEnded = link.javaClass.getDeclaredField("inputEnded").apply { isAccessible = true }
        val message = identityOf(NoiseInitiatorSession(randomKey()))

        inputEnded.set(link, true)
        assertEquals(false, withContext(link) { call("startAgainForIdentity", device, session, message) })
        assertSame("the session stays", session, getField<NoiseSession>("noiseSession"))

        inputEnded.set(link, false)
        assertEquals(true, withContext(link) { call("startAgainForIdentity", device, session, message) })
        assertNotSame("an open link starts anew", session, getField<NoiseSession>("noiseSession"))
    }

    /** After a refusal for want of a screen, a retry on the same link before the refused session is dropped pairs. */
    @Test
    fun aRetryRightAfterAnUnaskedRefusalPairsOnTheSameLink() = runBlocking<Unit> {
        assertRetryOnTheLinkPairs(late = false) { throw PairingPromptUnavailableException() }
    }

    /** The same once the refused session was dropped, without the stack reporting a disconnect. */
    @Test
    fun aRetryLongAfterAnUnaskedRefusalPairsOnTheSameLink() = runBlocking<Unit> {
        assertRetryOnTheLinkPairs(late = true) { throw PairingPromptUnavailableException() }
    }

    /** After a tapped Deny, a retry on the same link before the refused session is dropped pairs. */
    @Test
    fun aRetryRightAfterADenyPairsOnTheSameLink() = runBlocking<Unit> {
        assertRetryOnTheLinkPairs(late = false) { false }
    }

    /** The same once the refused session was dropped, without the stack reporting a disconnect. */
    @Test
    fun aRetryLongAfterADenyPairsOnTheSameLink() = runBlocking<Unit> {
        assertRetryOnTheLinkPairs(late = true) { false }
    }

    /**
     * On a link whose session was dropped only an identity message starts a
     * new one; anything else is answered by nothing.
     */
    @Test
    fun onlyAnIdentityMessageStartsASessionOnALinkWithoutOne() = runBlocking<Unit> {
        every { AuditLogger.logPairingDenied(any(), any(), any()) } just runs
        coEvery { callback.onPairingConfirmationRequired(any(), any(), any()) } returns false
        val fragments = captureFragments()
        openLink()
        val desktop = NoiseInitiatorSession(randomKey())
        handshakeOnLink(desktop, fragments)
        requestOnLink(desktop, pairingConfirm(desktop.getLocalStaticPublicKey().hex()), fragments)
        eventually("the refused session is dropped") { getField<NoiseSession?>("noiseSession") == null }
        val answered = reassemble(fragments).size

        writeOnLink(desktop.encrypt(GENERATE_KEY))
        writeOnLink(randomKey())
        Thread.sleep(HELD_MS)

        assertNull("no session is started", getField<NoiseSession?>("noiseSession"))
        assertEquals("nothing is answered", answered, reassemble(fragments).size)
        writeOnLink(identityOf(NoiseInitiatorSession(randomKey())))
        assertArrayEquals(byteArrayOf(0x00), frameAt(answered, fragments))
    }

    /**
     * The old program ended after the identity exchange, before the
     * handshake or in the middle of it: the next program's identity message
     * starts a new session, which completes the handshake and pairs.
     */
    @Test
    fun aNewDesktopOnALinkWithAnUnfinishedHandshakePairs() = runBlocking<Unit> {
        coEvery { callback.onPairingConfirmationRequired(any(), any(), any()) } returns true
        for (messages in 0..1) {
            val fragments = captureFragments()
            openLink()
            val old = NoiseInitiatorSession(randomKey())
            writeOnLink(identityOf(old))
            frameAt(0, fragments)
            if (messages == 1) {
                writeOnLink(old.createHandshakeMessage1())
                frameAt(1, fragments)
            }
            val oldSession = getField<NoiseSession>("noiseSession")

            val desktop = NoiseInitiatorSession(randomKey())
            val keyHex = desktop.getLocalStaticPublicKey().hex()
            handshakeOnLink(desktop, fragments)

            assertNotSame("a new session answers", oldSession, getField<NoiseSession>("noiseSession"))
            val answer = requestOnLink(desktop, pairingConfirm(keyHex), fragments)
            assertEquals(true, answer.getJSONObject("result").getBoolean("confirmed"))
            assertTrue(repo.isDeviceKnown(keyHex))
            assertFalse(repo.isDeviceKnown(old.getLocalStaticPublicKey().hex()))
            linkCallback().onConnectionStateChange(device, 0, BluetoothProfile.STATE_DISCONNECTED)
            eventually("the link has ended") { getField<BluetoothDevice?>("connectedDevice") == null }
        }
        verify(exactly = 0) { gatt.cancelConnection(any()) }
    }

    /**
     * Any other message during the handshake that is no valid handshake
     * message ends the session as before, and starts no other.
     */
    @Test
    fun anyOtherMessageInAnUnfinishedHandshakeEndsTheSession() = runBlocking<Unit> {
        val identity = byteArrayOf(0x01) + randomKey()
        val messages = listOf(
            identity.copyOf(identity.size - 2),
            identity + 0x00,
            identity.copyOf().also { it[0] = 0x02 }
        )
        for (message in messages) {
            val fragments = captureFragments()
            openLink()
            writeOnLink(identityOf(NoiseInitiatorSession(randomKey())))
            frameAt(0, fragments)

            writeOnLink(message)

            eventually("the session has ended") { getField<NoiseSession?>("noiseSession") == null }
            Thread.sleep(HELD_MS)
            assertNull("no session is started", getField<NoiseSession?>("noiseSession"))
            assertEquals("nothing is answered", 1, reassemble(fragments).size)
            linkCallback().onConnectionStateChange(device, 0, BluetoothProfile.STATE_DISCONNECTED)
        }
    }

    /**
     * The old program turned notifications off as it ended. The new session
     * answers once the new program has turned them on again.
     */
    @Test
    fun theNewSessionAnswersOnceNotificationsAreOnAgain() = runBlocking<Unit> {
        val fragments = captureFragments()
        openLink()
        handshakeOnLink(NoiseInitiatorSession(randomKey()), fragments)
        val oldSession = getField<NoiseSession>("noiseSession")
        val answered = reassemble(fragments).size
        writeCccd(enable = false)

        writeOnLink(identityOf(NoiseInitiatorSession(randomKey())))
        eventually("a new session has started") {
            getField<NoiseSession?>("noiseSession").let { it != null && it !== oldSession }
        }
        assertEquals("nothing is sent while notifications are off", answered, reassemble(fragments).size)
        writeCccd(enable = true)

        assertArrayEquals(byteArrayOf(0x00), frameAt(answered, fragments))
        verify(exactly = 0) { gatt.cancelConnection(any()) }
    }

    /**
     * Any other message that does not decrypt, of another size or with
     * another first byte, ends the session and the connection.
     */
    @Test
    fun anyOtherMessageThatDoesNotDecryptEndsTheConnection() = runBlocking<Unit> {
        val identity = byteArrayOf(0x01) + randomKey()
        val messages = listOf(
            identity.copyOf(identity.size - 1),
            identity + 0x00,
            identity.copyOf().also { it[0] = 0x02 }
        )
        for (message in messages) {
            val fragments = captureFragments()
            openLink()
            handshakeOnLink(NoiseInitiatorSession(randomKey()), fragments)
            val answered = reassemble(fragments).size

            writeOnLink(message)

            verify(timeout = TIMEOUT_MS, exactly = 1) { gatt.cancelConnection(device) }
            assertEquals(ConnectionState.Disconnected, server.connectionState.value)
            assertNull("no session is started", getField<NoiseSession?>("noiseSession"))
            assertEquals("nothing is answered", answered, reassemble(fragments).size)
            clearMocks(gatt, answers = false)
            linkCallback().onConnectionStateChange(device, 0, BluetoothProfile.STATE_DISCONNECTED)
        }
    }

    /**
     * A real application message can look like an identity message: 33 bytes
     * and the version byte first. It decrypts, so it is answered as a request
     * on the session it arrived on.
     */
    @Test
    fun anApplicationMessageThatLooksLikeAnIdentityMessageIsAnsweredOnItsSession() = runBlocking<Unit> {
        val request = """{"method":"abcd"}""".toByteArray()
        val fragments = captureFragments()
        openLink()
        val desktop = NoiseInitiatorSession(randomKey())
        handshakeOnLink(desktop, fragments)
        val session = getField<NoiseSession>("noiseSession")
        val answered = reassemble(fragments).size

        // The first byte of the ciphertext changes with each nonce.
        var sent = 0
        var found = false
        while (!found && sent < 10_000) {
            val message = desktop.encrypt(request)
            assertEquals(33, message.size)
            writeOnLink(message)
            sent++
            found = message[0] == 0x01.toByte()
            if (found || sent % 100 == 0) frameAt(answered + sent - 1, fragments)
        }

        assertTrue("no message looked like an identity message", found)
        val replies = reassemble(fragments).drop(answered).map { JSONObject(String(desktop.decrypt(it))) }
        assertEquals(sent, replies.size)
        assertTrue(replies.all { it.getJSONObject("error").getInt("code") == ErrorCodes.PAIRING_REQUIRED })
        assertSame("the session goes on", session, getField<NoiseSession>("noiseSession"))
        verify(exactly = 0) { gatt.cancelConnection(any()) }
    }

    // ---------------------------------------------------------------------
    // Connection-scoped sends
    // ---------------------------------------------------------------------

    /**
     * A send scoped to the current confirmed connection goes out on that
     * connection's own session, and its desktop decrypts the request.
     */
    @Test
    fun aScopedSendOnTheCurrentConfirmedConnectionReachesItsDesktop() = runBlocking<Unit> {
        val desktop = NoiseInitiatorSession(randomKey())
        val keyHex = desktop.getLocalStaticPublicKey().hex()
        repo.addDevice(keyHex, "desktop")
        reconnect(desktop, claimedPeerKeyHex = keyHex)
        val confirmed = server.confirmedConnection() ?: error("the connection confirms no one")
        // The only scoped send path: a sender bound to this connection.
        val bound = server.boundSender()?.second ?: error("no bound sender")
        assertEquals(keyHex, confirmed.peerPublicKeyHex)
        val fragments = captureFragments()

        bound.sendEncryptedMessageOn(confirmed, BACKUP_REQUEST)

        val request = JSONObject(String(desktop.decrypt(reassemble(fragments).single())))
        assertEquals("remote.backup.create", request.getString("method"))
    }

    /**
     * Another paired desktop reconnects on the same transport before the
     * send: the send scoped to the first desktop's connection is refused and
     * nothing is encrypted to the new one.
     */
    @Test
    fun aScopedSendAfterAnotherDesktopReconnectedIsRefused() = runBlocking<Unit> {
        val first = NoiseInitiatorSession(randomKey())
        val firstHex = first.getLocalStaticPublicKey().hex()
        repo.addDevice(firstHex, "desktop")
        reconnect(first, claimedPeerKeyHex = firstHex)
        val confirmed = server.confirmedConnection() ?: error("the connection confirms no one")
        // The only scoped send path: a sender bound to this connection.
        val bound = server.boundSender()?.second ?: error("no bound sender")

        val second = NoiseInitiatorSession(randomKey())
        val secondHex = second.getLocalStaticPublicKey().hex()
        repo.addDevice(secondHex, "second desktop")
        val replacement = reconnect(second, claimedPeerKeyHex = secondHex)
        val nonce = replacement.sendNonceForTest()

        val outcome = runCatching { bound.sendEncryptedMessageOn(confirmed, BACKUP_REQUEST) }

        assertTrue("got $outcome", outcome.exceptionOrNull() is ConnectionChangedException)
        assertEquals("nothing is encrypted to the new desktop", nonce, replacement.sendNonceForTest())
        assertNoNotification()
    }

    /**
     * The reconnect lands after the early check and before encryption:
     * admission itself refuses the send, and the desktop that reconnected
     * receives nothing.
     */
    @Test
    fun aScopedSendReplacedAfterTheEarlyCheckIsRefusedAtAdmission() = runBlocking<Unit> {
        val first = NoiseInitiatorSession(randomKey())
        val firstHex = first.getLocalStaticPublicKey().hex()
        repo.addDevice(firstHex, "desktop")
        reconnect(first, claimedPeerKeyHex = firstHex)
        val confirmed = server.confirmedConnection() ?: error("the connection confirms no one")
        // The only scoped send path: a sender bound to this connection.
        val bound = server.boundSender()?.second ?: error("no bound sender")

        val second = NoiseInitiatorSession(randomKey())
        val secondHex = second.getLocalStaticPublicKey().hex()
        repo.addDevice(secondHex, "second desktop")
        var replacement: NoiseSession? = null
        var nonce = -1L
        server.beforeAdmissionForTest = {
            if (replacement == null) {
                replacement = reconnect(second, claimedPeerKeyHex = secondHex)
                nonce = replacement!!.sendNonceForTest()
            }
        }

        val outcome = runCatching {
            withTimeout(TIMEOUT_MS) { bound.sendEncryptedMessageOn(confirmed, BACKUP_REQUEST) }
        }
        server.beforeAdmissionForTest = null

        val late = replacement ?: error("the second desktop never reconnected")
        assertTrue("got $outcome", outcome.exceptionOrNull() is ConnectionChangedException)
        assertEquals("nothing is encrypted to the new desktop", nonce, late.sendNonceForTest())
        assertNoNotification()
    }

    /**
     * A desktop share has passed every check before the transport and waits
     * for admission (the notification channel and the send mutex); the key
     * is set to private meanwhile. Admission refuses it: nothing is
     * encrypted or notified and the share is refused by policy.
     */
    @Test
    fun aShareWhoseKeyTurnsPrivateWhileItWaitsForAdmissionSendsNothing() = runBlocking<Unit> {
        assertRevokedAtAdmission { it.makePrivate() }
    }

    /** As above, with the peer's grant for the key removed instead. */
    @Test
    fun aShareWhosePeerGrantIsRemovedWhileItWaitsForAdmissionSendsNothing() = runBlocking<Unit> {
        assertRevokedAtAdmission { it.removeGrant() }
    }

    /**
     * The service builds a share session from a fresh desktop lookup each
     * time and re-reads it on every [ShareSession.isCurrent]: lookups on one
     * live session share one sender, so the session stays current until
     * another session replaces it.
     */
    @Test
    fun repeatedLookupsOnOneLiveSessionGiveOneShareSession() = runBlocking<Unit> {
        val desktop = NoiseInitiatorSession(randomKey())
        val keyHex = desktop.getLocalStaticPublicKey().hex()
        repo.addDevice(keyHex, "desktop")
        reconnect(desktop, claimedPeerKeyHex = keyHex)

        assertTrue("one session, one sender", server.boundSender()!!.second === server.boundSender()!!.second)
        val first = shareSessionAsTheServiceReadsIt()!!
        assertEquals(keyHex, first.peerPublicKeyHex)
        assertTrue("a second lookup is the same session", first.sameAs(shareSessionAsTheServiceReadsIt()))
        assertTrue("the session stays current on an unchanged session", first.isCurrent())

        val other = NoiseInitiatorSession(randomKey())
        val otherHex = other.getLocalStaticPublicKey().hex()
        repo.addDevice(otherHex, "other desktop")
        reconnect(other, claimedPeerKeyHex = otherHex)
        assertFalse("another session is another share session", first.isCurrent())
    }

    /**
     * An ordinary disconnect, no revocation: the sender cached for the
     * session is dropped, so nothing keeps the ended session reachable, and
     * the session's traffic keys are zeroed.
     */
    @Test
    fun anOrdinaryDisconnectDropsTheCachedSenderAndZeroesTheSessionKeys() = runBlocking<Unit> {
        val desktop = NoiseInitiatorSession(randomKey())
        val keyHex = desktop.getLocalStaticPublicKey().hex()
        repo.addDevice(keyHex, "desktop")
        val session = reconnect(desktop, claimedPeerKeyHex = keyHex)
        val secrets = session.secretArraysForTest().filterKeys { it == "sendKey" || it == "recvKey" }
        assertEquals("the session has its traffic keys", 2, secrets.size)
        val sender = server.boundSender()!!.second
        assertTrue("the session's sender is cached", server.holdsSenderForTest(session))

        call("handleDeviceDisconnected", device)

        assertFalse("the ended session's sender is dropped", server.holdsSenderForTest(session))
        assertTrue("no sender is cached", server.sendersEmptyForTest)
        assertNull("a lookup after the end finds nothing", server.boundSender())
        eventually("the session keys are zeroed") { secrets.values.all { k -> k.all { it == 0.toByte() } } }
        try {
            sender.sendEncryptedMessage("""{"jsonrpc":"2.0","id":3,"method":"remote.ping"}""".toByteArray())
            fail("a send on the ended session must be refused")
        } catch (e: IOException) {
            // The session ended.
        }
    }

    /**
     * destroy() retires the live session and cancels the server's scope at
     * once, before the retirement job can be dispatched: the session's keys
     * are zeroed all the same.
     */
    @Test
    fun destroyZeroesTheSessionKeysThoughItsScopeIsCancelledBeforeTheRetirementRuns() = runBlocking<Unit> {
        val desktop = NoiseInitiatorSession(randomKey())
        val keyHex = desktop.getLocalStaticPublicKey().hex()
        repo.addDevice(keyHex, "desktop")
        val session = reconnect(desktop, claimedPeerKeyHex = keyHex)
        val secrets = session.secretArraysForTest().filterKeys { it == "sendKey" || it == "recvKey" }
        assertEquals("the session has its traffic keys", 2, secrets.size)
        server.boundSender()!!

        server.destroy()

        assertTrue("no sender is cached", server.sendersEmptyForTest)
        eventually("the session keys are zeroed") { secrets.values.all { k -> k.all { it == 0.toByte() } } }
    }

    /** As XKeyGattService.shareSession: a fresh lookup, re-read on every check. */
    private fun shareSessionAsTheServiceReadsIt(): ShareSession? =
        server.connectedDesktop(router)?.let { d ->
            ShareSession.of(listOf(ShareSession.Transport(d.sender, d.router))) { it.sameAs(shareSessionAsTheServiceReadsIt()) }
        }

    private suspend fun assertRevokedAtAdmission(revoke: suspend (SharedKeyStore) -> Unit) = coroutineScope {
        val desktop = NoiseInitiatorSession(randomKey())
        val keyHex = desktop.getLocalStaticPublicKey().hex()
        repo.addDevice(keyHex, "desktop")
        val session = reconnect(desktop, claimedPeerKeyHex = keyHex)
        val share = ShareSession.of(listOf(ShareSession.Transport(server.boundSender()!!.second, router))) { true }!!
        assertEquals(keyHex, share.peerPublicKeyHex)
        val store = SharedKeyStore(keyHex)
        val baseline = SharePermissionLedger.baselineForTest(store.keyId)
        val fragments = captureFragments()
        val paused = CompletableDeferred<Unit>()
        val resume = CompletableDeferred<Unit>()
        server.beforeAdmissionForTest = {
            paused.complete(Unit)
            resume.await()
        }
        val sending = async {
            runCatching {
                DesktopKeyShare(share, SHARE_TIMEOUT_MS)
                    .send(baseline, store.entity, null, PEM, null, store.permission, store.current)
            }
        }
        withTimeout(TIMEOUT_MS) { paused.await() }
        val nonce = session.sendNonceForTest()

        revoke(store)
        resume.complete(Unit)

        val outcome = withTimeout(TIMEOUT_MS) { sending.await() }
        server.beforeAdmissionForTest = null
        assertEquals(
            "the share must be refused by policy, got $outcome",
            DesktopKeyShare.Outcome.Refused(DesktopShareDecision.POLICY_DENIED),
            outcome.getOrNull()
        )
        assertEquals("a refused send must consume no nonce", nonce, session.sendNonceForTest())
        assertTrue("nothing may be written", fragments.isEmpty())
        assertNoNotification()
    }

    // ---------------------------------------------------------------------
    // Helpers
    // ---------------------------------------------------------------------

    /**
     * Runs msg1 and msg2 of a handshake with [desktop] on a fresh responder
     * and installs it as the connecting session, as the identity exchange
     * leaves it.
     */
    private suspend fun startHandshake(desktop: NoiseInitiatorSession, claimedPeerKeyHex: String): NoiseSession {
        val session = NoiseSession().also { it.loadStaticKey(context) }
        val msg2 = session.processHandshakeMessage(desktop.createHandshakeMessage1())
            ?: throw AssertionError("the responder produced no msg2")
        desktop.processHandshakeMessage2(msg2)
        setField("connectedDevice", device)
        setField("noiseSession", session)
        setField("remotePublicKeyHex", claimedPeerKeyHex)
        setField("authenticatedPeerKeyHex", null)
        setField("identityExchangeComplete", true)
        setField("pairingConfirmed", false)
        getField<ConcurrentHashMap<String, Int>>("deviceMtu")[ADDRESS] = 247
        getField<ConcurrentHashMap<String, Boolean>>("notificationEnabled")[ADDRESS] = true
        getField<ConcurrentHashMap<String, CompletableDeferred<Unit>>>("notificationReady")[ADDRESS] =
            CompletableDeferred(Unit)
        getField<MutableStateFlow<ConnectionState>>("_connectionState").value = ConnectionState.Connecting
        return session
    }

    /**
     * Rebuilds [server] reading trusted computing [settings], as the service
     * wires it, so its policy checks run.
     */
    private fun useTrustedComputing(settings: TrustedComputingSettingsData, whenRead: () -> Unit = {}) {
        val trustedComputing = mockk<TrustedComputingSettingsRepository>()
        coEvery { trustedComputing.getSettings() } answers {
            whenRead()
            settings
        }
        server = GattServer(
            context,
            requestHandler,
            messageRouter = router,
            pairingCallback = callback,
            pairedDeviceRepository = repo,
            trustedComputingSettingsRepository = trustedComputing
        )
        setField("gattServer", gatt)
        setField("responseCharacteristic", mockk<BluetoothGattCharacteristic>(relaxed = true))
    }

    /** Replaces [server] by one built after [repo] or a removal listener was set up. */
    private fun rebuildServer(
        asks: PairingConfirmationCallback? = callback,
        readyTimeoutMs: Long = TIMEOUT_MS
    ) {
        server.destroy()
        server = GattServer(
            context,
            requestHandler,
            messageRouter = router,
            pairingCallback = asks,
            pairedDeviceRepository = repo,
            notificationReadyTimeoutMs = readyTimeoutMs
        )
        setField("gattServer", gatt)
        setField("responseCharacteristic", mockk<BluetoothGattCharacteristic>(relaxed = true))
    }

    /** Completes a handshake with [desktop], its msg3 through the server, and returns the responder. */
    private suspend fun reconnect(desktop: NoiseInitiatorSession, claimedPeerKeyHex: String): NoiseSession {
        val session = startHandshake(desktop, claimedPeerKeyHex)
        call("handleHandshakeMessage", device, desktop.createHandshakeMessage3())
        desktop.finalizeHandshake()
        assertTrue("the handshake completed", server.isSessionEstablished())
        return session
    }

    /** The callback the Bluetooth stack drives the server through. */
    private fun linkCallback(): BluetoothGattServerCallback = getField("gattCallback")

    /** Connects [device] as the stack reports it: the link, its MTU, and notifications on. */
    private fun openLink() {
        linkCallback().onConnectionStateChange(device, 0, BluetoothProfile.STATE_CONNECTED)
        linkCallback().onMtuChanged(device, LINK_MTU)
        writeCccd(enable = true)
    }

    private fun writeCccd(enable: Boolean) {
        val cccd = mockk<BluetoothGattDescriptor>(relaxed = true)
        every { cccd.uuid } returns GattServer.CCCD_UUID
        val value = byteArrayOf(if (enable) 0x01 else 0x00, 0x00)
        linkCallback().onDescriptorWriteRequest(device, 0, cccd, false, false, 0, value)
    }

    /** Writes [message] to the control point, in fragments, as the desktop does. */
    private fun writeOnLink(message: ByteArray) {
        val controlPoint = mockk<BluetoothGattCharacteristic>(relaxed = true)
        every { controlPoint.uuid } returns GattServer.CONTROL_POINT_UUID
        Fragmenter().fragment(message).forEach {
            linkCallback().onCharacteristicWriteRequest(device, 0, controlPoint, false, false, 0, it)
        }
    }

    private fun identityOf(desktop: NoiseInitiatorSession): ByteArray =
        byteArrayOf(0x01) + desktop.getLocalStaticPublicKey()

    /** The identity exchange and the whole handshake of an unknown [desktop], over the open link. */
    private fun handshakeOnLink(
        desktop: NoiseInitiatorSession,
        fragments: List<ByteArray>,
        identity: ByteArray = identityOf(desktop)
    ) {
        val answered = reassemble(fragments).size
        writeOnLink(identity)
        assertArrayEquals("the identity is answered", byteArrayOf(0x00), frameAt(answered, fragments))
        shakeHandsOnLink(desktop, fragments)
    }

    /** The handshake of [desktop] after its identity message was answered. */
    private fun shakeHandsOnLink(desktop: NoiseInitiatorSession, fragments: List<ByteArray>) {
        val answered = reassemble(fragments).size
        writeOnLink(desktop.createHandshakeMessage1())
        desktop.processHandshakeMessage2(frameAt(answered, fragments))
        writeOnLink(desktop.createHandshakeMessage3())
        desktop.finalizeHandshake()
        eventually("the handshake completed") { server.isSessionEstablished() }
    }

    /**
     * [refuse] answers the first pairing question: the desktop gets that
     * refusal, and another program then pairs on the same link, before the
     * refused session is dropped or, when [late], after it. The stack reports
     * no disconnect and no connection in between.
     */
    private fun assertRetryOnTheLinkPairs(late: Boolean, refuse: () -> Boolean) {
        every { AuditLogger.logPairingDenied(any(), any(), any()) } just runs
        val asked = AtomicBoolean()
        coEvery { callback.onPairingConfirmationRequired(any(), any(), any()) } answers {
            if (asked.compareAndSet(false, true)) refuse() else true
        }
        val fragments = captureFragments()
        openLink()
        val refused = NoiseInitiatorSession(randomKey())
        val refusedHex = refused.getLocalStaticPublicKey().hex()
        handshakeOnLink(refused, fragments)
        val refusal = requestOnLink(refused, pairingConfirm(refusedHex), fragments)
        assertEquals(ErrorCodes.PAIRING_REJECTED, refusal.getJSONObject("error").getInt("code"))
        if (late) {
            eventually("the refused session is dropped") { getField<NoiseSession?>("noiseSession") == null }
        }

        val desktop = NoiseInitiatorSession(randomKey())
        val keyHex = desktop.getLocalStaticPublicKey().hex()
        handshakeOnLink(desktop, fragments)
        val session = getField<NoiseSession>("noiseSession")
        // The end of the refused session passes and leaves this one alone.
        if (!late) Thread.sleep(REFUSAL_DELAY_MS)
        val answer = requestOnLink(desktop, pairingConfirm(keyHex), fragments)

        assertEquals(true, answer.getJSONObject("result").getBoolean("confirmed"))
        assertSame("the new session goes on", session, getField<NoiseSession>("noiseSession"))
        assertTrue(repo.isDeviceKnown(keyHex))
        assertFalse(repo.isDeviceKnown(refusedHex))
        assertEquals(LINK_MTU, getField<ConcurrentHashMap<String, Int>>("deviceMtu")[ADDRESS])
    }

    /** Sends [request] from [desktop] over the open link and returns the decrypted answer. */
    private fun requestOnLink(desktop: NoiseInitiatorSession, request: ByteArray, fragments: List<ByteArray>): JSONObject {
        val answered = reassemble(fragments).size
        writeOnLink(desktop.encrypt(request))
        return JSONObject(String(desktop.decrypt(frameAt(answered, fragments))))
    }

    /** Waits for the frame with this [index] among [fragments]. */
    private fun frameAt(index: Int, fragments: List<ByteArray>): ByteArray {
        eventually("frame $index is sent") { reassemble(fragments).size > index }
        return reassemble(fragments)[index]
    }

    /** Records every fragment written to the response characteristic, in order. */
    private fun captureFragments(): List<ByteArray> {
        val fragments = CopyOnWriteArrayList<ByteArray>()
        val characteristic = mockk<BluetoothGattCharacteristic>(relaxed = true)
        every { characteristic.setValue(any<ByteArray>()) } answers {
            fragments.add(firstArg<ByteArray>().copyOf())
            true
        }
        setField("responseCharacteristic", characteristic)
        return fragments
    }

    /** Reassembles [fragments] into the frames they carried. */
    private fun reassemble(fragments: List<ByteArray>): List<ByteArray> {
        val reassembler = FragmentReassembler()
        return fragments.mapNotNull { reassembler.addFragment(it) }
    }

    /** Calls the private suspend member [name] of the server, as its GATT callbacks do. */
    private suspend fun call(name: String, vararg args: Any?): Any? =
        suspendCoroutineUninterceptedOrReturn { continuation ->
            val method = GattServer::class.java.declaredMethods
                .single { it.name == name && it.parameterCount == args.size + 1 }
                .apply { isAccessible = true }
            try {
                method.invoke(server, *args, continuation)
            } catch (e: InvocationTargetException) {
                throw e.targetException
            }
        }

    private fun assertNoNotification() {
        verify(exactly = 0) { gatt.notifyCharacteristicChanged(any(), any(), any()) }
        verify(exactly = 0) { gatt.notifyCharacteristicChanged(any(), any(), any(), any<ByteArray>()) }
    }

    private fun eventually(what: String, check: () -> Boolean) {
        val deadline = System.currentTimeMillis() + TIMEOUT_MS
        while (!check()) {
            if (System.currentTimeMillis() > deadline) fail("timed out waiting until $what")
            Thread.sleep(10)
        }
    }

    private fun setField(name: String, value: Any?) {
        GattServer::class.java.getDeclaredField(name).apply { isAccessible = true }.set(server, value)
    }

    @Suppress("UNCHECKED_CAST")
    private fun <T> getField(name: String): T =
        GattServer::class.java.getDeclaredField(name).apply { isAccessible = true }.get(server) as T
}
