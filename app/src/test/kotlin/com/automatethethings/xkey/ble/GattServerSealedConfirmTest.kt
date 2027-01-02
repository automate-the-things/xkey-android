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

import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothGattCharacteristic
import android.bluetooth.BluetoothGattServer
import android.content.Context
import android.os.SystemClock
import android.util.Log
import com.automatethethings.xkey.audit.AuditLogger
import com.automatethethings.xkey.crypto.AppDataKey
import com.automatethethings.xkey.crypto.AppSealKeyring
import com.automatethethings.xkey.lock.AppLock
import com.automatethethings.xkey.lock.AppSeal
import com.automatethethings.xkey.lock.AppSealState
import com.automatethethings.xkey.lock.SealReason
import com.automatethethings.xkey.protocol.ErrorCodes
import com.automatethethings.xkey.protocol.RequestHandler
import com.automatethethings.xkey.settings.InMemorySharedPreferences
import com.automatethethings.xkey.settings.PairedDeviceRepository
import com.automatethethings.xkey.testing.releaseMocks
import io.mockk.coEvery
import io.mockk.coVerify
import io.mockk.every
import io.mockk.mockk
import io.mockk.mockkObject
import io.mockk.mockkStatic
import io.mockk.verify
import java.lang.reflect.InvocationTargetException
import java.security.SecureRandom
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.TimeUnit
import kotlin.coroutines.intrinsics.suspendCoroutineUninterceptedOrReturn
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.runBlocking
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

/**
 * A sealed app refuses pairing.confirm over BLE, from a new and from a paired
 * desktop, with OPERATION_DENIED "App is sealed": before its parameters are
 * read, with no prompt and no change to the paired-device store. An approval
 * given after the app sealed changes nothing either.
 *
 * As in [GattServerSessionRaceTest], the connected state is installed by
 * reflection and the private entry point is called the same way.
 */
@Suppress("DEPRECATION")
class GattServerSealedConfirmTest {

    private companion object {
        const val ADDRESS = "AA:BB:CC:DD:EE:FF"
        const val ID = 3L
        const val GENERATION = 30L
    }

    private lateinit var context: Context
    private lateinit var repo: PairedDeviceRepository
    private lateinit var requestHandler: RequestHandler
    private lateinit var callback: PairingConfirmationCallback
    private lateinit var device: BluetoothDevice
    private lateinit var server: GattServer
    private val keyring = mockk<AppSealKeyring>()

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
        every { AuditLogger.logPairingApproved(any(), any(), any()) } returns Unit
        every { AuditLogger.logPairingDenied(any(), any(), any()) } returns Unit
        every { AuditLogger.logAppSealed(any()) } returns Unit
        every { AuditLogger.logAppLocked(any()) } returns Unit

        context = mockk(relaxed = true)
        repo = PairedDeviceRepository(InMemorySharedPreferences())
        requestHandler = mockk(relaxed = true)
        callback = mockk()
        coEvery { callback.onPairingConfirmationRequired(any(), any(), any()) } returns true
        val gatt = mockk<BluetoothGattServer>(relaxed = true)
        every { gatt.notifyCharacteristicChanged(any(), any(), any()) } returns true
        every { gatt.notifyCharacteristicChanged(any(), any(), any(), any<ByteArray>()) } returns 0
        device = mockk(relaxed = true)
        every { device.address } returns ADDRESS
        server = GattServer(context, requestHandler, pairingCallback = callback, pairedDeviceRepository = repo)
        setField("gattServer", gatt)
        setField("responseCharacteristic", mockk<BluetoothGattCharacteristic>(relaxed = true))

        every { keyring.dataKey } answers { held }
        every { keyring.seal() } answers {
            held = null
            true
        }
        AppSealKeyring.uninstallForTest()
        AppSealKeyring.install(keyring)
    }

    @After
    fun tearDown() {
        server.destroy()
        awaitScopeFinished(server)
        AppSealKeyring.uninstallForTest()
        AppSeal.resetForTest()
        AppLock.resetForTest()
        releaseMocks()
    }

    @Test
    fun aNewDesktopIsRefusedWhileSealedWithoutAPrompt() = runBlocking {
        val key = connect(paired = false)

        assertSealed(send(confirm(key)))

        assertNothingPaired(key, prompts = 0)
    }

    /** Unsealed this gets PAIRING_REQUIRED: the refusal comes before the parameters are read. */
    @Test
    fun aConfirmWithoutParamsIsRefusedAsSealed() = runBlocking {
        connect(paired = false)

        assertSealed(send("""{"jsonrpc":"2.0","id":$ID,"generation":$GENERATION,"method":"pairing.confirm"}"""))
    }

    @Test
    fun aPairedDesktopIsRefusedWhileSealedAndStaysConfirmed() = runBlocking {
        val key = connect(paired = true)

        assertSealed(send(confirm(key)))

        assertEquals(true, getField<Boolean>("pairingConfirmed"))
        assertEquals("the record is unchanged", "known", repo.getDevice(key)?.deviceName)
        coVerify(exactly = 0) { callback.onPairingConfirmationRequired(any(), any(), any()) }
        held = mockk()
        assertConfirmed(send(confirm(key)))
    }

    @Test
    fun anApprovalGivenAfterTheAppSealedChangesNothing() = runBlocking {
        held = mockk()
        coEvery { callback.onPairingConfirmationRequired(any(), any(), any()) } coAnswers {
            held = null
            true
        }
        val key = connect(paired = false)

        assertSealed(send(confirm(key)))

        assertNothingPaired(key, prompts = 1)
    }

    @Test
    fun anElapsedSealTimeoutSealsBeforeTheConfirmIsServed() = runBlocking {
        var now = 1_000L
        held = mockk()
        AppLock.resetForTest(clock = { now })
        AppSeal.start(AppSealState(clock = { now }, bootCount = { 1 }))
        AppSeal.state.markUnsealed()
        AppSeal.sealTimeoutMs = TimeUnit.HOURS.toMillis(1)
        val key = connect(paired = false)
        now += TimeUnit.MINUTES.toMillis(61)

        assertSealed(send(confirm(key)))

        assertEquals(SealReason.TIMEOUT, AppSeal.state.reason)
        assertNothingPaired(key, prompts = 0)
    }

    @Test
    fun unsealedAConfirmPromptsStoresAndConfirms() = runBlocking {
        held = mockk()
        val key = connect(paired = false)

        assertConfirmed(send(confirm(key)))

        assertTrue(repo.isDeviceKnown(key))
        assertEquals(true, getField<Boolean>("pairingConfirmed"))
    }

    @Test
    fun withNoKeyringAConfirmIsServedAndTheSealStateIsNotTouched() = runBlocking {
        AppSealKeyring.uninstallForTest()
        mockkObject(AppSeal)
        val key = connect(paired = false)

        assertConfirmed(send(confirm(key)))

        verify(exactly = 0) { AppSeal.sealedForRequest() }
        verify(exactly = 0) { AppSeal.checkTimeout() }
    }

    // ---------------------------------------------------------------------
    // Helpers
    // ---------------------------------------------------------------------

    private fun assertSealed(reply: JSONObject) {
        assertFalse("answered while sealed: $reply", reply.has("result"))
        val error = reply.getJSONObject("error")
        assertEquals("code of $reply", ErrorCodes.OPERATION_DENIED, error.getInt("code"))
        assertEquals("App is sealed", error.getString("message"))
        assertEquals(ID, reply.getLong("id"))
        assertEquals(GENERATION, reply.getLong("generation"))
    }

    private fun assertConfirmed(reply: JSONObject) =
        assertTrue("$reply", reply.getJSONObject("result").getBoolean("confirmed"))

    private fun assertNothingPaired(key: String, prompts: Int) {
        coVerify(exactly = prompts) { callback.onPairingConfirmationRequired(any(), any(), any()) }
        assertFalse(repo.isDeviceKnown(key))
        assertEquals(false, getField<Boolean>("pairingConfirmed"))
        verify(exactly = 0) { requestHandler.setConnectedDevicePublicKeyHex(key) }
        verify(exactly = 0) { AuditLogger.logPairingApproved(any(), any(), any()) }
    }

    private fun confirm(key: String): String =
        """{"jsonrpc":"2.0","id":$ID,"generation":$GENERATION,"method":"pairing.confirm",""" +
            """"params":{"publicKeyHex":"$key","deviceName":"desktop"}}"""

    private suspend fun send(request: String): JSONObject {
        val reply = call("interceptOrRoute", request.toByteArray()) as ByteArray?
        return JSONObject(String(reply ?: throw AssertionError("no answer"), Charsets.UTF_8))
    }

    /** Installs a desktop with its handshake done, and returns its key. */
    private suspend fun connect(paired: Boolean): String {
        val desktop = NoiseInitiatorSession(ByteArray(32).also { SecureRandom().nextBytes(it) })
        val key = desktop.getLocalStaticPublicKey().joinToString("") { "%02x".format(it) }
        if (paired) repo.addDevice(key, "known")
        val session = NoiseSession().also { it.loadStaticKey(context) }
        val msg2 = session.processHandshakeMessage(desktop.createHandshakeMessage1())
            ?: throw AssertionError("the responder produced no msg2")
        desktop.processHandshakeMessage2(msg2)
        session.processHandshakeMessage(desktop.createHandshakeMessage3())
        desktop.finalizeHandshake()
        setField("connectedDevice", device)
        setField("noiseSession", session)
        setField("remotePublicKeyHex", key)
        setField("authenticatedPeerKeyHex", key)
        setField("identityExchangeComplete", true)
        setField("pairingConfirmed", paired)
        getField<ConcurrentHashMap<String, Int>>("deviceMtu")[ADDRESS] = 247
        getField<ConcurrentHashMap<String, Boolean>>("notificationEnabled")[ADDRESS] = true
        getField<ConcurrentHashMap<String, CompletableDeferred<Unit>>>("notificationReady")[ADDRESS] =
            CompletableDeferred(Unit)
        getField<MutableStateFlow<ConnectionState>>("_connectionState").value =
            ConnectionState.Connected("desktop", ADDRESS)
        return key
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

    private fun setField(name: String, value: Any?) {
        GattServer::class.java.getDeclaredField(name).apply { isAccessible = true }.set(server, value)
    }

    @Suppress("UNCHECKED_CAST")
    private fun <T> getField(name: String): T =
        GattServer::class.java.getDeclaredField(name).apply { isAccessible = true }.get(server) as T
}
