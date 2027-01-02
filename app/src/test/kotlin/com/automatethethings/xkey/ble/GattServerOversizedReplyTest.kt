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

package com.automatethethings.xkey.ble

import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothGattCharacteristic
import android.bluetooth.BluetoothGattServer
import android.content.Context
import android.util.Log
import com.automatethethings.xkey.audit.AuditLogger
import com.automatethethings.xkey.protocol.ErrorCodes
import com.automatethethings.xkey.protocol.RequestHandler
import com.automatethethings.xkey.remote.BidirectionalMessageRouter
import com.automatethethings.xkey.settings.InMemorySharedPreferences
import com.automatethethings.xkey.settings.PairedDeviceRepository
import com.automatethethings.xkey.testing.ReleaseMocks
import com.automatethethings.xkey.transport.MessageTooLargeException
import io.mockk.coEvery
import io.mockk.every
import io.mockk.just
import io.mockk.mockk
import io.mockk.mockkObject
import io.mockk.mockkStatic
import io.mockk.runs
import java.lang.reflect.InvocationTargetException
import java.security.SecureRandom
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CopyOnWriteArrayList
import kotlin.coroutines.intrinsics.suspendCoroutineUninterceptedOrReturn
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.runBlocking
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Before
import org.junit.Rule
import org.junit.Test

/**
 * [GattServer] never encrypts a message its peer could not put together: a
 * reply over the limit is replaced by an INTERNAL_ERROR for the same request,
 * a message the phone starts fails with [MessageTooLargeException], and the
 * connection goes on after either.
 *
 * The desktop here is a real Noise initiator, so a message that was encrypted
 * and not sent would show: the next one would not decrypt.
 */
@Suppress("DEPRECATION")
class GattServerOversizedReplyTest {

    private companion object {
        const val ADDRESS = "AA:BB:CC:DD:EE:FF"

        /** Leaves 20 bytes for each fragment's payload, the smallest there is. */
        const val SMALLEST_MTU = 30

        /** 1000 fragments of 20 bytes, less the 16-byte encryption tag. */
        const val LARGEST_PLAINTEXT = 19_984

        val PONG = """{"jsonrpc":"2.0","id":2,"result":"pong"}""".toByteArray()

        fun request(id: Int, generation: Int): ByteArray =
            """{"jsonrpc":"2.0","id":$id,"generation":$generation,"method":"local.listKeys"}""".toByteArray()

        /** A JSON-RPC reply that serializes to exactly [size] bytes. */
        fun replyOf(size: Int): ByteArray {
            val head = """{"jsonrpc":"2.0","id":1,"result":""""
            val tail = "\"}"
            return (head + "a".repeat(size - head.length - tail.length) + tail).toByteArray()
        }
    }

    @get:Rule
    val releaseMocks = ReleaseMocks()

    private lateinit var context: Context
    private lateinit var repo: PairedDeviceRepository
    private lateinit var requestHandler: RequestHandler
    private lateinit var router: BidirectionalMessageRouter
    private lateinit var device: BluetoothDevice
    private lateinit var server: GattServer

    /** Every fragment notified since the last [takeMessages]. */
    private val fragments = CopyOnWriteArrayList<ByteArray>()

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

        context = mockk(relaxed = true)
        repo = PairedDeviceRepository(InMemorySharedPreferences())
        requestHandler = mockk(relaxed = true)
        router = BidirectionalMessageRouter(requestHandler)
        val gatt = mockk<BluetoothGattServer>(relaxed = true)
        every { gatt.notifyCharacteristicChanged(any(), any(), any()) } returns true
        device = mockk(relaxed = true)
        every { device.address } returns ADDRESS
        every { device.name } returns "desktop"
        val characteristic = mockk<BluetoothGattCharacteristic>(relaxed = true)
        every { characteristic.setValue(any<ByteArray>()) } answers {
            fragments.add(firstArg<ByteArray>().copyOf())
            true
        }
        server = GattServer(context, requestHandler, messageRouter = router, pairedDeviceRepository = repo)
        setField("gattServer", gatt)
        setField("responseCharacteristic", characteristic)
    }

    @After
    fun tearDown() {
        server.destroy()
        awaitScopeFinished(server)
    }

    @Test
    fun aReplyOfExactlyOneThousandFragmentsIsSentAndPutTogether() = runBlocking<Unit> {
        val desktop = connect()
        val reply = replyOf(LARGEST_PLAINTEXT)
        coEvery { requestHandler.handleRawRequest(any()) } returns reply

        ask(desktop, request(id = 1, generation = 10))

        assertEquals(1000, fragments.size)
        assertEquals(String(reply), takeMessages(desktop).single())
    }

    @Test
    fun aReplyOneByteLargerIsAnsweredWithAnErrorAndTheConnectionGoesOn() = runBlocking<Unit> {
        val desktop = connect()
        coEvery { requestHandler.handleRawRequest(any()) } returnsMany listOf(replyOf(LARGEST_PLAINTEXT + 1), PONG)

        ask(desktop, request(id = 41, generation = 410))

        // The error is the only message: takeMessages accepts no stray fragment.
        val answer = JSONObject(takeMessages(desktop).single())
        assertEquals(41, answer.getInt("id"))
        assertEquals(410, answer.getInt("generation"))
        val error = answer.getJSONObject("error")
        assertEquals(ErrorCodes.INTERNAL_ERROR, error.getInt("code"))
        assertEquals("Response does not fit one frame", error.getString("message"))

        ask(desktop, request(id = 2, generation = 20))
        assertEquals(String(PONG), takeMessages(desktop).single())
    }

    @Test
    fun anOversizedMessageOfABoundSenderFailsAndTheConnectionGoesOn() = runBlocking<Unit> {
        val desktop = connect()
        val sender = server.connectedDesktop(router)!!.sender
        val confirmed = sender.confirmedConnection() ?: throw AssertionError("the connection is not confirmed")

        assertRefused { sender.sendEncryptedMessage(ByteArray(LARGEST_PLAINTEXT + 1)) }
        assertRefused { sender.sendEncryptedMessageOn(confirmed, ByteArray(LARGEST_PLAINTEXT + 1)) {} }

        sender.sendEncryptedMessage(PONG)
        assertEquals(String(PONG), takeMessages(desktop).single())
        assertStillAnswers(desktop)
    }

    @Test
    fun anOversizedRequestOfThePhoneFailsAndTheConnectionGoesOn() = runBlocking<Unit> {
        val desktop = connect()
        val params = JSONObject().put("data", "a".repeat(LARGEST_PLAINTEXT))

        assertRefused {
            call("sendRequestAndWaitForResponse", getField<NoiseSession>("noiseSession"), "remote.test", params)
        }

        assertStillAnswers(desktop)
    }

    // -----------------------------------------------------------------
    // Helpers
    // -----------------------------------------------------------------

    /** Asserts [send] fails as too large and notifies nothing. */
    private suspend fun assertRefused(send: suspend () -> Unit) {
        try {
            send()
            fail("expected the message to be refused as too large")
        } catch (expected: MessageTooLargeException) {
            assertTrue("no fragment may be sent", fragments.isEmpty())
        }
    }

    private suspend fun assertStillAnswers(desktop: NoiseInitiatorSession) {
        coEvery { requestHandler.handleRawRequest(any()) } returns PONG
        ask(desktop, request(id = 2, generation = 20))
        assertEquals(String(PONG), takeMessages(desktop).single())
    }

    /** A paired desktop completes a handshake over a link with the smallest usable MTU. */
    private suspend fun connect(): NoiseInitiatorSession {
        val desktop = NoiseInitiatorSession(ByteArray(32).also { SecureRandom().nextBytes(it) })
        val keyHex = desktop.getLocalStaticPublicKey().joinToString("") { "%02x".format(it) }
        repo.addDevice(keyHex, "desktop")
        val session = NoiseSession().also { it.loadStaticKey(context) }
        val msg2 = session.processHandshakeMessage(desktop.createHandshakeMessage1())
            ?: throw AssertionError("the responder produced no msg2")
        desktop.processHandshakeMessage2(msg2)
        setField("connectedDevice", device)
        setField("noiseSession", session)
        setField("remotePublicKeyHex", keyHex)
        setField("authenticatedPeerKeyHex", null)
        setField("identityExchangeComplete", true)
        setField("pairingConfirmed", false)
        getField<ConcurrentHashMap<String, Int>>("deviceMtu")[ADDRESS] = SMALLEST_MTU
        getField<ConcurrentHashMap<String, Boolean>>("notificationEnabled")[ADDRESS] = true
        getField<ConcurrentHashMap<String, CompletableDeferred<Unit>>>("notificationReady")[ADDRESS] =
            CompletableDeferred(Unit)
        getField<MutableStateFlow<ConnectionState>>("_connectionState").value = ConnectionState.Connecting
        call("handleHandshakeMessage", device, desktop.createHandshakeMessage3())
        desktop.finalizeHandshake()
        assertTrue("the handshake completed", server.isSessionEstablished())
        fragments.clear()
        return desktop
    }

    /** Hands [request] to the server on the desktop's session; returns once it was answered. */
    private suspend fun ask(desktop: NoiseInitiatorSession, request: ByteArray) {
        call("handleApplicationMessage", device, desktop.encrypt(request))
    }

    /** Puts the notified fragments together and decrypts each message, leaving none behind. */
    private fun takeMessages(desktop: NoiseInitiatorSession): List<String> {
        val reassembler = FragmentReassembler()
        val messages = fragments.mapNotNull { reassembler.addFragment(it) }.map { String(desktop.decrypt(it)) }
        assertTrue("a message was left incomplete", !reassembler.isInProgress())
        fragments.clear()
        return messages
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
