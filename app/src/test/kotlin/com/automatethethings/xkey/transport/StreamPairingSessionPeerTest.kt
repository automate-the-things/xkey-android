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

package com.automatethethings.xkey.transport

import android.util.Log
import com.automatethethings.xkey.ble.PairingConfirmationCallback
import com.automatethethings.xkey.protocol.ErrorCodes
import com.automatethethings.xkey.protocol.Request
import com.automatethethings.xkey.protocol.Response
import com.automatethethings.xkey.protocol.TransportMethods
import com.automatethethings.xkey.testing.releaseMocks
import io.mockk.every
import io.mockk.mockkStatic
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.asCoroutineDispatcher
import kotlinx.coroutines.async
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.setMain
import kotlinx.coroutines.withTimeout
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

/**
 * [TransportMethods.onPeerAuthenticated]: a transport method family learns
 * the desktop's 32-byte Noise static key once per connection, only after the
 * connection is confirmed, and never for an unconfirmed or revoked peer.
 */
@OptIn(ExperimentalCoroutinesApi::class)
class StreamPairingSessionPeerTest {

    private lateinit var mainThread: ExecutorService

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
        // runRequest answers every desktop request on Dispatchers.Main.
        mainThread = Executors.newSingleThreadExecutor()
        Dispatchers.setMain(mainThread.asCoroutineDispatcher())
    }

    @After
    fun tearDown() {
        Dispatchers.resetMain()
        mainThread.shutdownNow()
        releaseMocks()
    }

    @Test
    fun aPairedDesktopIsAnnouncedOnceAfterItsConnectionIsConfirmed() = runBlocking {
        val family = RecordingFamily()
        StreamSessionHarness(transportMethods = listOf(family)).use { harness ->
            family.session = harness.pairing
            val desktop = harness.connectPaired()

            assertEquals(1, family.keys.size)
            assertEquals(32, family.keys.single().size)
            assertEquals(desktop.publicKeyHex.lowercase(), family.keys.single().toHex())
            assertEquals(
                "the connection must already be confirmed when the family hears of it",
                desktop.publicKeyHex.lowercase(),
                family.confirmedAtCall.single()?.lowercase(),
            )

            // A repeat pairing.confirm on the confirmed connection announces nothing new.
            val again = desktop.request("pairing.confirm", id = 2, params = confirmParams(desktop.publicKeyHex))
            assertTrue("expected success, got $again", again.getJSONObject("result").getBoolean("confirmed"))
            assertEquals(1, family.keys.size)
            desktop.close()
        }
    }

    @Test
    fun anApprovedPairingConfirmAnnouncesThePeerOnce() = runBlocking {
        val family = RecordingFamily()
        StreamSessionHarness(pairingCallback = callback(approve = true), transportMethods = listOf(family)).use { harness ->
            family.session = harness.pairing
            val desktop = harness.connectUnpaired()
            assertTrue("nothing is announced before pairing.confirm", family.keys.isEmpty())

            val reply = desktop.request("pairing.confirm", id = 3, params = confirmParams(desktop.publicKeyHex))

            assertTrue("expected success, got $reply", reply.getJSONObject("result").getBoolean("confirmed"))
            assertEquals(1, family.keys.size)
            assertEquals(desktop.publicKeyHex.lowercase(), family.keys.single().toHex())
            assertEquals(desktop.publicKeyHex.lowercase(), family.confirmedAtCall.single()?.lowercase())

            // A repeat pairing.confirm on the now-confirmed connection announces nothing new.
            val repeat = desktop.request("pairing.confirm", id = 4, params = confirmParams(desktop.publicKeyHex))
            assertTrue("expected success, got $repeat", repeat.getJSONObject("result").getBoolean("confirmed"))
            assertEquals(1, family.keys.size)
            desktop.close()
        }
    }

    @Test
    fun anUnconfirmedPeerIsNeverAnnounced() = runBlocking {
        val family = RecordingFamily()
        StreamSessionHarness(transportMethods = listOf(family)).use { harness ->
            val desktop = harness.connectUnpaired()

            val reply = desktop.request("system.ping", id = 5)

            assertEquals(ErrorCodes.PAIRING_REQUIRED, reply.getJSONObject("error").getInt("code"))
            assertTrue(family.keys.isEmpty())
            desktop.close()
        }
    }

    @Test
    fun aRejectedPairingConfirmAnnouncesNothing() = runBlocking {
        val family = RecordingFamily()
        StreamSessionHarness(pairingCallback = callback(approve = false), transportMethods = listOf(family)).use { harness ->
            val desktop = harness.connectUnpaired()

            val reply = desktop.request("pairing.confirm", id = 6, params = confirmParams(desktop.publicKeyHex))

            assertEquals(ErrorCodes.PAIRING_REJECTED, reply.getJSONObject("error").getInt("code"))
            assertTrue(family.keys.isEmpty())
            desktop.close()
        }
    }

    @Test
    fun aRevocationBeforeTheApprovalAnnouncesNothing() = runBlocking {
        val asked = CompletableDeferred<Unit>()
        val answer = CompletableDeferred<Boolean>()
        val callback = object : PairingConfirmationCallback {
            override suspend fun onPairingConfirmationRequired(deviceName: String, publicKeyFingerprint: String): Boolean {
                asked.complete(Unit)
                return answer.await()
            }
        }
        val family = RecordingFamily()
        StreamSessionHarness(pairingCallback = callback, transportMethods = listOf(family)).use { harness ->
            val desktop = harness.connectUnpaired()
            val confirmText = JSONObject()
                .put("jsonrpc", "2.0")
                .put("id", 7)
                .put("method", "pairing.confirm")
                .put("params", confirmParams(desktop.publicKeyHex))
                .toString()
                .toByteArray()
            val pending = async(Dispatchers.IO) { harness.pairing.interceptOrRoute(confirmText) }
            withTimeout(TIMEOUT_MS) { asked.await() }

            harness.repo.removeDevice(desktop.publicKeyHex)
            desktop.assertClosedByPhone()
            answer.complete(true)

            assertNull("the late approval answers nothing", withTimeout(TIMEOUT_MS) { pending.await() })
            assertTrue("a revoked peer must not be announced", family.keys.isEmpty())
            assertFalse(harness.repo.isDeviceKnown(desktop.publicKeyHex))
            desktop.close()
        }
    }

    @Test
    fun twoDesktopsAreAnnouncedWithTheirOwnKeys() = runBlocking {
        val family = RecordingFamily()
        StreamSessionHarness(transportMethods = listOf(family)).use { harness ->
            val first = harness.connectPaired()
            val second = harness.connectPaired()

            assertEquals(2, family.keys.size)
            assertEquals(first.publicKeyHex.lowercase(), family.keys[0].toHex())
            assertEquals(second.publicKeyHex.lowercase(), family.keys[1].toHex())
            assertNotEquals(family.keys[0].toHex(), family.keys[1].toHex())
            first.close()
            second.close()
        }
    }

    @Test
    fun everyFamilyGetsItsOwnCopyOfTheKey() = runBlocking {
        val scribbler = RecordingFamily(scribble = true)
        val reader = RecordingFamily()
        StreamSessionHarness(transportMethods = listOf(scribbler, reader)).use { harness ->
            val desktop = harness.connectPaired()

            assertEquals(1, reader.keys.size)
            assertEquals(
                "a family that overwrites its copy must not change another family's",
                desktop.publicKeyHex.lowercase(),
                reader.keys.single().toHex(),
            )
            desktop.close()
        }
    }

    /** A family that serves no method and records every peer it is told of. */
    private class RecordingFamily(private val scribble: Boolean = false) : TransportMethods {
        val keys = CopyOnWriteArrayList<ByteArray>()
        val confirmedAtCall = CopyOnWriteArrayList<String?>()
        @Volatile var session: StreamPairingSession? = null

        override fun handles(method: String): Boolean = false

        override suspend fun handle(request: Request): Response = error("serves no method")

        override fun onPeerAuthenticated(peerStaticKey: ByteArray) {
            keys.add(peerStaticKey.copyOf())
            confirmedAtCall.add(session?.confirmedPeerKeyHex())
            if (scribble) peerStaticKey.fill(0)
        }
    }

    private fun callback(approve: Boolean) = object : PairingConfirmationCallback {
        override suspend fun onPairingConfirmationRequired(deviceName: String, publicKeyFingerprint: String) = approve
    }

    private fun confirmParams(keyHex: String): JSONObject =
        JSONObject().put("deviceName", "desktop").put("publicKeyHex", keyHex)

    private fun ByteArray.toHex(): String = joinToString("") { "%02x".format(it) }

    private companion object {
        const val TIMEOUT_MS = 10_000L
    }
}
