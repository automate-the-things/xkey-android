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

package com.automatethethings.xkey.ble.fido

import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothGatt
import android.bluetooth.BluetoothGattDescriptor
import android.bluetooth.BluetoothGattServer
import android.bluetooth.BluetoothGattServerCallback
import android.bluetooth.BluetoothGattService
import android.bluetooth.BluetoothManager
import android.bluetooth.BluetoothProfile
import android.bluetooth.BluetoothStatusCodes
import android.content.Context
import com.automatethethings.xkey.crypto.AppDataKey
import com.automatethethings.xkey.crypto.AppSealKeyring
import com.automatethethings.xkey.lock.AppSeal
import com.automatethethings.xkey.lock.SealReason
import com.automatethethings.xkey.testing.ReleaseMocks
import com.automatethethings.xkey.ui.FakeAndroidKeyStore
import io.mockk.every
import io.mockk.mockk
import io.mockk.slot
import kotlinx.coroutines.test.StandardTestDispatcher
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import java.util.Collections

/**
 * A sealed app answers every CTAP request over BLE with
 * CTAP2_ERR_OPERATION_DENIED and never reaches the authenticator, so no
 * prompt is shown and no user-presence keepalive is sent. Once unsealed, the
 * same request reaches it.
 */
@RunWith(RobolectricTestRunner::class)
class FidoGattServerSealTest {

    @get:Rule
    val releaseMocks = ReleaseMocks()

    private val context = mockk<Context>(relaxed = true)
    private val manager = mockk<BluetoothManager>()
    private val stack = mockk<BluetoothGattServer>(relaxed = true)
    private val device = mockk<BluetoothDevice>(relaxed = true)
    private val callback = slot<BluetoothGattServerCallback>()
    private val added = slot<BluetoothGattService>()
    private val notified = Collections.synchronizedList(mutableListOf<ByteArray>())
    private val keyring = mockk<AppSealKeyring>()
    private val dispatcher = StandardTestDispatcher()
    private val handler = PromptingHandler()

    private lateinit var server: FidoGattServer

    /** Stands for the authenticator: each request it gets would put a prompt up. */
    private class PromptingHandler : FidoMessageHandler {
        val requests = Collections.synchronizedList(mutableListOf<ByteArray>())
        val prompts = Collections.synchronizedList(mutableListOf<ByteArray>())
        override suspend fun handle(request: ByteArray, onWaitingForUser: (Boolean) -> Unit): ByteArray {
            requests += request
            prompts += request
            onWaitingForUser(true)
            return byteArrayOf(Ctap2.OK.toByte())
        }
    }

    @Before
    fun setUp() {
        AppSealKeyring.uninstallForTest()
        AppSealKeyring.install(keyring)
        every { device.address } returns "02:00:00:00:00:01"
        every { context.getSystemService(Context.BLUETOOTH_SERVICE) } returns manager
        every { manager.openGattServer(context, capture(callback)) } returns stack
        every { stack.addService(capture(added)) } answers {
            callback.captured.onServiceAdded(BluetoothGatt.GATT_SUCCESS, added.captured)
            true
        }
        every { stack.notifyCharacteristicChanged(any(), any(), any(), any<ByteArray>()) } answers {
            notified += arg<ByteArray>(3)
            BluetoothStatusCodes.SUCCESS
        }
        every { stack.sendResponse(any(), any(), any(), any(), any()) } returns true
        server = FidoGattServer(context, handler, dispatcher = dispatcher)
        assertTrue(server.start())
        callback.captured.onConnectionStateChange(device, BluetoothGatt.GATT_SUCCESS, BluetoothProfile.STATE_CONNECTED)
        val cccd = added.captured.getCharacteristic(FidoBle.STATUS_UUID).getDescriptor(FidoBle.CCCD_UUID)
        callback.captured.onDescriptorWriteRequest(
            device, 1, cccd, false, true, 0, BluetoothGattDescriptor.ENABLE_NOTIFICATION_VALUE
        )
    }

    @After
    fun tearDown() {
        server.destroy()
        AppSealKeyring.uninstallForTest()
    }

    private fun sealed(on: Boolean) {
        every { keyring.dataKey } returns if (on) null else mockk<AppDataKey>()
    }

    private fun send(request: ByteArray) {
        val control = added.captured.getCharacteristic(FidoBle.CONTROL_POINT_UUID)
        FidoBle.fragment(FidoBle.CMD_MSG, request, 20).forEach {
            callback.captured.onCharacteristicWriteRequest(device, 2, control, false, true, 0, it)
        }
    }

    /** Runs the server's work and reports each notification sent, until a whole reply is in. */
    private fun awaitReply(): FidoBleReassembler.Result.Complete {
        repeat(MAX_STEPS) {
            dispatcher.scheduler.runCurrent()
            var seen = -1
            while (seen != notified.size) {
                seen = notified.size
                callback.captured.onNotificationSent(device, BluetoothGatt.GATT_SUCCESS)
            }
            val r = FidoBleReassembler()
            var result: FidoBleReassembler.Result = FidoBleReassembler.Result.Incomplete
            synchronized(notified) { notified.filter { it[0] != FidoBle.CMD_KEEPALIVE } }
                .forEach { result = r.accept(it) }
            if (result is FidoBleReassembler.Result.Complete) return result
            dispatcher.scheduler.advanceTimeBy(STEP_MILLIS)
        }
        throw AssertionError("no reply; frames: ${notified.size}")
    }

    private fun keepalives() = synchronized(notified) { notified.count { it[0] == FidoBle.CMD_KEEPALIVE } }

    @Test
    fun `an elapsed seal timeout denies the request with no screen start or service tick`() {
        FakeAndroidKeyStore.install()
        FakeAndroidKeyStore.clear()
        AppSealKeyring.uninstallForTest()
        AppSeal.resetForTest()
        val dir = java.nio.file.Files.createTempDirectory("app_seal").toFile()
        try {
            assertTrue(AppSeal.createAtLaunch(AppSealKeyring(dir, bootCount = { 1 })))
            assertFalse(AppSeal.isSealed)
            AppSeal.sealTimeoutMs = 0L

            send(byteArrayOf(Ctap2.CMD_GET_INFO.toByte()))
            val reply = awaitReply()

            assertEquals(Ctap2.ERR_OPERATION_DENIED.toByte(), reply.data.single())
            assertTrue("the request never reaches the authenticator", handler.requests.isEmpty())
            assertTrue(AppSeal.isSealed)
            assertEquals(SealReason.TIMEOUT, AppSeal.state.reason)
        } finally {
            AppSeal.resetForTest()
            FakeAndroidKeyStore.clear()
            dir.deleteRecursively()
        }
    }

    @Test
    fun `sealed, each CTAP request is denied and no prompt is shown`() {
        sealed(true)
        for (command in listOf(Ctap2.CMD_MAKE_CREDENTIAL, Ctap2.CMD_GET_ASSERTION, Ctap2.CMD_GET_INFO)) {
            notified.clear()
            send(byteArrayOf(command.toByte(), 0xA0.toByte()))
            val reply = awaitReply()

            assertEquals(FidoBle.CMD_MSG, reply.command)
            assertEquals(1, reply.data.size)
            assertEquals(Ctap2.ERR_OPERATION_DENIED.toByte(), reply.data[0])
            assertEquals("no user-presence keepalive while sealed", 0, keepalives())
        }
        assertTrue("no request reaches the authenticator while sealed", handler.requests.isEmpty())
        assertTrue("no prompt while sealed", handler.prompts.isEmpty())
    }

    @Test
    fun `unsealed, the request reaches the authenticator`() {
        sealed(false)
        send(byteArrayOf(Ctap2.CMD_GET_INFO.toByte()))
        val reply = awaitReply()

        assertEquals(Ctap2.OK.toByte(), reply.data[0])
        assertEquals(1, handler.requests.size)
    }

    private companion object {
        const val STEP_MILLIS = 50L
        const val MAX_STEPS = 100
    }
}
