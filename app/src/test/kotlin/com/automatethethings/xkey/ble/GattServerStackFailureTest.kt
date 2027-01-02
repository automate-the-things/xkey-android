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

import android.app.Application
import android.bluetooth.BluetoothAdapter
import android.bluetooth.BluetoothGatt
import android.bluetooth.BluetoothGattServer
import android.bluetooth.BluetoothGattServerCallback
import android.bluetooth.BluetoothGattService
import android.bluetooth.BluetoothManager
import android.content.Context
import com.automatethethings.xkey.enterprise.EnterprisePolicyStoreHolder
import com.automatethethings.xkey.testing.ReleaseMocks
import io.mockk.every
import io.mockk.mockk
import io.mockk.slot
import io.mockk.verify
import org.junit.After
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/**
 * The xkey [GattServer] when the Bluetooth stack fails: a service the stack
 * did not register is not a running server, and a stack that throws while the
 * server stops does not keep the rest of the stop from running.
 *
 * The application is a plain one: the app's own reads the enterprise policy
 * in the background, and without an Android Keystore here the store it builds
 * reads as unreadable and stays in the process for the tests that follow.
 */
@RunWith(RobolectricTestRunner::class)
@Config(application = Application::class)
class GattServerStackFailureTest {

    @get:Rule
    val releaseMocks = ReleaseMocks()

    private val context = mockk<Context>(relaxed = true)
    private val manager = mockk<BluetoothManager>(relaxed = true)
    private val adapter = mockk<BluetoothAdapter>(relaxed = true)
    private val stack = mockk<BluetoothGattServer>(relaxed = true)
    private val callback = slot<BluetoothGattServerCallback>()

    private lateinit var server: GattServer

    /** What the stack answers to the next service registrations. */
    private var addStatus = BluetoothGatt.GATT_SUCCESS

    @Before
    fun setUp() {
        NoiseTestKeyStore.install()
        every { context.getSystemService(Context.BLUETOOTH_SERVICE) } returns manager
        every { manager.adapter } returns adapter
        every { adapter.isEnabled } returns true
        every { manager.openGattServer(context, capture(callback)) } returns stack
        every { stack.addService(any()) } answers {
            callback.captured.onServiceAdded(addStatus, firstArg<BluetoothGattService>())
            true
        }
        server = GattServer(context, mockk(relaxed = true))
    }

    @After
    fun tearDown() {
        try {
            server.destroy()
        } finally {
            EnterprisePolicyStoreHolder.resetForTest()
        }
    }

    @Test
    fun `a service the stack refused is not a running server`() {
        addStatus = BluetoothGatt.GATT_FAILURE

        assertFalse(server.start())

        assertFalse(server.isRunning())
        verify { stack.close() }
    }

    @Test
    fun `a start after a refused service works`() {
        addStatus = BluetoothGatt.GATT_FAILURE
        assertFalse(server.start())

        addStatus = BluetoothGatt.GATT_SUCCESS
        assertTrue(server.start())
        assertTrue(server.isRunning())
    }

    @Test
    fun `a stop still closes the server when clearServices throws`() {
        assertTrue(server.start())
        every { stack.clearServices() } throws IllegalStateException("BT Adapter is not turned ON")

        server.stop()

        verify(exactly = 1) { stack.close() }
        assertStopped()
    }

    @Test
    fun `a stop finishes when close throws`() {
        assertTrue(server.start())
        every { stack.close() } throws SecurityException("no permission")

        server.stop()

        assertStopped()
    }

    /** Dropped and cleaned to the end: the latch is the last field a stop clears. */
    private fun assertStopped() {
        assertFalse(server.isRunning())
        assertTrue("the closed server is dropped", field("gattServer") == null)
        assertTrue("the cleanup ran to its end", field("serviceAddedLatch") == null)
        assertTrue("a stopped server starts again", server.start())
    }

    private fun field(name: String): Any? =
        GattServer::class.java.getDeclaredField(name).apply { isAccessible = true }.get(server)
}
