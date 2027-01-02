// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Copyright (c) 2025 Jeremy Hahn
 * Copyright (c) 2025 Automate The Things, LLC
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
import android.hardware.usb.UsbAccessory
import androidx.datastore.core.DataStore
import androidx.datastore.preferences.core.Preferences
import androidx.datastore.preferences.core.booleanPreferencesKey
import androidx.datastore.preferences.core.preferencesOf
import com.automatethethings.xkey.audit.AuditLogger
import com.automatethethings.xkey.enterprise.EffectivePolicy
import com.automatethethings.xkey.policy.PhonePolicy
import com.automatethethings.xkey.policy.PolicyPayload
import com.automatethethings.xkey.protocol.RequestHandler
import com.automatethethings.xkey.tcp.AdbDebuggingState
import com.automatethethings.xkey.tcp.TcpHsmServer
import com.automatethethings.xkey.tcp.TcpHsmState
import com.automatethethings.xkey.testing.releaseMocks
import com.automatethethings.xkey.ui.FakeAndroidKeyStore
import com.automatethethings.xkey.usb.UsbAccessoryServer
import com.automatethethings.xkey.usb.UsbHsmSettingsRepository
import io.mockk.Runs
import io.mockk.every
import io.mockk.just
import io.mockk.mockk
import io.mockk.mockkConstructor
import io.mockk.mockkObject
import io.mockk.verify
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.Job
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.advanceUntilIdle
import kotlinx.coroutines.withTimeout
import org.junit.After
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.time.Instant
import kotlin.coroutines.EmptyCoroutineContext

/**
 * The enterprise policy's transport fields reach [XKeyGattService]: a policy
 * that turns TCP off stops the running TCP pairing server, one that turns
 * native USB off keeps the accessory gate closed, and `phone_allow_ble`
 * false stops BLE advertising and refuses a new start with one
 * `POLICY_DENIED` entry.
 *
 * The service is built without `create()`; its fields are set by
 * reflection, as in [TcpAdbGateServiceTest] and [UsbAccessoryGateTest]. The
 * settings repository is the real one over an in-memory DataStore, with the
 * policy driven through a [MutableStateFlow].
 */
@OptIn(ExperimentalCoroutinesApi::class)
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36], application = Application::class)
class TransportPolicyServiceTest {

    /** A DataStore over a [MutableStateFlow], so every emission is synchronous. */
    private class MemoryDataStore(initial: Preferences) : DataStore<Preferences> {
        val state = MutableStateFlow(initial)
        override val data: Flow<Preferences> get() = state
        override suspend fun updateData(transform: suspend (t: Preferences) -> Preferences): Preferences =
            transform(state.value).also { state.value = it }
    }

    private class FakeAdbDebuggingState(initial: Boolean) : AdbDebuggingState {
        val value = MutableStateFlow(initial)
        override val enabled: Flow<Boolean> get() = value
        override fun isEnabled(): Boolean = value.value
    }

    private lateinit var service: XKeyGattService
    private val testScope = TestScope(StandardTestDispatcher())
    private val policy = MutableStateFlow<EffectivePolicy>(EffectivePolicy.None)

    /** The user turned both USB switches on. */
    private val repository = UsbHsmSettingsRepository(
        MemoryDataStore(
            preferencesOf(
                booleanPreferencesKey("native_usb_enabled") to true,
                booleanPreferencesKey("tcp_hsm_enabled") to true
            )
        ),
        policy
    )

    @Before
    fun setUp() {
        // The seal store an accessory open builds holds a Keystore cipher.
        FakeAndroidKeyStore.install()
        mockkConstructor(TcpHsmServer::class)
        every { anyConstructed<TcpHsmServer>().start(any(), any()) } just Runs
        every { anyConstructed<TcpHsmServer>().stop() } just Runs
        every { anyConstructed<TcpHsmServer>().state } returns MutableStateFlow(TcpHsmState.Stopped)
        every { anyConstructed<TcpHsmServer>().connectedDesktop(any()) } returns null
        mockkConstructor(UsbAccessoryServer::class)
        every { anyConstructed<UsbAccessoryServer>().connect(any(), any()) } just Runs
        mockkObject(AuditLogger)
        every { AuditLogger.logConnectionEstablished(any(), any(), any()) } just Runs
        every { AuditLogger.logPolicyDenied(any(), any(), any(), any(), any(), any()) } just Runs
        service = Robolectric.buildService(XKeyGattService::class.java).get()
        setField("requestHandler", mockk<RequestHandler>(relaxed = true))
        setField("usbHsmSettingsRepository", repository)
    }

    @After
    fun tearDown() {
        serviceScope().cancel()
        testScope.cancel()
        FakeAndroidKeyStore.clear()
        releaseMocks()
    }

    // --- Fixtures -----------------------------------------------------------

    private fun setField(name: String, value: Any?) {
        XKeyGattService::class.java.getDeclaredField(name).apply { isAccessible = true }.set(service, value)
    }

    @Suppress("UNCHECKED_CAST")
    private fun <T> getField(name: String): T =
        XKeyGattService::class.java.getDeclaredField(name).apply { isAccessible = true }.get(service) as T

    private fun serviceScope(): CoroutineScope = getField("serviceScope")

    /** The attach path's observer of the slot, which runs until the scope ends. */
    private fun observerJob(): Job? {
        val path = getField<Lazy<*>>("usbAttachPath\$delegate")
        if (!path.isInitialized()) return null
        return UsbAttachPath::class.java.getDeclaredField("observer")
            .apply { isAccessible = true }
            .get(path.value) as Job?
    }

    /** Joins every child of the service scope except the attach path's observer. */
    private fun awaitServiceJobs() = runBlocking {
        val observer = observerJob()
        withTimeout(10_000) {
            serviceScope().coroutineContext[Job]!!.children.filter { it !== observer }.forEach { it.join() }
        }
    }

    private fun applied(phone: PhonePolicy) = EffectivePolicy.Applied(
        PolicyPayload(
            policyVersion = 1,
            policySerial = 1,
            orgId = "org.example",
            notBefore = Instant.parse("2026-01-01T00:00:00Z"),
            expires = Instant.parse("2027-01-01T00:00:00Z"),
            organizationName = "Example Org",
            nextSoKeySpki = null,
            phone = phone,
        )
    )

    private fun settle() = testScope.advanceUntilIdle()

    private fun tcpServer(): Any? = getField("tcpHsmServer")

    private fun usbSlotActive(): Boolean = getField<com.automatethethings.xkey.usb.UsbAccessoryServerSlot>("usbServerSlot").isActive

    // --- TCP ------------------------------------------------------------------

    @Test
    fun `a policy turning TCP off stops the running TCP server`() {
        val adb = FakeAdbDebuggingState(true).also { service.adbDebuggingState = it }
        service.observeTcpTransport(repository.settingsFlow, adb.enabled, testScope)
        settle()
        assertNotNull("the user's switch starts the server", tcpServer())

        policy.value = applied(PhonePolicy(phoneAllowTcpTransport = false))
        settle()

        assertNull("the policy stops the server", tcpServer())
        verify(exactly = 1) { anyConstructed<TcpHsmServer>().start(any(), any()) }
        verify(exactly = 1) { anyConstructed<TcpHsmServer>().stop() }
    }

    @Test
    fun `an unreadable policy stops the TCP server and lifting it restarts it`() {
        val adb = FakeAdbDebuggingState(true).also { service.adbDebuggingState = it }
        service.observeTcpTransport(repository.settingsFlow, adb.enabled, testScope)
        settle()

        policy.value = EffectivePolicy.Unreadable
        settle()
        assertNull(tcpServer())

        policy.value = EffectivePolicy.None
        settle()
        assertNotNull("the user's stored choice comes back", tcpServer())
        verify(exactly = 2) { anyConstructed<TcpHsmServer>().start(any(), any()) }
    }

    // --- Native USB -----------------------------------------------------------

    @Test
    fun `a policy turning native USB off keeps the accessory gate closed`() {
        policy.value = applied(PhonePolicy(phoneAllowNativeUsb = false))

        service.onUsbAccessoryAttached(mockk<UsbAccessory>(relaxed = true))
        awaitServiceJobs()

        verify(exactly = 0) { anyConstructed<UsbAccessoryServer>().connect(any(), any()) }
        assertFalse("the slot must stay empty", usbSlotActive())
    }

    @Test
    fun `with native USB allowed the user's switch opens the accessory`() {
        policy.value = applied(PhonePolicy(phoneAllowNativeUsb = true))
        val accessory = mockk<UsbAccessory>(relaxed = true)

        service.onUsbAccessoryAttached(accessory)
        awaitServiceJobs()

        verify(exactly = 1) { anyConstructed<UsbAccessoryServer>().connect(any(), accessory) }
        assertTrue(usbSlotActive())
    }

    // --- BLE --------------------------------------------------------------------

    @Test
    fun `a policy turning BLE off stops advertising and the GATT server`() {
        val advertiser = mockk<Advertiser>(relaxed = true)
        val gatt = mockk<GattServer>(relaxed = true)
        setField("advertiser", advertiser)
        setField("gattServer", gatt)
        service.observeBleTransport(repository.bleAllowed, testScope, EmptyCoroutineContext)
        settle()
        verify(exactly = 0) { advertiser.stopAdvertising() }

        policy.value = applied(PhonePolicy(phoneAllowBle = false))
        settle()

        verify(exactly = 1) { advertiser.stopAdvertising() }
        verify(exactly = 1) { gatt.stop() }
    }

    @Test
    fun `while BLE is forbidden a start opens nothing and is audited once`() {
        val advertiser = mockk<Advertiser>(relaxed = true)
        val gatt = mockk<GattServer>(relaxed = true)
        every { gatt.isRunning() } returns false
        val adapter = mockk<BluetoothAdapter>(relaxed = true)
        every { adapter.isEnabled } returns true
        setField("advertiser", advertiser)
        setField("gattServer", gatt)
        setField("bluetoothAdapter", adapter)
        policy.value = applied(PhonePolicy(phoneAllowBle = false))

        service.startAdvertising()
        awaitServiceJobs()

        verify(exactly = 0) { gatt.start() }
        verify(exactly = 0) { advertiser.startAdvertising() }
        verify(exactly = 1) { AuditLogger.logPolicyDenied(reason = any(), operation = "bleAdvertising") }
        assertFalse("the start guard is released", getField<Boolean>("isStartingAdvertising"))
    }

    @Test
    fun `with no settings repository a start opens nothing and is audited once`() {
        val advertiser = mockk<Advertiser>(relaxed = true)
        val gatt = mockk<GattServer>(relaxed = true)
        every { gatt.isRunning() } returns false
        val adapter = mockk<BluetoothAdapter>(relaxed = true)
        every { adapter.isEnabled } returns true
        setField("advertiser", advertiser)
        setField("gattServer", gatt)
        setField("bluetoothAdapter", adapter)
        // The policy cannot be read, so the lock fails closed.
        setField("usbHsmSettingsRepository", null)

        service.startAdvertising()
        awaitServiceJobs()

        verify(exactly = 0) { gatt.start() }
        verify(exactly = 0) { advertiser.startAdvertising() }
        verify(exactly = 1) { AuditLogger.logPolicyDenied(reason = any(), operation = "bleAdvertising") }
        assertFalse("the start guard is released", getField<Boolean>("isStartingAdvertising"))
    }
}
