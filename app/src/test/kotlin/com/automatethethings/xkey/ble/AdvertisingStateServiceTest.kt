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
import android.bluetooth.BluetoothManager
import android.content.Context
import android.os.Looper
import androidx.datastore.core.DataStore
import androidx.datastore.preferences.core.Preferences
import androidx.datastore.preferences.core.preferencesOf
import androidx.test.core.app.ApplicationProvider
import com.automatethethings.xkey.audit.AuditLogger
import com.automatethethings.xkey.auth.BiometricActivityLauncher
import com.automatethethings.xkey.ble.fido.FidoGattServer
import com.automatethethings.xkey.enterprise.EffectivePolicy
import com.automatethethings.xkey.storage.XKeyDatabase
import com.automatethethings.xkey.tcp.AdbDebuggingState
import com.automatethethings.xkey.testing.ReleaseMocks
import com.automatethethings.xkey.ui.FakeAndroidKeyStore
import com.automatethethings.xkey.usb.UsbHsmSettingsRepository
import io.mockk.Runs
import io.mockk.every
import io.mockk.just
import io.mockk.mockk
import io.mockk.mockkObject
import io.mockk.verify
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.job
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config

/**
 * The service state [XKeyGattService] publishes around a start of Bluetooth
 * advertising: it says Advertising only while nothing reported a failure, and
 * the last of several starts and stops decides how it ends.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36], application = Application::class)
class AdvertisingStateServiceTest {

    @get:Rule
    val releaseMocks = ReleaseMocks()

    private lateinit var fixture: AdvertisingServiceFixture
    private val service get() = fixture.service

    @Before
    fun setUp() {
        fixture = AdvertisingServiceFixture()
    }

    @After
    fun tearDown() = fixture.close()

    // --- Errors ---------------------------------------------------------------

    @Test
    fun `an advertiser that refuses the start ends in its error`() {
        every { fixture.advertiser.startAdvertising() } answers {
            fixture.advertisingState.value = NOT_SUPPORTED
            false
        }

        service.startAdvertising()
        fixture.settle()

        assertEquals(ServiceState.Error(NOT_SUPPORTED.message), service.serviceState.value)
    }

    @Test
    fun `an advertiser that refuses the start without a reason ends in an error`() {
        every { fixture.advertiser.startAdvertising() } returns false

        service.startAdvertising()
        fixture.settle()

        assertTrue("${service.serviceState.value}", service.serviceState.value is ServiceState.Error)
    }

    @Test
    fun `a failure after the service said advertising ends in its error`() {
        service.startAdvertising()
        fixture.settle()
        assertEquals(ServiceState.Advertising, service.serviceState.value)

        fixture.advertiserReports(TOO_MANY)

        assertEquals(ServiceState.Error(TOO_MANY.message), service.serviceState.value)
    }

    @Test
    fun `a failure just before the service says advertising ends in its error`() {
        // The stack answers inside the start: the service still says Ready
        // when the report arrives, and publishes only after it.
        every { fixture.advertiser.startAdvertising() } answers {
            fixture.advertiserReports(TOO_MANY)
            true
        }

        service.startAdvertising()
        fixture.settle()

        assertEquals(ServiceState.Error(TOO_MANY.message), service.serviceState.value)
    }

    @Test
    fun `an advertiser that succeeds after a failure ends the error`() {
        service.startAdvertising()
        fixture.settle()
        fixture.advertiserReports(TOO_MANY)

        fixture.advertiserReports(ADVERTISING)

        assertEquals(ServiceState.Advertising, service.serviceState.value)
    }

    @Test
    fun `an advertiser failure leaves every other state alone`() {
        listOf(
            ServiceState.Stopped,
            ServiceState.Ready,
            ServiceState.Connecting,
            ServiceState.Connected("desktop", "02:00:00:00:00:01"),
            ServiceState.Error("Bluetooth not enabled"),
        ).forEach { state ->
            fixture.setServiceState(state)

            fixture.advertiserReports(TOO_MANY)

            assertEquals(state, service.serviceState.value)
        }
    }

    @Test
    fun `a refused start leaves a connection alone`() {
        val connected = ServiceState.Connected("desktop", "02:00:00:00:00:01")
        every { fixture.advertiser.startAdvertising() } answers {
            fixture.setServiceState(connected)
            fixture.advertisingState.value = NOT_SUPPORTED
            false
        }

        service.startAdvertising()
        fixture.settle()

        assertEquals(connected, service.serviceState.value)
    }

    @Test
    fun `a missing adapter stays the error once the components exist`() {
        fixture.prepareComponents()

        fixture.call("initializeBluetooth")
        assertEquals(ServiceState.Error("Bluetooth not available"), service.serviceState.value)
        try {
            fixture.call("initializeComponents")
            // The collectors' first values, among them "disconnected", are in.
            fixture.call("handleConnectionStateChange", ConnectionState::class.java, ConnectionState.Disconnected)

            assertEquals(ServiceState.Error("Bluetooth not available"), service.serviceState.value)
        } finally {
            fixture.getField<BiometricActivityLauncher?>("biometricLauncher")?.unregister()
        }
    }

    // --- Start, stop, start -----------------------------------------------------

    @Test
    fun `a start after a stop is carried out when the older start ends`() {
        fixture.holdFirstGattStart()
        service.startAdvertising()
        fixture.awaitHeldGattStart()

        service.stopAdvertising()
        service.startAdvertising()
        fixture.releaseGattStart()
        fixture.settle()

        assertEquals(ServiceState.Advertising, service.serviceState.value)
        assertTrue("the server runs", fixture.gattRunning)
        verify(exactly = 1) { fixture.advertiser.startAdvertising() }
    }

    @Test
    fun `a stop during a start ends stopped`() {
        fixture.holdFirstGattStart()
        service.startAdvertising()
        fixture.awaitHeldGattStart()

        service.stopAdvertising()
        fixture.releaseGattStart()
        fixture.settle()

        assertStopped()
    }

    @Test
    fun `a stop after a waiting start ends stopped`() {
        fixture.holdFirstGattStart()
        service.startAdvertising()
        fixture.awaitHeldGattStart()

        service.stopAdvertising()
        service.startAdvertising()
        service.stopAdvertising()
        fixture.releaseGattStart()
        fixture.settle()

        assertStopped()
    }

    @Test
    fun `a second start during a start changes nothing`() {
        fixture.holdFirstGattStart()
        service.startAdvertising()
        fixture.awaitHeldGattStart()

        service.startAdvertising()
        fixture.releaseGattStart()
        fixture.settle()

        assertEquals(ServiceState.Advertising, service.serviceState.value)
        verify(exactly = 1) { fixture.gatt.start() }
        verify(exactly = 1) { fixture.advertiser.startAdvertising() }
    }

    private fun assertStopped() {
        assertEquals(ServiceState.Ready, service.serviceState.value)
        assertFalse("the server is stopped", fixture.gattRunning)
        verify(exactly = 0) { fixture.advertiser.startAdvertising() }
    }

    private companion object {
        val NOT_SUPPORTED =
            AdvertisingState.Error(AdvertiseError.NOT_SUPPORTED, "BLE advertising is not supported")
        val TOO_MANY = AdvertisingState.Error(AdvertiseError.TOO_MANY_ADVERTISERS, "Too many advertisers")
        val ADVERTISING = AdvertisingState.Advertising(connectable = true, txPowerLevel = 2, mode = 1)
    }
}

/**
 * An [XKeyGattService] built without `create()`, its Bluetooth parts replaced
 * by mocks that keep whether they run. Its settings repository is the real
 * one over an in-memory DataStore, driven by [policy].
 */
internal class AdvertisingServiceFixture {

    private class MemoryDataStore : DataStore<Preferences> {
        val state = MutableStateFlow(preferencesOf())
        override val data: Flow<Preferences> get() = state
        override suspend fun updateData(transform: suspend (t: Preferences) -> Preferences): Preferences =
            transform(state.value).also { state.value = it }
    }

    private object DebuggingOff : AdbDebuggingState {
        override val enabled: Flow<Boolean> = MutableStateFlow(false)
        override fun isEnabled(): Boolean = false
    }

    val policy = MutableStateFlow<EffectivePolicy>(EffectivePolicy.None)
    val advertisingState = MutableStateFlow<AdvertisingState>(AdvertisingState.Stopped)

    val gatt = mockk<GattServer>(relaxed = true)
    val fido = mockk<FidoGattServer>(relaxed = true)
    val advertiser = mockk<Advertiser>(relaxed = true)

    @Volatile var gattRunning = false
    @Volatile var adapterEnabled = true

    private val held = CountDownLatch(1)
    private val release = CountDownLatch(1)
    @Volatile private var holdNext = false

    val service: XKeyGattService

    init {
        FakeAndroidKeyStore.install()
        mockkObject(AuditLogger)
        every { AuditLogger.logPolicyDenied(any(), any(), any(), any(), any(), any()) } just Runs
        val adapter = mockk<BluetoothAdapter>(relaxed = true)
        every { adapter.isEnabled } answers { adapterEnabled }
        every { gatt.isRunning() } answers { gattRunning }
        every { gatt.stop() } answers { gattRunning = false }
        every { gatt.start() } answers {
            if (holdNext) {
                holdNext = false
                held.countDown()
                release.await(3 * TIMEOUT_MS, TimeUnit.MILLISECONDS)
            }
            gattRunning = true
            true
        }
        every { fido.isRunning() } returns false
        every { fido.start() } returns true
        every { advertiser.startAdvertising() } returns true
        every { advertiser.advertisingState } returns advertisingState

        service = Robolectric.buildService(XKeyGattService::class.java).get()
        setField("bluetoothAdapter", adapter)
        setField("gattServer", gatt)
        setField("fidoGattServer", fido)
        setField("advertiser", advertiser)
        setField("usbHsmSettingsRepository", UsbHsmSettingsRepository(MemoryDataStore(), policy))
        setServiceState(ServiceState.Ready)
    }

    fun close() {
        release.countDown()
        serviceScope().cancel()
        FakeAndroidKeyStore.clear()
    }

    /**
     * Lets the service's own `initializeComponents` run, on a phone without a
     * Bluetooth adapter. It registers a launcher the test unregisters.
     */
    fun prepareComponents() {
        val manager = mockk<BluetoothManager>()
        every { manager.adapter } returns null
        shadowOf(ApplicationProvider.getApplicationContext<Application>())
            .setSystemService(Context.BLUETOOTH_SERVICE, manager)
        mockkObject(XKeyDatabase.Companion)
        every { XKeyDatabase.getInstance(any()) } returns mockk(relaxed = true)
        service.adbDebuggingState = DebuggingOff
    }

    /** The next start of the GATT server waits for [releaseGattStart]. */
    fun holdFirstGattStart() {
        holdNext = true
    }

    fun awaitHeldGattStart() =
        assertTrue("the GATT server is starting", held.await(TIMEOUT_MS, TimeUnit.MILLISECONDS))

    fun releaseGattStart() = release.countDown()

    /** What the service's collector does when the advertiser's state changes. */
    fun advertiserReports(state: AdvertisingState) {
        advertisingState.value = state
        call("handleAdvertisingStateChange", AdvertisingState::class.java, state)
    }

    fun setServiceState(state: ServiceState) {
        getField<MutableStateFlow<ServiceState>>("_serviceState").value = state
    }

    /**
     * Runs the main thread's work until every job of the service has ended,
     * except the [running] ones, which observe until they are cancelled.
     */
    fun settle(vararg running: Job) = await("the service's jobs ended") {
        serviceScope().coroutineContext.job.children.none { it !in running }
    }

    /** Runs the main thread's work until [condition] holds. */
    fun await(what: String, condition: () -> Boolean) {
        val deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(TIMEOUT_MS)
        do {
            shadowOf(Looper.getMainLooper()).idle()
            if (condition()) {
                shadowOf(Looper.getMainLooper()).idle()
                return
            }
            Thread.sleep(5)
        } while (System.nanoTime() < deadline)
        throw AssertionError("not within $TIMEOUT_MS ms: $what")
    }

    fun call(name: String) {
        XKeyGattService::class.java.getDeclaredMethod(name).apply { isAccessible = true }.invoke(service)
    }

    fun call(name: String, type: Class<*>, argument: Any) {
        XKeyGattService::class.java.getDeclaredMethod(name, type).apply { isAccessible = true }
            .invoke(service, argument)
    }

    fun setField(name: String, value: Any?) {
        XKeyGattService::class.java.getDeclaredField(name).apply { isAccessible = true }.set(service, value)
    }

    @Suppress("UNCHECKED_CAST")
    fun <T> getField(name: String): T =
        XKeyGattService::class.java.getDeclaredField(name).apply { isAccessible = true }.get(service) as T

    fun serviceScope(): CoroutineScope = getField("serviceScope")

    private companion object {
        const val TIMEOUT_MS = 10_000L
    }
}
