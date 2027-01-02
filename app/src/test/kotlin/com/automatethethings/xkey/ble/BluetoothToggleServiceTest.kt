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
import android.content.Intent
import android.os.Looper
import androidx.test.core.app.ApplicationProvider
import com.automatethethings.xkey.auth.BiometricActivityLauncher
import com.automatethethings.xkey.enterprise.EffectivePolicy
import com.automatethethings.xkey.policy.PhonePolicy
import com.automatethethings.xkey.policy.PolicyPayload
import com.automatethethings.xkey.testing.ReleaseMocks
import com.automatethethings.xkey.testing.runEach
import io.mockk.every
import io.mockk.verify
import java.time.Instant
import java.util.concurrent.ConcurrentLinkedQueue
import kotlin.coroutines.CoroutineContext
import kotlin.coroutines.EmptyCoroutineContext
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.toList
import kotlinx.coroutines.job
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.UnconfinedTestDispatcher
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config

/**
 * [XKeyGattService] while the phone's Bluetooth is turned off and on: the off
 * tears everything down, and the on brings back what was wanted before it,
 * once. The adapter is a fake flow, except for [SystemBluetoothAdapterState]'s
 * own tests at the end.
 */
@OptIn(ExperimentalCoroutinesApi::class)
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36], application = Application::class)
class BluetoothToggleServiceTest {

    @get:Rule
    val releaseMocks = ReleaseMocks()

    /** Repeats equal values, which the service has to cope with. */
    private class FakeBluetoothAdapterState : BluetoothAdapterState {
        val values = MutableSharedFlow<Boolean>(replay = 1, extraBufferCapacity = 16)
        override val enabled: Flow<Boolean> get() = values
    }

    private lateinit var fixture: AdvertisingServiceFixture
    private val service get() = fixture.service
    private val bluetooth = FakeBluetoothAdapterState()
    private val watchers = TestScope(StandardTestDispatcher())

    /** What [startWithHeldWatchers] holds; [tearDown] runs it to its end. */
    private var heldSteps: HeldDispatcher? = null

    @Before
    fun setUp() {
        fixture = AdvertisingServiceFixture()
    }

    @After
    fun tearDown() {
        runEach(
            listOf(
                { watchers.cancel() },
                { fixture.close() },
                {
                    // Also cancelled by close(), which may have failed before it got there.
                    fixture.serviceScope().cancel()
                },
                {
                    heldSteps?.let { steps ->
                        // A cancelled coroutine ends only by running. One left queued in
                        // the middle of a settings store's first read holds that store's
                        // lock for as long as the process lives, and the store outlives
                        // the test: every later test that reads it would wait forever.
                        fixture.await("the held watchers ended") {
                            steps.runAll()
                            fixture.serviceScope().coroutineContext.job.children.none()
                        }
                    }
                },
            )
        )
    }

    // --- Off and on -------------------------------------------------------------

    @Test
    fun `off stops everything and on starts it once`() {
        advertiseWithBluetoothOn()

        bluetoothTurns(false)

        assertEquals(ServiceState.Ready, service.serviceState.value)
        verifyStops(1)
        assertFalse("the server is stopped", fixture.gattRunning)

        bluetoothTurns(true)

        assertEquals(ServiceState.Advertising, service.serviceState.value)
        assertTrue("the server runs", fixture.gattRunning)
        verifyStarts(2)
    }

    @Test
    fun `repeated values stop once and start once`() {
        advertiseWithBluetoothOn()

        repeat(3) { bluetoothTurns(false) }
        verifyStops(1)

        repeat(3) { bluetoothTurns(true) }
        verifyStarts(2)
        verifyStops(1)
    }

    @Test
    fun `an off and on seen late still stops and starts`() {
        advertiseWithBluetoothOn()

        // Both values are there before the watcher gets to run.
        bluetooth.values.tryEmit(false)
        bluetoothTurns(true)

        assertEquals(ServiceState.Advertising, service.serviceState.value)
        verifyStops(1)
        verifyStarts(2)
    }

    @Test
    fun `every off and on starts again`() {
        advertiseWithBluetoothOn()

        repeat(3) {
            bluetoothTurns(false)
            bluetoothTurns(true)
        }

        assertEquals(ServiceState.Advertising, service.serviceState.value)
        verifyStarts(4)
    }

    @Test
    fun `on while an older start still runs starts after it`() {
        watch()
        bluetoothTurns(true)
        fixture.holdFirstGattStart()
        service.startAdvertising()
        fixture.awaitHeldGattStart()

        emit(false)
        emit(true)
        fixture.releaseGattStart()
        fixture.settle()

        assertEquals(ServiceState.Advertising, service.serviceState.value)
        assertTrue("the server runs", fixture.gattRunning)
        verify(exactly = 2) { fixture.gatt.start() }
        verifyStarts(1)
    }

    // --- Not wanted -------------------------------------------------------------

    @Test
    fun `on starts nothing after the user stopped`() {
        advertiseWithBluetoothOn()

        bluetoothTurns(false)
        service.stopAdvertising()
        bluetoothTurns(true)

        assertEquals(ServiceState.Ready, service.serviceState.value)
        verifyStarts(1)
    }

    @Test
    fun `on starts nothing after the intent stopped`() {
        advertiseWithBluetoothOn()

        service.onStartCommand(Intent(XKeyGattService.ACTION_STOP_ADVERTISING), 0, 1)
        bluetoothTurns(false)
        bluetoothTurns(true)

        verifyStarts(1)
    }

    @Test
    fun `on starts nothing when no start came before`() {
        watch()
        bluetoothTurns(true)
        bluetoothTurns(false)
        bluetoothTurns(true)

        assertEquals(ServiceState.Ready, service.serviceState.value)
        verify(exactly = 0) { fixture.gatt.start() }
        verifyStarts(0)
    }

    @Test
    fun `on starts nothing after the policy forbade Bluetooth`() {
        advertiseWithBluetoothOn()
        service.observeBleTransport(
            fixture.getField<com.automatethethings.xkey.usb.UsbHsmSettingsRepository>("usbHsmSettingsRepository")
                .bleAllowed,
            watchers,
            EmptyCoroutineContext
        )
        watchers.testScheduler.advanceUntilIdle()

        bluetoothTurns(false)
        fixture.policy.value = BLE_FORBIDDEN
        bluetoothTurns(true)
        assertEquals(ServiceState.Ready, service.serviceState.value)
        verifyStarts(1)

        // Lifting the policy brings nothing back either: the next start does.
        fixture.policy.value = EffectivePolicy.None
        bluetoothTurns(false)
        bluetoothTurns(true)
        verifyStarts(1)
        verify(exactly = 1) { fixture.gatt.start() }
    }

    @Test
    fun `a start the policy refused is not wanted later`() {
        fixture.policy.value = BLE_FORBIDDEN
        watch()
        bluetoothTurns(true)
        service.startAdvertising()
        fixture.settle()

        fixture.policy.value = EffectivePolicy.None
        bluetoothTurns(false)
        bluetoothTurns(true)

        verify(exactly = 0) { fixture.gatt.start() }
        verifyStarts(0)
    }

    // --- The service's own error --------------------------------------------------

    @Test
    fun `on ends the error of a Bluetooth that was off`() {
        fixture.adapterEnabled = false
        service.startAdvertising()
        watch()
        bluetoothTurns(false)
        assertEquals("the first off keeps the error", NOT_ENABLED, service.serviceState.value)

        bluetoothTurns(true)

        assertEquals(ServiceState.Ready, service.serviceState.value)
        verifyStarts(0)
    }

    @Test
    fun `on keeps every other error`() {
        val denied = ServiceState.Error("Bluetooth permission denied")
        fixture.setServiceState(denied)
        watch()
        bluetoothTurns(false)

        bluetoothTurns(true)

        assertEquals(denied, service.serviceState.value)
    }

    // --- The watcher's life -------------------------------------------------------

    @Test
    fun `the watcher starts with the components and ends with the service`() {
        fixture.prepareComponents()
        service.bluetoothAdapterState = bluetooth
        fixture.call("initializeComponents")
        try {
            fixture.await("one watcher") { bluetooth.values.subscriptionCount.value == 1 }
        } finally {
            fixture.getField<BiometricActivityLauncher?>("biometricLauncher")?.unregister()
        }

        // Without the scope's own cancel, which onDestroy() runs after this.
        fixture.call("cleanupComponents")

        fixture.await("no watcher") { bluetooth.values.subscriptionCount.value == 0 }
        assertEquals(ServiceState.Stopped, service.serviceState.value)
    }

    // --- A stopped service stays stopped --------------------------------------------

    @Test
    fun `a first value handled after the cleanup leaves the service stopped`() {
        val steps = startWithHeldWatchers()
        // Every watcher has started; none has handled its first value yet.
        steps.runQueued()
        assertEquals(ServiceState.Ready, service.serviceState.value)

        fixture.call("cleanupComponents")
        steps.runAll()

        assertEquals(ServiceState.Stopped, service.serviceState.value)
    }

    @Test
    fun `a first value handled before the cleanup keeps the service ready`() {
        val steps = startWithHeldWatchers()

        steps.runAll()

        assertEquals(ServiceState.Ready, service.serviceState.value)
    }

    @Test
    fun `the state watchers follow the components and end with them`() {
        val steps = startWithHeldWatchers()
        val connection = stateOf<ConnectionState>("gattServer", "_connectionState")
        val advertising = stateOf<AdvertisingState>("advertiser", "_advertisingState")
        steps.runAll()

        advertising.value = ADVERTISING
        steps.runAll()
        assertEquals(ServiceState.Advertising, service.serviceState.value)
        advertising.value = AdvertisingState.Stopped
        steps.runAll()
        assertEquals(ServiceState.Ready, service.serviceState.value)
        connection.value = CONNECTED
        steps.runAll()
        assertEquals(ServiceState.Connected("desktop", ADDRESS), service.serviceState.value)

        fixture.call("cleanupComponents")
        steps.runAll()

        assertEquals("connection watchers", 0, connection.subscriptionCount.value)
        assertEquals("advertising watchers", 0, advertising.subscriptionCount.value)
        assertEquals(ServiceState.Stopped, service.serviceState.value)
    }

    @Test
    fun `a handler already running at the cleanup leaves the service stopped`() {
        // The cleanup lands in the middle of the handler, which then goes on.
        every { fixture.advertiser.isAdvertising() } answers {
            fixture.call("cleanupComponents")
            true
        }

        connectionReports(ConnectionState.Disconnected)

        assertEquals(ServiceState.Stopped, service.serviceState.value)
    }

    @Test
    fun `nothing changes the state after the cleanup`() {
        watch()
        bluetoothTurns(true)
        fixture.call("cleanupComponents")

        val late = mapOf<String, () -> Unit>(
            "connecting" to { connectionReports(ConnectionState.Connecting) },
            "connected" to { connectionReports(CONNECTED) },
            "disconnected" to { connectionReports(ConnectionState.Disconnected) },
            "advertising" to { fixture.advertiserReports(ADVERTISING) },
            "advertising stopped" to { fixture.advertiserReports(AdvertisingState.Stopped) },
            "Bluetooth off" to { bluetoothTurns(false) },
            "Bluetooth on" to { bluetoothTurns(true) },
            "stop" to { service.stopAdvertising() },
            "start" to { service.startAdvertising() },
        )
        late.forEach { (what, happens) ->
            happens()
            assertEquals(what, ServiceState.Stopped, service.serviceState.value)
        }
    }

    // --- The system's adapter -------------------------------------------------------

    @Test
    fun `the system state reports the current value and then each change`() {
        val application = ApplicationProvider.getApplicationContext<Application>()
        val adapter = application.getSystemService(BluetoothManager::class.java).adapter
        shadowOf(adapter).setEnabled(true)
        val seen = mutableListOf<Boolean>()
        val collector = TestScope(UnconfinedTestDispatcher())
        collector.launch { SystemBluetoothAdapterState(application).enabled.toList(seen) }
        assertEquals(listOf(true), seen)

        listOf(
            BluetoothAdapter.STATE_TURNING_OFF,
            BluetoothAdapter.STATE_OFF,
            BluetoothAdapter.STATE_TURNING_ON,
            BluetoothAdapter.STATE_ON,
        ).forEach { state ->
            application.sendBroadcast(
                Intent(BluetoothAdapter.ACTION_STATE_CHANGED).putExtra(BluetoothAdapter.EXTRA_STATE, state)
            )
        }
        shadowOf(Looper.getMainLooper()).idle()
        assertEquals(listOf(true, false, true), seen)

        // The Bluetooth app is not the system uid: only an exported receiver hears it.
        val registered = receivers(application)
        assertEquals(1, registered.size)
        assertTrue("exported", registered.single().flags and Context.RECEIVER_EXPORTED != 0)
        collector.cancel()
        assertTrue("unregistered", receivers(application).isEmpty())
    }

    // --- Fixtures -----------------------------------------------------------------

    private fun receivers(application: Application) = shadowOf(application).registeredReceivers
        .filter { it.intentFilter.hasAction(BluetoothAdapter.ACTION_STATE_CHANGED) }

    /** Runs what is dispatched to it only when the test says so. */
    private class HeldDispatcher : CoroutineDispatcher() {
        private val held = ConcurrentLinkedQueue<Runnable>()

        override fun dispatch(context: CoroutineContext, block: Runnable) {
            held.add(block)
        }

        /** Runs what is queued now, and leaves queued what that adds. */
        fun runQueued() = repeat(held.size) { held.poll()?.run() }

        fun runAll() {
            while (true) (held.poll() ?: return).run()
        }
    }

    /** The service starts from Stopped, its watchers held in the returned dispatcher. */
    private fun startWithHeldWatchers(): HeldDispatcher {
        val steps = HeldDispatcher().also { heldSteps = it }
        fixture.setField("serviceScope", CoroutineScope(SupervisorJob() + steps))
        fixture.prepareComponents()
        service.bluetoothAdapterState = bluetooth
        fixture.setServiceState(ServiceState.Stopped)
        fixture.call("initializeComponents")
        // The held cleanup of a failed test never unregisters it.
        fixture.getField<BiometricActivityLauncher?>("biometricLauncher")?.unregister()
        assertEquals(ServiceState.Ready, service.serviceState.value)
        return steps
    }

    /** The state [field] of the service's [component] publishes. */
    private fun <T> stateOf(component: String, field: String): MutableStateFlow<T> {
        val owner = fixture.getField<Any>(component)
        @Suppress("UNCHECKED_CAST")
        return owner.javaClass.getDeclaredField(field).apply { isAccessible = true }.get(owner) as MutableStateFlow<T>
    }

    /** What the service's collector does when the GATT server's state changes. */
    private fun connectionReports(state: ConnectionState) =
        fixture.call("handleConnectionStateChange", ConnectionState::class.java, state)

    private fun watch() {
        service.observeBluetoothAdapter(bluetooth.enabled, watchers, EmptyCoroutineContext)
    }

    private fun advertiseWithBluetoothOn() {
        watch()
        bluetoothTurns(true)
        service.startAdvertising()
        fixture.settle()
        assertEquals(ServiceState.Advertising, service.serviceState.value)
    }

    /** The adapter changes and the watcher has handled it. */
    private fun emit(on: Boolean) {
        fixture.adapterEnabled = on
        assertTrue(bluetooth.values.tryEmit(on))
        watchers.testScheduler.advanceUntilIdle()
    }

    /** [emit], and the starts it caused have ended. */
    private fun bluetoothTurns(on: Boolean) {
        emit(on)
        fixture.settle()
    }

    private fun verifyStarts(times: Int) = verify(exactly = times) { fixture.advertiser.startAdvertising() }

    private fun verifyStops(times: Int) {
        verify(exactly = times) { fixture.advertiser.stopAdvertising() }
        verify(exactly = times) { fixture.gatt.stop() }
        verify(exactly = times) { fixture.fido.stop() }
    }

    private companion object {
        val NOT_ENABLED = ServiceState.Error("Bluetooth not enabled")
        const val ADDRESS = "02:00:00:00:00:01"
        val CONNECTED = ConnectionState.Connected("desktop", ADDRESS)
        val ADVERTISING = AdvertisingState.Advertising(connectable = true, txPowerLevel = 2, mode = 1)
        val BLE_FORBIDDEN = EffectivePolicy.Applied(
            PolicyPayload(
                policyVersion = 1,
                policySerial = 1,
                orgId = "org.example",
                notBefore = Instant.parse("2026-01-01T00:00:00Z"),
                expires = Instant.parse("2027-01-01T00:00:00Z"),
                organizationName = "Example Org",
                nextSoKeySpki = null,
                phone = PhonePolicy(phoneAllowBle = false),
            )
        )
    }
}
