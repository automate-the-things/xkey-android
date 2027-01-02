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
package com.automatethethings.xkey.ui

import android.Manifest
import android.app.Application
import android.content.ComponentName
import android.content.Intent
import android.hardware.usb.UsbAccessory
import android.hardware.usb.UsbManager
import android.os.Binder
import android.os.Bundle
import android.os.IInterface
import android.os.Looper
import android.os.Parcel
import androidx.room.Room
import androidx.test.core.app.ApplicationProvider
import com.automatethethings.xkey.ble.ServiceState
import com.automatethethings.xkey.ble.XKeyGattService
import com.automatethethings.xkey.storage.XKeyDatabase
import com.automatethethings.xkey.testing.ReleaseMocks
import io.mockk.every
import io.mockk.mockk
import io.mockk.verify
import kotlinx.coroutines.flow.MutableStateFlow
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.android.controller.ActivityController
import org.robolectric.annotation.Config
import java.lang.reflect.Proxy
import java.util.concurrent.atomic.AtomicReference

/**
 * A USB accessory's attach intent reaches the service: at once when the service
 * is bound, and after the bind, once, when the accessory started the app.
 * The bound [XKeyGattService] is a mock; the real service is never started.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36], application = Application::class)
class MainActivityUsbAccessoryTest {
    @get:Rule
    val releaseMocks = ReleaseMocks()

    private val app = ApplicationProvider.getApplicationContext<Application>()
    private lateinit var service: XKeyGattService
    private var controller: ActivityController<MainActivity>? = null

    @Before
    fun setUp() {
        FakeAndroidKeyStore.install()
        val database = Room.inMemoryDatabaseBuilder(app, XKeyDatabase::class.java)
            .allowMainThreadQueries()
            .build()
        @Suppress("UNCHECKED_CAST")
        val instance = XKeyDatabase::class.java.getDeclaredField("instanceRef")
            .apply { isAccessible = true }
            .get(null) as AtomicReference<XKeyDatabase?>
        instance.set(database)

        service = mockk(relaxed = true)
        every { service.serviceState } returns MutableStateFlow<ServiceState>(ServiceState.Ready)
        every { service.isAdvertising() } returns false
        bindTo(service)
        // With these, onCreate binds the service itself, before it handles the
        // attach intent, so a cold start binds twice.
        shadowOf(app).grantPermissions(
            Manifest.permission.BLUETOOTH_CONNECT,
            Manifest.permission.BLUETOOTH_ADVERTISE,
            Manifest.permission.BLUETOOTH_SCAN
        )
    }

    @After
    fun tearDown() {
        controller?.let { runCatching { it.destroy() } }
        XKeyDatabase.closeAndClear()
        FakeAndroidKeyStore.clear()
    }

    /** Makes every later bind connect to [target]. */
    private fun bindTo(target: XKeyGattService) {
        val binder = mockk<XKeyGattService.LocalBinder>()
        every { binder.getService() } returns target
        shadowOf(app).setComponentNameAndServiceForBindService(
            ComponentName(app, XKeyGattService::class.java),
            binder
        )
    }

    private fun idleMainLooper() = shadowOf(Looper.getMainLooper()).idle()

    /**
     * An accessory whose serial number is read through [readSerial], as the
     * system's is. The reader has a binder, so a parcelled accessory finds it
     * again and equals the original.
     */
    private fun accessory(model: String = "Desktop", readSerial: () -> String = { "serial-1" }): UsbAccessory {
        val readerType = Class.forName("android.hardware.usb.IUsbSerialReader")
        val binder = Binder()
        val reader = Proxy.newProxyInstance(readerType.classLoader, arrayOf(readerType)) { _, method, _ ->
            when (method.name) {
                "getSerial" -> readSerial()
                "asBinder" -> binder
                else -> null
            }
        }
        binder.attachInterface(reader as IInterface, readerType.name)
        val text = String::class.java
        return UsbAccessory::class.java
            .getDeclaredConstructor(text, text, text, text, text, readerType)
            .apply { isAccessible = true }
            .newInstance("xKey", model, "xKey desktop", "1", "https://example.com", reader)
    }

    private fun setAttached(accessory: UsbAccessory?) =
        shadowOf(app.getSystemService(UsbManager::class.java)).setAttachedUsbAccessory(accessory)

    private fun attachIntent(accessory: UsbAccessory) =
        Intent(app, MainActivity::class.java)
            .setAction(UsbManager.ACTION_USB_ACCESSORY_ATTACHED)
            .putExtra(UsbManager.EXTRA_ACCESSORY, accessory)

    /** Creates the activity with [intent]; the service's bind callbacks are still queued. */
    private fun create(intent: Intent): ActivityController<MainActivity> =
        Robolectric.buildActivity(MainActivity::class.java, intent).also { controller = it }.create()

    private fun verifyNothingForwarded() =
        verify(exactly = 0) { service.onUsbAccessoryAttached(any()) }

    private fun verifyForwardedOnce(accessory: UsbAccessory) {
        verify(exactly = 1) { service.onUsbAccessoryAttached(any()) }
        verify(exactly = 1) { service.onUsbAccessoryAttached(refEq(accessory)) }
    }

    @Test
    fun `an accessory that starts the app reaches the service once it is bound`() {
        val accessory = accessory()
        setAttached(accessory)

        create(attachIntent(accessory))
        verifyNothingForwarded()

        idleMainLooper()
        verifyForwardedOnce(accessory)
    }

    @Test
    fun `an accessory attached while the service is bound is forwarded at once`() {
        val controller = create(Intent(app, MainActivity::class.java))
        idleMainLooper()
        verifyNothingForwarded()

        val accessory = accessory()
        setAttached(accessory)
        controller.newIntent(attachIntent(accessory))
        verifyForwardedOnce(accessory)

        idleMainLooper()
        verifyForwardedOnce(accessory)
    }

    @Test
    fun `an accessory detached before the service is bound is not forwarded`() {
        val accessory = accessory()
        setAttached(accessory)
        create(attachIntent(accessory))

        setAttached(null)
        idleMainLooper()

        verifyNothingForwarded()
    }

    @Test
    fun `a newer accessory replaces the one waiting for the service`() {
        val older = accessory(model = "Older")
        setAttached(older)
        val controller = create(attachIntent(older))

        val newer = accessory(model = "Newer")
        setAttached(newer)
        controller.newIntent(attachIntent(newer))
        idleMainLooper()

        verifyForwardedOnce(newer)
    }

    @Test
    fun `a waiting accessory whose serial number is refused is not forwarded`() {
        val accessory = accessory { throw SecurityException("no accessory permission") }
        setAttached(accessory)
        create(attachIntent(accessory))

        idleMainLooper()

        verifyNothingForwarded()
    }

    /**
     * Ends [old] as the system does for a recreation and creates its successor
     * with the same launch intent and the saved state, sent through a parcel.
     * No queued callback runs in between.
     */
    private fun recreate(old: ActivityController<MainActivity>): ActivityController<MainActivity> {
        val saved = Bundle()
        old.saveInstanceState(saved)
        old.destroy()
        return Robolectric.buildActivity(MainActivity::class.java, old.get().intent)
            .also { controller = it }
            .create(throughParcel(saved))
    }

    private fun throughParcel(state: Bundle): Bundle {
        val parcel = Parcel.obtain()
        try {
            parcel.writeBundle(state)
            parcel.setDataPosition(0)
            return parcel.readBundle(MainActivity::class.java.classLoader)!!
        } finally {
            parcel.recycle()
        }
    }

    /** As [verifyForwardedOnce], for an accessory that went through the saved state. */
    private fun verifyEqualForwardedOnce(accessory: UsbAccessory) {
        verify(exactly = 1) { service.onUsbAccessoryAttached(any()) }
        verify(exactly = 1) { service.onUsbAccessoryAttached(eq(accessory)) }
    }

    /**
     * Launches by one accessory, delivers a newer one before the service is
     * bound and recreates the activity. The first activity binds to a service
     * of its own: the system drops the connection a destroyed activity left, so
     * only what the recreated one forwards counts. Returns the newer accessory.
     */
    private fun recreateWithNewerWaiting(beforeRecreation: () -> Unit = {}): UsbAccessory {
        val firstService = mockk<XKeyGattService>(relaxed = true)
        every { firstService.serviceState } returns MutableStateFlow<ServiceState>(ServiceState.Ready)
        bindTo(firstService)
        val launchedBy = accessory(model = "Older")
        setAttached(launchedBy)
        val first = create(attachIntent(launchedBy))
        val newer = accessory(model = "Newer")
        setAttached(newer)
        first.newIntent(attachIntent(newer))

        bindTo(service)
        beforeRecreation()
        recreate(first)
        verifyNothingForwarded()
        idleMainLooper()

        verify(exactly = 0) { firstService.onUsbAccessoryAttached(any()) }
        return newer
    }

    @Test
    fun `a newer accessory that waits survives a recreation and the launch one stays replaced`() {
        val newer = recreateWithNewerWaiting()

        verifyEqualForwardedOnce(newer)
    }

    @Test
    fun `a restored accessory binds the service when the start of the screen does not`() {
        val newer = recreateWithNewerWaiting(
            beforeRecreation = { shadowOf(app).denyPermissions(Manifest.permission.BLUETOOTH_CONNECT) }
        )

        verifyEqualForwardedOnce(newer)
    }

    @Test
    fun `an accessory already forwarded is not forwarded again after a recreation`() {
        val accessory = accessory()
        setAttached(accessory)
        val first = create(attachIntent(accessory))
        idleMainLooper()
        verifyForwardedOnce(accessory)

        recreate(first)
        idleMainLooper()

        verifyForwardedOnce(accessory)
    }

    @Test
    fun `an accessory that still waits at a recreation is forwarded once in all`() {
        val accessory = accessory()
        setAttached(accessory)

        recreate(create(attachIntent(accessory)))
        idleMainLooper()

        verifyEqualForwardedOnce(accessory)
    }

    @Test
    fun `a waiting accessory detached after a recreation is not forwarded`() {
        val accessory = accessory()
        setAttached(accessory)

        recreate(create(attachIntent(accessory)))
        setAttached(null)
        idleMainLooper()

        verifyNothingForwarded()
    }

    @Test
    fun `an activity destroyed before its service is bound unbinds it once`() {
        val accessory = accessory()
        setAttached(accessory)
        // The cold start binds twice with one connection.
        val activity = create(attachIntent(accessory))
        val bound = shadowOf(app).boundServiceConnections.toSet()
        assertEquals(1, bound.size)

        activity.destroy()

        assertEquals(bound.toList(), shadowOf(app).unboundServiceConnections)
        idleMainLooper()
        verifyNothingForwarded()
    }
}
