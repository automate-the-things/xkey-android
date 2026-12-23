/*
 * Copyright (c) 2025 Jeremy Hahn
 * Copyright (c) 2025 Automate The Things, LLC
 *
 * This file is part of xKey.
 *
 * xKey is dual-licensed:
 *
 * 1. GNU Affero General Public License v3.0 (AGPL-3.0)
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
import android.os.Looper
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
        val binder = mockk<XKeyGattService.LocalBinder>()
        every { binder.getService() } returns service
        shadowOf(app).setComponentNameAndServiceForBindService(
            ComponentName(app, XKeyGattService::class.java),
            binder
        )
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

    private fun idleMainLooper() = shadowOf(Looper.getMainLooper()).idle()

    /** An accessory whose serial number is read through [readSerial], as the system's is. */
    private fun accessory(model: String = "Desktop", readSerial: () -> String = { "serial-1" }): UsbAccessory {
        val readerType = Class.forName("android.hardware.usb.IUsbSerialReader")
        val reader = Proxy.newProxyInstance(readerType.classLoader, arrayOf(readerType)) { _, method, _ ->
            if (method.name == "getSerial") readSerial() else null
        }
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
}
