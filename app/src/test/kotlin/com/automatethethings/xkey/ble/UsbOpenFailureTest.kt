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
import android.content.Context
import android.hardware.usb.UsbAccessory
import android.hardware.usb.UsbManager
import android.os.ParcelFileDescriptor
import androidx.test.core.app.ApplicationProvider
import com.automatethethings.xkey.applock.LockWipeRegistry
import com.automatethethings.xkey.audit.AuditLogger
import com.automatethethings.xkey.protocol.RequestHandler
import com.automatethethings.xkey.testing.releaseMocks
import com.automatethethings.xkey.ui.FakeAndroidKeyStore
import com.automatethethings.xkey.usb.UsbAccessoryServer
import com.automatethethings.xkey.usb.UsbAccessoryServerSlot
import com.automatethethings.xkey.usb.UsbHsmSettingsData
import com.automatethethings.xkey.usb.UsbHsmSettingsRepository
import io.mockk.Runs
import io.mockk.coEvery
import io.mockk.every
import io.mockk.just
import io.mockk.mockk
import io.mockk.mockkConstructor
import io.mockk.mockkObject
import io.mockk.verify
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.cancel
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import java.io.File
import java.io.RandomAccessFile
import java.util.concurrent.CopyOnWriteArrayList

/**
 * A cable pulled between the attach event and the open, through
 * [XKeyGattService.onUsbAccessoryAttached] and the production
 * [UsbAccessoryServer]: the system refuses the open by throwing, and the
 * service must drop the attach, not crash, and serve the next one.
 *
 * The service is built without `create()`; its private `requestHandler` and
 * `usbHsmSettingsRepository` are set by reflection. The settings read is held,
 * so a test decides what is attached when the open runs.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36], application = Application::class)
class UsbOpenFailureTest {

    private val app = ApplicationProvider.getApplicationContext<Application>()
    private val accessory = mockk<UsbAccessory>(relaxed = true)
    private val usbManager = mockk<UsbManager>()
    private val settingsRead = CompletableDeferred<Unit>()
    private val openFiles = mutableListOf<RandomAccessFile>()
    private val uncaught = CopyOnWriteArrayList<Throwable>()
    private var previousHandler: Thread.UncaughtExceptionHandler? = null
    private var opened: UsbAccessoryServer? = null
    private lateinit var service: XKeyGattService

    /** What `openAccessory` throws, or null while the accessory can be opened. */
    @Volatile private var refusal: RuntimeException? = null

    @Before
    fun setUp() {
        previousHandler = Thread.getDefaultUncaughtExceptionHandler()
        Thread.setDefaultUncaughtExceptionHandler { _, e -> uncaught += e }
        // The seal store an open builds holds a Keystore cipher.
        FakeAndroidKeyStore.install()
        LockWipeRegistry.clear()
        mockkObject(AuditLogger)
        every { AuditLogger.logConnectionEstablished(any(), any(), any()) } just Runs
        // A session waits in its key load until cancelled, so only a close ends it.
        mockkConstructor(NoiseSession::class)
        coEvery { anyConstructed<NoiseSession>().loadStaticKey(any()) } coAnswers { awaitCancellation() }

        every { usbManager.openAccessory(any()) } answers { refusal?.let { throw it } ?: openableDescriptor() }
        shadowOf(app).setSystemService(Context.USB_SERVICE, usbManager)

        val settings = mockk<UsbHsmSettingsRepository>()
        coEvery { settings.getSettings() } coAnswers {
            settingsRead.await()
            UsbHsmSettingsData(nativeUsbEnabled = true)
        }
        service = Robolectric.buildService(XKeyGattService::class.java).get()
        setField("requestHandler", mockk<RequestHandler>(relaxed = true))
        setField("usbHsmSettingsRepository", settings)
    }

    @After
    fun tearDown() {
        try {
            slot().clear()
            serviceScope().cancel()
            runBlocking { withTimeout(5_000) { opened?.sessionJob?.join() } }
        } finally {
            openFiles.forEach { it.close() }
            LockWipeRegistry.clear()
            FakeAndroidKeyStore.clear()
            Thread.setDefaultUncaughtExceptionHandler(previousHandler)
            releaseMocks()
        }
    }

    private fun setField(name: String, value: Any?) {
        XKeyGattService::class.java.getDeclaredField(name).apply { isAccessible = true }.set(service, value)
    }

    @Suppress("UNCHECKED_CAST")
    private fun <T> getField(name: String): T =
        XKeyGattService::class.java.getDeclaredField(name).apply { isAccessible = true }.get(service) as T

    private fun serviceScope(): CoroutineScope = getField("serviceScope")

    private fun slot(): UsbAccessoryServerSlot = getField("usbServerSlot")

    private fun openableDescriptor(): ParcelFileDescriptor {
        val file = File.createTempFile("usb-accessory", ".bin").apply { deleteOnExit() }
        val raf = RandomAccessFile(file, "rw").also { openFiles += it }
        val pfd = mockk<ParcelFileDescriptor>(relaxed = true)
        every { pfd.fileDescriptor } returns raf.fd
        return pfd
    }

    /** Delivers an attach event and returns the job that serves it, held at the settings read. */
    private fun attach(): Job {
        val children = serviceScope().coroutineContext[Job]!!.children
        // The slot's observer is installed first, so the one new job is the attach.
        getField<Lazy<UsbAttachPath>>("usbAttachPath\$delegate").value.observe()
        val before = children.toSet()
        service.onUsbAccessoryAttached(accessory)
        return children.single { it !in before }
    }

    private fun Job.await() = runBlocking { withTimeout(10_000) { join() } }

    private fun assertDetachBeforeOpenIsHarmless(thrown: RuntimeException) {
        val first = attach()
        assertTrue("the attach did not wait for the settings", first.isActive)

        // The cable is pulled after the attach event and before the open.
        refusal = thrown
        settingsRead.complete(Unit)
        first.await()

        verify(exactly = 1) { usbManager.openAccessory(accessory) }
        assertEquals("the refused open crashed the app", emptyList<Throwable>(), uncaught.toList())
        assertFalse("the attach job failed", first.isCancelled)
        assertFalse("the slot is still taken", slot().isActive)
        assertEquals("the vault wipe is still registered", emptySet<String>(), LockWipeRegistry.registeredNames())
        verify(exactly = 0) { AuditLogger.logConnectionEstablished(any(), any(), any()) }

        // The accessory is plugged in again.
        refusal = null
        attach().await()

        opened = slot().current()?.first
        assertNotNull("the next attach was not served", opened)
        assertTrue(opened!!.isOpen)
        verify(exactly = 1) { AuditLogger.logConnectionEstablished(any(), any(), "USB") }
        assertNull(uncaught.firstOrNull())
    }

    @Test
    fun `an accessory gone before the open does not crash the service`() {
        assertDetachBeforeOpenIsHarmless(IllegalArgumentException("no accessory attached"))
    }

    @Test
    fun `an accessory permission gone before the open does not crash the service`() {
        assertDetachBeforeOpenIsHarmless(SecurityException("no accessory permission"))
    }
}
