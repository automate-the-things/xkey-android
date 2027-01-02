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
package com.automatethethings.xkey.usb

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.hardware.usb.UsbAccessory
import android.hardware.usb.UsbManager
import android.os.ParcelFileDescriptor
import android.util.Log
import androidx.core.content.IntentCompat
import com.automatethethings.xkey.auth.SessionAuthManager
import com.automatethethings.xkey.ble.DesktopSessionTracker
import com.automatethethings.xkey.ble.NoiseSession
import com.automatethethings.xkey.protocol.RequestHandler
import com.automatethethings.xkey.remote.BidirectionalMessageRouter
import com.automatethethings.xkey.settings.BiometricAuthMode
import com.automatethethings.xkey.settings.BiometricSettingsData
import com.automatethethings.xkey.settings.UserVerificationPolicy
import io.mockk.coEvery
import io.mockk.every
import io.mockk.mockk
import io.mockk.mockkConstructor
import io.mockk.mockkStatic
import com.automatethethings.xkey.testing.releaseMocks
import io.mockk.verify
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNotSame
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.File
import java.io.RandomAccessFile
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import kotlin.concurrent.thread

/**
 * The service's USB server slot: a detach delivered through the
 * production [BroadcastAccessoryDetachWatcher] receiver reaches the slot's
 * close wiring, the slot drops its closed server, and the next attach starts
 * a new one without a service restart.
 *
 * Only the receiver's registration is swapped (the unit-test android.jar has
 * no IntentFilter); the receiver itself, the server and the slot are the
 * production ones.
 */
class UsbAccessoryServerSlotTest {

    // A hang fails its own test instead of stalling the CI job: every wait in
    // these tests has a deadline, so the test thread always returns and
    // tearDown releases the mocks on the thread that made them. No timeout
    // rule: it would run setUp, the test and tearDown on a worker thread, and a
    // worker stuck past its deadline would keep its static mocks active.

    private lateinit var context: Context
    private lateinit var usbManager: UsbManager
    private lateinit var accessory: UsbAccessory
    private lateinit var slot: UsbAccessoryServerSlot
    private val receivers = mutableListOf<BroadcastReceiver>()
    private val opened = mutableListOf<UsbAccessoryServer>()
    private val openFiles = mutableListOf<RandomAccessFile>()

    /** One handler shared by every attach, as the service shares its RequestHandler. */
    private lateinit var handler: RequestHandler
    @Volatile private var peerKeyHex: String? = null

    @Before
    fun setUp() {
        mockkStatic(Log::class)
        every { Log.v(any(), any()) } returns 0
        every { Log.d(any(), any()) } returns 0
        every { Log.i(any(), any()) } returns 0
        every { Log.w(any(), any<String>()) } returns 0
        every { Log.w(any(), any<String>(), any()) } returns 0
        every { Log.e(any(), any()) } returns 0
        every { Log.e(any(), any(), any()) } returns 0

        // Sessions wait in their key load until cancelled, so only a close ends one.
        mockkConstructor(NoiseSession::class)
        coEvery { anyConstructed<NoiseSession>().loadStaticKey(any()) } coAnswers { awaitCancellation() }

        usbManager = mockk()
        context = mockk(relaxed = true)
        every { context.applicationContext } returns context
        every { context.getSystemService(Context.USB_SERVICE) } returns usbManager
        every { usbManager.openAccessory(any()) } answers { openableDescriptor() }

        accessory = mockk(relaxed = true)
        every { accessory.manufacturer } returns "Automate The Things"
        every { accessory.model } returns "xKey"

        handler = mockk(relaxed = true)
        every { handler.setConnectedDevicePublicKeyHex(any()) } answers { peerKeyHex = firstArg() }

        slot = UsbAccessoryServerSlot(
            newDetachWatcher = { BroadcastAccessoryDetachWatcher { _, receiver -> receivers += receiver } },
        )
    }

    @After
    fun tearDown() {
        // A session that outlives the join's deadline fails the test here, but the
        // mocks are still released, on this thread: a leaked NoiseSession
        // constructor mock (its loadStaticKey never returns) would hang every
        // later class in this JVM.
        try {
            slot.clear()
            opened.forEach { it.disconnect() }
            runBlocking { withTimeout(5_000) { opened.forEach { it.sessionJob?.join() } } }
        } finally {
            try {
                openFiles.forEach { it.close() }
            } finally {
                releaseMocks()
            }
        }
    }

    private fun openableDescriptor(): ParcelFileDescriptor {
        val file = File.createTempFile("usb-accessory", ".bin").apply { deleteOnExit() }
        val raf = RandomAccessFile(file, "rw").also { openFiles += it }
        val pfd = mockk<ParcelFileDescriptor>(relaxed = true)
        every { pfd.fileDescriptor } returns raf.fd
        return pfd
    }

    private fun attach(): UsbAccessoryServer? = runBlocking { withTimeout(10_000) { open(accessory) } }

    private suspend fun open(accessory: UsbAccessory): UsbAccessoryServer? = slot.open(
        context = context,
        accessory = accessory,
        requestHandler = handler,
        router = mockk<BidirectionalMessageRouter>(relaxed = true),
    )?.also { synchronized(opened) { opened += it } }

    private fun waitFor(timeoutMs: Long, condition: () -> Boolean): Boolean {
        val end = System.currentTimeMillis() + timeoutMs
        while (System.currentTimeMillis() < end) {
            if (condition()) return true
            Thread.sleep(10)
        }
        return condition()
    }

    /** Plays the system's USB_ACCESSORY_DETACHED broadcast to the last registered receiver. */
    private fun broadcastDetach(detached: UsbAccessory) {
        val intent = mockk<Intent>()
        every { intent.action } returns UsbManager.ACTION_USB_ACCESSORY_DETACHED
        mockkStatic(IntentCompat::class)
        every {
            IntentCompat.getParcelableExtra(intent, UsbManager.EXTRA_ACCESSORY, UsbAccessory::class.java)
        } returns detached
        receivers.last().onReceive(context, intent)
    }

    @Test
    fun `a detach broadcast drops the closed server and the next attach starts a new one`() {
        val first = attach()
        assertNotNull(first)
        assertSame(first, slot.current()?.first)
        assertEquals(1, receivers.size)

        broadcastDetach(accessory)

        assertFalse(first!!.isOpen)
        assertNull("the slot kept the closed server", slot.current())

        val second = attach()
        assertNotNull("the attach after the detach was ignored", second)
        assertNotSame(first, second)
        assertSame(second, slot.current()?.first)
        assertEquals(true, second!!.isOpen)
        verify(exactly = 2) { usbManager.openAccessory(accessory) }
    }

    @Test
    fun `an attach while a server is active is ignored`() {
        val first = attach()
        assertNotNull(first)

        assertNull(attach())
        assertSame(first, slot.current()?.first)
    }

    @Test
    fun `a per-session approval does not carry over a detach and reattach`() {
        val auth = SessionAuthManager(clock = { 0L })
        val perSession = BiometricSettingsData(
            uvPolicy = UserVerificationPolicy.REQUIRED,
            authMode = BiometricAuthMode.PER_SESSION,
        )

        val first = attach()?.connectionId
        assertNotNull(first)
        // The user approves once in this USB session, as a local.sign prompt does.
        assertTrue(auth.isBiometricRequired(perSession, first))
        auth.recordAuthentication(first)
        assertFalse(auth.isBiometricRequired(perSession, first))

        broadcastDetach(accessory)
        val second = attach()?.connectionId
        assertNotNull(second)

        assertTrue(
            "the approval of the detached USB session was reused",
            auth.isBiometricRequired(perSession, second),
        )
    }

    /**
     * A slot whose open waits for the retiring session without a time limit,
     * and hands that session to [waiting] when it starts to wait, so a test
     * decides when the teardown ends and no clock does.
     */
    private fun slotDrivenBy(waiting: CompletableDeferred<Job>) = UsbAccessoryServerSlot(
        newDetachWatcher = { BroadcastAccessoryDetachWatcher { _, receiver -> receivers += receiver } },
        awaitTeardown = { previous ->
            waiting.complete(previous)
            previous.join()
        },
    )

    @Test
    fun `a slow teardown of the detached session keeps the new peer identity`() {
        val waiting = CompletableDeferred<Job>()
        slot = slotDrivenBy(waiting)
        val oldPeerSet = CompletableDeferred<Unit>()
        val newPeerSet = CompletableDeferred<Unit>()
        val oldTeardown = CompletableDeferred<Unit>()
        val sessions = AtomicInteger()
        coEvery { anyConstructed<NoiseSession>().loadStaticKey(any()) } coAnswers {
            if (sessions.incrementAndGet() == 1) {
                handler.setConnectedDevicePublicKeyHex("old-peer")
                oldPeerSet.complete(Unit)
                try {
                    awaitCancellation()
                } finally {
                    // The pairing session's teardown clears the shared peer identity.
                    withContext(NonCancellable) {
                        oldTeardown.await()
                        handler.setConnectedDevicePublicKeyHex(null)
                    }
                }
            } else {
                handler.setConnectedDevicePublicKeyHex("new-peer")
                newPeerSet.complete(Unit)
                awaitCancellation()
            }
        }

        val first = attach()
        assertNotNull(first)
        runBlocking { withTimeout(5_000) { oldPeerSet.await() } }

        broadcastDetach(accessory)
        val second = AtomicReference<UsbAccessoryServer?>()
        val reattach = thread { second.set(attach()) }

        // The reattach waits on the old session's teardown, which has not ended.
        assertSame(first!!.sessionJob, runBlocking { withTimeout(5_000) { waiting.await() } })
        assertNull("the reattach opened before the old teardown ended", slot.current())
        assertEquals("old-peer", peerKeyHex)

        oldTeardown.complete(Unit)
        reattach.join(5_000)
        assertFalse("the reattach did not return", reattach.isAlive)

        assertNotNull("the reattach was ignored", second.get())
        assertSame(second.get(), slot.current()?.first)
        runBlocking { withTimeout(5_000) { newPeerSet.await() } }
        assertEquals("the old session's teardown cleared the new peer", "new-peer", peerKeyHex)
        assertEquals(2, sessions.get())
    }

    @Test
    fun `an open that throws leaves the slot empty and stops the detach watcher`() {
        every { usbManager.openAccessory(any()) } throws SecurityException("no USB permission") andThenAnswer {
            openableDescriptor()
        }

        assertNull("a refused open returned a server", attach())
        assertNull(slot.current())
        assertFalse(slot.isActive)
        assertEquals(1, receivers.size)
        verify(exactly = 1) { context.unregisterReceiver(receivers[0]) }

        val next = attach()
        assertNotNull(next)
        assertSame(next, slot.current()?.first)
    }

    @Test
    fun `a connect that throws after the open closes the descriptor`() {
        val descriptors = mutableListOf<ParcelFileDescriptor>()
        every { usbManager.openAccessory(any()) } answers {
            openableDescriptor().also { pfd ->
                // The first descriptor refuses its streams, after the open.
                if (descriptors.isEmpty()) {
                    every { pfd.fileDescriptor } throws IllegalStateException("descriptor refused")
                }
                descriptors += pfd
            }
        }

        val thrown = runCatching { attach() }.exceptionOrNull()
        assertTrue(thrown is IllegalStateException)
        assertNull(slot.current())
        verify(exactly = 1) { descriptors[0].close() }
        verify(exactly = 1) { context.unregisterReceiver(receivers[0]) }

        val next = attach()
        assertNotNull(next)
        assertSame(next, slot.current()?.first)
        assertEquals(2, descriptors.size)
    }

    @Test
    fun `a clear between publishing the server and connecting it leaves nothing running`() {
        var discarded: UsbAccessoryServer? = null
        // Service shutdown clears the slot after open() published the server
        // and before it connects it.
        slot = UsbAccessoryServerSlot(
            newDetachWatcher = { BroadcastAccessoryDetachWatcher { _, receiver -> receivers += receiver } },
            afterPublish = { server ->
                discarded = server
                slot.clear()
            },
        )

        val result = attach()

        assertNotNull(discarded)
        discarded!!.also { synchronized(opened) { opened += it } }
        assertNull("open returned the cleared server", result)
        assertNull(slot.current())
        assertFalse("the cleared server connected", discarded!!.isOpen)
        assertNull("the cleared server started a session", discarded!!.sessionJob)
        assertTrue("the cleared server registered a detach receiver", receivers.isEmpty())
        verify(exactly = 0) { usbManager.openAccessory(any()) }
    }

    @Test
    fun `a clear while a reattach waits for the old teardown publishes nothing`() {
        val waiting = CompletableDeferred<Job>()
        slot = slotDrivenBy(waiting)
        val oldStarted = CompletableDeferred<Unit>()
        val oldTeardown = CompletableDeferred<Unit>()
        val sessions = AtomicInteger()
        coEvery { anyConstructed<NoiseSession>().loadStaticKey(any()) } coAnswers {
            if (sessions.incrementAndGet() == 1) {
                oldStarted.complete(Unit)
                try {
                    awaitCancellation()
                } finally {
                    withContext(NonCancellable) { oldTeardown.await() }
                }
            } else {
                awaitCancellation()
            }
        }

        assertNotNull(attach())
        runBlocking { withTimeout(5_000) { oldStarted.await() } }
        broadcastDetach(accessory)
        assertFalse(slot.isActive)

        // The reattach waits in the old session's teardown; the service shuts
        // down (clear) before that teardown ends.
        val second = AtomicReference<UsbAccessoryServer?>()
        val reattach = thread { second.set(attach()) }
        runBlocking { withTimeout(5_000) { waiting.await() } }
        slot.clear()
        oldTeardown.complete(Unit)
        reattach.join(5_000)
        assertFalse("the reattach did not return", reattach.isAlive)

        assertNull("an open pending across the clear published its server", second.get())
        assertNull(slot.current())
        verify(exactly = 1) { usbManager.openAccessory(any()) }
        assertEquals("a session started after the clear", 1, sessions.get())
    }

    /** What an attach and a newer one that arrived during its open got. */
    private class Interleaved(
        val older: UsbAccessoryServer?,
        val newerWaited: Boolean,
        val newer: UsbAccessoryServer?,
    )

    /**
     * Attaches [accessory] and, after its server is published and before it
     * connects, [newer]: that attach runs on this thread until it returns or
     * waits, so the order is fixed.
     */
    private fun attachDuringOpen(newer: UsbAccessory): Interleaved {
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        val newerOpen = AtomicReference<Deferred<UsbAccessoryServer?>>()
        var newerWaited = false
        slot = UsbAccessoryServerSlot(
            newDetachWatcher = {
                BroadcastAccessoryDetachWatcher { _, receiver -> synchronized(receivers) { receivers += receiver } }
            },
            afterPublish = {
                if (newerOpen.get() == null) {
                    val open = scope.async(start = CoroutineStart.UNDISPATCHED) { open(newer) }
                    newerWaited = open.isActive
                    newerOpen.set(open)
                }
            },
        )
        try {
            val older = attach()
            val served = runBlocking { withTimeout(10_000) { newerOpen.get().await() } }
            return Interleaved(older, newerWaited, served)
        } finally {
            scope.cancel()
        }
    }

    @Test
    fun `an attach that arrives while an older open fails is served`() {
        // A quick replug: the older accessory is gone when its open runs.
        val newer = mockk<UsbAccessory>(relaxed = true)
        every { usbManager.openAccessory(accessory) } throws IllegalArgumentException("another accessory attached")

        val result = attachDuringOpen(newer)

        assertNull(result.older)
        assertNotNull("the newer accessory was dropped", result.newer)
        assertSame(result.newer, slot.current()?.first)
        assertTrue(result.newer!!.isOpen)
        verify(exactly = 1) { usbManager.openAccessory(newer) }
    }

    @Test
    fun `a clear while an attach waits for an older open publishes nothing`() {
        val newer = mockk<UsbAccessory>(relaxed = true)
        every { usbManager.openAccessory(accessory) } answers {
            slot.clear()
            throw IllegalArgumentException("no accessory attached")
        }

        val result = attachDuringOpen(newer)

        assertTrue("the newer attach did not wait for the open in progress", result.newerWaited)
        assertNull(result.older)
        assertNull("an open pending across the clear published its server", result.newer)
        assertNull(slot.current())
        verify(exactly = 0) { usbManager.openAccessory(newer) }
    }

    @Test
    fun `an attach that waits for an older open that succeeds is ignored`() {
        val newer = mockk<UsbAccessory>(relaxed = true)

        val result = attachDuringOpen(newer)

        assertTrue("the newer attach did not wait for the open in progress", result.newerWaited)
        assertNotNull(result.older)
        assertNull(result.newer)
        assertSame(result.older, slot.current()?.first)
        verify(exactly = 0) { usbManager.openAccessory(newer) }
    }

    @Test
    fun `the slot's states follow each new server, not the first one observed`() {
        // Ready while the slot's current server is in its handshake: the key
        // load these sessions wait in.
        val tracker = DesktopSessionTracker.ofDesktop {
            slot.current()?.takeIf { it.first.state.value is UsbAccessoryState.Handshaking }?.let { (_, router) ->
                com.automatethethings.xkey.remote.ConnectedDesktop(
                    "00", io.mockk.mockk<com.automatethethings.xkey.remote.SessionSender>(relaxed = true), router
                )
            }
        }
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        try {
            // One observer for the service's lifetime, installed before any attach.
            tracker.follow(scope, slot.states)

            val a = attach()
            assertNotNull(a)
            assertTrue("A's handshake did not refresh the session", waitFor(5_000) { tracker.session.value != null })
            broadcastDetach(accessory)
            assertTrue("A's detach did not refresh the session", waitFor(5_000) { tracker.session.value == null })
            runBlocking { withTimeout(5_000) { a!!.sessionJob?.join() } }

            val b = attach()
            assertNotNull(b)
            assertNotSame(a, b)
            assertTrue("B's handshake did not refresh the session", waitFor(5_000) { tracker.session.value != null })
            broadcastDetach(accessory)
            assertTrue("B's detach did not refresh the session", waitFor(5_000) { tracker.session.value == null })
        } finally {
            scope.cancel()
        }
    }

    @Test
    fun `an attach that starts after a clear still opens`() {
        slot.clear()
        val server = attach()
        assertNotNull("the clear refused a later attach", server)
        assertSame(server, slot.current()?.first)
    }

    @Test
    fun `a server installed without an accessory reaches states and current`() {
        val server = UsbAccessoryServer(handler, mockk(relaxed = true))
        val router = mockk<BidirectionalMessageRouter>(relaxed = true)
        slot.install(server, router)
        assertSame(server, slot.current()?.first)
        assertEquals(UsbAccessoryState.Disconnected, runBlocking { withTimeout(5_000) { slot.states.first() } })
        slot.clear()
        assertNull(runBlocking { withTimeout(5_000) { slot.states.first() } })
    }
}
