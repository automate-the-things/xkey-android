// SPDX-License-Identifier: AGPL-3.0-only
package com.automatethethings.xkey.usb

import com.automatethethings.xkey.testing.releaseMocks
import io.mockk.every
import io.mockk.mockkStatic
import io.mockk.unmockkStatic
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runners.model.Statement

/** A static the hung test mocks and a later test mocks again. */
internal fun hangProbe(): String = "real"

/**
 * The USB tests mock statics in setUp and release them in tearDown. A test
 * that hangs must fail on its own and leave those statics releasable: MockK
 * ends a static mock only on the thread that made it, so the mocks have to be
 * made and released on one thread, and the hang must end before tearDown.
 *
 * The hung test here runs as the USB tests now run: setUp, the test and
 * tearDown on the test thread, with a wait that ignores interrupts (as a
 * blocking read does) but has a deadline. Under the earlier shape, a timeout
 * rule that ran it all on a worker thread plus a release on the runner
 * thread, the worker was still stuck when the release ran, the static's
 * mock stayed counted, and the later mock below found no stub.
 */
class UsbMockReleaseOnHangTest {

    @Test
    fun `a hung USB test fails on its own and a later static mock of the same class still works`() {
        val released = CountDownLatch(1)
        try {
            val failure = runCatching { runLikeAUsbTest(hungTest(released)) }.exceptionOrNull()
            assertTrue("the hung test did not fail: $failure", failure is AssertionError)
            assertTrue(
                "the hung test failed for another reason: $failure",
                failure!!.message.orEmpty().contains(HUNG)
            )

            assertLaterStaticMockWorks()
        } finally {
            released.countDown()
        }
    }

    /** How the USB test classes run a test: everything on the calling thread. */
    private fun runLikeAUsbTest(test: Statement) = test.evaluate()

    /** setUp mocks the static, the test hangs until its deadline, tearDown releases. */
    private fun hungTest(released: CountDownLatch) = object : Statement() {
        override fun evaluate() {
            mockkStatic(::hangProbe)
            every { hangProbe() } returns "hung"
            try {
                assertEquals("hung", hangProbe())
                awaitIgnoringInterrupts(released, HANG_DEADLINE_MILLIS)
            } finally {
                releaseMocks()
            }
        }
    }

    /** Waits like a blocking read: an interrupt does not end it, only [released] or the deadline. */
    private fun awaitIgnoringInterrupts(released: CountDownLatch, deadlineMillis: Long) {
        val end = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(deadlineMillis)
        while (true) {
            val left = end - System.nanoTime()
            if (left <= 0) throw AssertionError("$HUNG: not within $deadlineMillis ms")
            try {
                if (released.await(left, TimeUnit.NANOSECONDS)) return
            } catch (e: InterruptedException) {
                // A read stuck in the kernel does not see the interrupt either.
            }
        }
    }

    /** A later test in this JVM mocks the same static: its stub applies, and the release restores the static. */
    private fun assertLaterStaticMockWorks() {
        mockkStatic(::hangProbe)
        try {
            every { hangProbe() } returns "later"
            assertEquals("a later stub of the static was not applied", "later", hangProbe())
        } finally {
            unmockkStatic(::hangProbe)
        }
        assertEquals("the static stayed mocked after its release", "real", hangProbe())
        releaseMocks()
    }

    private companion object {
        const val HUNG = "the test hung"
        const val HANG_DEADLINE_MILLIS = 300L
    }
}
