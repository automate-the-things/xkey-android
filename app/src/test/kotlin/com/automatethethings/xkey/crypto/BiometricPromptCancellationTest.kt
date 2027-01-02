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
package com.automatethethings.xkey.crypto

import android.app.Application
import android.os.Looper
import androidx.biometric.BiometricPrompt
import androidx.fragment.app.FragmentActivity
import com.automatethethings.xkey.auth.PromptOwnership
import com.automatethethings.xkey.testing.MainLooperWait
import com.automatethethings.xkey.testing.ReleaseMocks
import com.automatethethings.xkey.testing.ThreadWait
import com.automatethethings.xkey.testing.releaseMocks
import io.mockk.every
import io.mockk.mockkConstructor
import kotlin.coroutines.CoroutineContext
import kotlinx.coroutines.CancellableContinuation
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineExceptionHandler
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Delay
import kotlinx.coroutines.DisposableHandle
import kotlinx.coroutines.InternalCoroutinesApi
import kotlinx.coroutines.Job
import kotlinx.coroutines.Runnable
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicInteger

/**
 * A prompt whose coroutine is cancelled dismisses it with
 * `BiometricPrompt.cancelAuthentication`. The library throws from there while
 * the prompt's fragment is not yet attached (a null view model), and a throw
 * out of a cancellation handler takes the whole app process down. The
 * dismissal runs on the main thread, and what it throws is logged, never
 * raised into the coroutine machinery.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36], application = Application::class)
class BiometricPromptCancellationTest {

    /** Drops what MockK recorded here, so it does not outlive the test. */
    @get:Rule
    val releaseMocks = ReleaseMocks()

    private lateinit var activity: FragmentActivity
    private lateinit var pool: ExecutorService
    private lateinit var scope: CoroutineScope

    /** Tasks posted to the session thread and not yet finished. */
    private val sessionTasks = AtomicInteger()

    /** What escaped into the coroutine machinery. */
    private val escaped = ConcurrentLinkedQueue<Throwable>()
    private val shown = AtomicInteger()
    private val cancelCalls = AtomicInteger()
    private val cancelledOnMain = ConcurrentLinkedQueue<Boolean>()

    /** Shows and dismissals of every prompt, in the order they ran. */
    private val events = ConcurrentLinkedQueue<String>()

    @Before
    fun setUp() {
        activity = Robolectric.buildActivity(FragmentActivity::class.java).setup().get()
        mockkConstructor(BiometricPrompt::class)
        every { anyConstructed<BiometricPrompt>().authenticate(any<BiometricPrompt.PromptInfo>()) } answers {
            // Record first, count last: a test that waits for the count reads
            // [events] as soon as it changes. Only the session thread gets here.
            events += "show ${shown.get() + 1}"
            shown.incrementAndGet()
        }
        pool = Executors.newSingleThreadExecutor()
        scope = CoroutineScope(
            SupervisorJob() + SessionDispatcher() + CoroutineExceptionHandler { _, e -> escaped += e }
        )
    }

    /**
     * The session thread: tasks run on [pool], counted in [sessionTasks].
     * Its clock stands still, so a timer the code under test sets on it
     * (a cancelled prompt's bounded wait for its posted dismissal, a queued
     * turn's deadline) never fires. These tests run the main looper only
     * when they choose to; on the wall clock, a loaded runner stalled
     * past the dismissal wait's bound would let it give up before the
     * looper ran the dismissal, and the next prompt would show first.
     */
    @OptIn(InternalCoroutinesApi::class)
    private inner class SessionDispatcher : CoroutineDispatcher(), Delay {
        override fun dispatch(context: CoroutineContext, block: Runnable) {
            sessionTasks.incrementAndGet()
            pool.execute {
                try {
                    block.run()
                } finally {
                    sessionTasks.decrementAndGet()
                }
            }
        }

        /** A delay ends only when its coroutine is cancelled. */
        override fun scheduleResumeAfterDelay(timeMillis: Long, continuation: CancellableContinuation<Unit>) = Unit

        /** A timeout never fires; disposing it has nothing to undo. */
        override fun invokeOnTimeout(timeMillis: Long, block: Runnable, context: CoroutineContext): DisposableHandle =
            DisposableHandle { }
    }

    @After
    fun tearDown() {
        scope.cancel()
        MainLooperWait.holds { PromptOwnership.process.entries == 0 }
        pool.shutdown()
        releaseMocks()
    }

    /** Starts a prompt on the session thread, as a BLE or credential request does, and waits until it shows. */
    private fun showPrompt(): Job {
        val job = scope.launch { BiometricHelper(activity).authenticateWithoutCrypto() }
        MainLooperWait.until("the prompt was shown") { shown.get() == 1 }
        return job
    }

    @Test
    fun `cancelling a prompt whose fragment is not attached raises nothing`() {
        every { anyConstructed<BiometricPrompt>().cancelAuthentication() } answers {
            cancelCalls.incrementAndGet()
            throw NullPointerException("BiometricViewModel.getCryptoObject() on a null object reference")
        }
        val job = showPrompt()

        job.cancel()

        MainLooperWait.until("the job completed") { job.isCompleted }
        MainLooperWait.until("the prompt was dismissed") { cancelCalls.get() == 1 }
        assertTrue("nothing escaped the cancellation: ${escaped.toList()}", escaped.isEmpty())
    }

    @Test
    fun `a cancelled prompt is dismissed on the main thread`() {
        every { anyConstructed<BiometricPrompt>().cancelAuthentication() } answers {
            cancelledOnMain += Looper.myLooper() == Looper.getMainLooper()
            cancelCalls.incrementAndGet()
            Unit
        }
        val job = showPrompt()

        // The session's own thread cancels, as CTAP CANCEL or a disconnect does.
        val canceller = Thread { job.cancel() }
        canceller.start()
        canceller.join()

        MainLooperWait.until("the job completed") { job.isCompleted }
        MainLooperWait.until("the prompt was dismissed") { cancelCalls.get() == 1 }
        assertEquals("dismissed once, on the main thread", listOf(true), cancelledOnMain.toList())
        assertTrue("nothing escaped the cancellation: ${escaped.toList()}", escaped.isEmpty())
    }

    @Test
    fun `a prompt cancelled on the main thread is dismissed before the cancel returns`() {
        every { anyConstructed<BiometricPrompt>().cancelAuthentication() } answers {
            cancelCalls.incrementAndGet()
            Unit
        }
        val job = showPrompt()

        // This test runs on the main thread, as an activity's own cancel does.
        job.cancel()

        assertEquals("dismissed inline, not posted", 1, cancelCalls.get())
        MainLooperWait.until("the job completed") { job.isCompleted }
        assertTrue("nothing escaped the cancellation: ${escaped.toList()}", escaped.isEmpty())
    }

    /**
     * Prompts on one activity share its biometric state: a dismissal that
     * runs after the next prompt showed cancels that prompt. A cancelled
     * prompt's turn therefore goes to the next only once its dismissal ran,
     * also when the cancel comes from another thread and the dismissal has
     * to be posted to the main thread.
     */
    @Test
    fun `the next queued prompt shows only after the cancelled prompt's dismissal ran`() {
        every { anyConstructed<BiometricPrompt>().cancelAuthentication() } answers {
            events += "dismiss"
            cancelCalls.incrementAndGet()
            Unit
        }
        val first = showPrompt()
        val second = scope.launch { BiometricHelper(activity).authenticateWithoutCrypto() }
        MainLooperWait.until("the second prompt waits for its turn") {
            PromptOwnership.process.entries == 2
        }

        // The session's own thread cancels, as CTAP CANCEL or a disconnect does.
        val canceller = Thread { first.cancel() }
        canceller.start()
        canceller.join()
        // Let the session thread run as far as it can before the main
        // thread runs anything: what it does now, it does before the
        // posted dismissal.
        ThreadWait.until("the session thread ran all it could") { sessionTasks.get() == 0 }

        MainLooperWait.until("the second prompt was shown") { shown.get() == 2 }
        MainLooperWait.until("the first job completed") { first.isCompleted }
        assertEquals(
            "the first prompt was dismissed before the second showed",
            listOf("show 1", "dismiss", "show 2"),
            events.toList()
        )
        assertTrue("the second prompt still waits for its answer", second.isActive)
        assertEquals("only the first prompt was dismissed", 1, cancelCalls.get())
        assertTrue("nothing escaped the cancellation: ${escaped.toList()}", escaped.isEmpty())
    }
}
