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
package com.automatethethings.xkey.crypto

import android.app.Application
import android.os.Looper
import androidx.biometric.BiometricPrompt
import androidx.fragment.app.FragmentActivity
import com.automatethethings.xkey.auth.PromptOwnership
import com.automatethethings.xkey.testing.MainLooperWait
import com.automatethethings.xkey.testing.ReleaseMocks
import com.automatethethings.xkey.testing.releaseMocks
import io.mockk.every
import io.mockk.mockkConstructor
import kotlinx.coroutines.CoroutineExceptionHandler
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.ExecutorCoroutineDispatcher
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.asCoroutineDispatcher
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
@Config(sdk = [34], application = Application::class)
class BiometricPromptCancellationTest {

    /** Drops what MockK recorded here, so it does not outlive the test. */
    @get:Rule
    val releaseMocks = ReleaseMocks()

    private lateinit var activity: FragmentActivity
    private lateinit var session: ExecutorCoroutineDispatcher
    private lateinit var scope: CoroutineScope

    /** What escaped into the coroutine machinery. */
    private val escaped = ConcurrentLinkedQueue<Throwable>()
    private val shown = AtomicInteger()
    private val cancelCalls = AtomicInteger()
    private val cancelledOnMain = ConcurrentLinkedQueue<Boolean>()

    @Before
    fun setUp() {
        activity = Robolectric.buildActivity(FragmentActivity::class.java).setup().get()
        mockkConstructor(BiometricPrompt::class)
        every { anyConstructed<BiometricPrompt>().authenticate(any<BiometricPrompt.PromptInfo>()) } answers {
            shown.incrementAndGet()
        }
        session = Executors.newSingleThreadExecutor().asCoroutineDispatcher()
        scope = CoroutineScope(
            SupervisorJob() + session + CoroutineExceptionHandler { _, e -> escaped += e }
        )
    }

    @After
    fun tearDown() {
        scope.cancel()
        MainLooperWait.holds { PromptOwnership.process.entries == 0 }
        session.close()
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
}
