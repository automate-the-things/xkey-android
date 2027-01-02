// SPDX-License-Identifier: AGPL-3.0-only
package com.automatethethings.xkey.testing

import android.app.Application
import android.content.ComponentName
import android.os.Looper
import androidx.activity.ComponentActivity
import androidx.lifecycle.lifecycleScope
import com.automatethethings.xkey.settings.BootstrapSettingsRepository
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.job
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config

/** A screen closed in the middle of a settings write leaves the store free for the next test. */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36], application = Application::class)
class ScreenWorkTest {

    private val mainLooper = shadowOf(Looper.getMainLooper())

    @Test
    fun `a write cut off by closing the screen does not block the next one`() {
        val repository = BootstrapSettingsRepository(RuntimeEnvironment.getApplication())
        val controller = Robolectric.buildActivity(ComponentActivity::class.java).setup()
        val screen = controller.get()
        mainLooper.idle()
        screen.lifecycleScope.launch { repository.updatePerMethodTimeout(30) }
        // The store has taken the write and queued its edit here; the looper does not run it yet.
        val deadline = System.nanoTime() + MainLooperWait.DEADLINE_MS * 1_000_000
        while (mainLooper.isIdle && System.nanoTime() < deadline) Thread.sleep(1)
        assertTrue("the edit was never queued", !mainLooper.isIdle)

        try {
            controller.pause().stop().destroy()
            ScreenWork.awaitEnd(screen)

            // The main looper stands still, as after the end of a test.
            val written = runBlocking {
                withTimeoutOrNull(MainLooperWait.DEADLINE_MS) { repository.clearSettings() }
            }
            assertNotNull("the store still waits for the closed screen", written)
        } finally {
            // Also after a failure: the store outlives this test.
            MainLooperWait.holds { screen.lifecycleScope.coroutineContext.job.isCompleted }
        }
    }

    @Test
    fun `a failure on the screen comes out once the work of the screen has ended`() {
        val app = RuntimeEnvironment.getApplication()
        shadowOf(app.packageManager)
            .addActivityIfNotPresent(ComponentName(app, ComponentActivity::class.java))
        val failure = AssertionError("the block failed")
        var work: Job? = null

        val thrown = assertThrows(AssertionError::class.java) {
            ScreenWork.onScreen<ComponentActivity> { scenario ->
                scenario.onActivity { screen ->
                    work = screen.lifecycleScope.launch {
                        try {
                            awaitCancellation()
                        } finally {
                            // Comes back over the main looper, so it ends only if someone runs that.
                            withContext(NonCancellable + Dispatchers.Default) { Thread.sleep(50) }
                        }
                    }
                }
                throw failure
            }
        }

        assertSame(failure, thrown)
        assertTrue("the work of the screen has ended", work!!.isCompleted)
    }

    @Test
    fun `every step runs and the first failure carries the later ones`() {
        val ran = mutableListOf<Int>()
        val first = IllegalStateException("first")
        val second = AssertionError("second")
        val third = IllegalArgumentException("third")

        val thrown = assertThrows(Throwable::class.java) {
            runEach(
                listOf(
                    { ran += 1 },
                    { ran += 2; throw first },
                    { ran += 3; throw second },
                    { ran += 4 },
                    { ran += 5; throw third },
                    { ran += 6 },
                )
            )
        }

        assertEquals(listOf(1, 2, 3, 4, 5, 6), ran)
        assertSame(first, thrown)
        assertEquals(listOf(second, third), thrown.suppressed.toList())
    }

    @Test
    fun `a failure thrown by two steps comes out alone`() {
        val failure = IllegalStateException("the same")

        val thrown = assertThrows(IllegalStateException::class.java) {
            runEach(listOf({ throw failure }, { throw failure }))
        }

        assertSame(failure, thrown)
        assertEquals(0, thrown.suppressed.size)
    }

    @Test
    fun `nothing is thrown when no step fails`() {
        val ran = mutableListOf<Int>()

        runEach(listOf({ ran += 1 }, { ran += 2 }))
        runEach(emptyList())

        assertEquals(listOf(1, 2), ran)
    }
}
