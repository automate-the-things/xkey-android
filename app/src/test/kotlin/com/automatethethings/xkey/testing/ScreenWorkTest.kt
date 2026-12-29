package com.automatethethings.xkey.testing

import android.app.Application
import android.os.Looper
import androidx.activity.ComponentActivity
import androidx.lifecycle.lifecycleScope
import com.automatethethings.xkey.settings.BootstrapSettingsRepository
import kotlinx.coroutines.job
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeoutOrNull
import org.junit.Assert.assertNotNull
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
}
