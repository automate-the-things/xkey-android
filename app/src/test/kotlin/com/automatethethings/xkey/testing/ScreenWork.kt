package com.automatethethings.xkey.testing

import android.app.Activity
import androidx.activity.ComponentActivity
import androidx.lifecycle.LifecycleOwner
import androidx.lifecycle.lifecycleScope
import androidx.test.core.app.ActivityScenario
import kotlinx.coroutines.cancel
import kotlinx.coroutines.job

/**
 * Waits for the work of a screen that a test has closed.
 *
 * The settings stores live as long as the test JVM, and a store runs an edit
 * on the thread of its caller. Robolectric drops what is queued on the main
 * looper when a test ends. An edit of a screen dropped there never ends, and
 * every later write to that store waits for it, also in other test classes. So
 * a test that opens a screen with settings ends with [awaitEnd], or opens it
 * with [onScreen].
 */
object ScreenWork {

    /** Runs the main looper until nothing the closed [activity] started in its lifecycle scope is left. */
    fun awaitEnd(activity: Activity) {
        val scope = (activity as? LifecycleOwner ?: return).lifecycleScope
        scope.cancel()
        MainLooperWait.until("the work of ${activity.javaClass.simpleName} never ended") {
            scope.coroutineContext.job.isCompleted
        }
    }

    /** Launches the screen [A], runs [block] on it, closes it and waits for its work. */
    inline fun <reified A : ComponentActivity> onScreen(block: (ActivityScenario<A>) -> Unit) {
        var opened: A? = null
        try {
            ActivityScenario.launch(A::class.java).use { scenario ->
                scenario.onActivity { opened = it }
                block(scenario)
            }
        } finally {
            opened?.let { awaitEnd(it) }
        }
    }
}
