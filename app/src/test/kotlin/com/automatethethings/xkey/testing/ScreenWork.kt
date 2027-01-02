// SPDX-License-Identifier: AGPL-3.0-only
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

    /**
     * Runs the main looper until nothing the closed [activity] started in its lifecycle scope is left.
     *
     * It waits for the job of that scope only. An edit that a store queues on
     * the main looper after the job has ended is not waited for, and can still
     * be dropped when the test ends.
     */
    fun awaitEnd(activity: Activity) {
        val scope = (activity as? LifecycleOwner ?: return).lifecycleScope
        scope.cancel()
        MainLooperWait.until("the work of ${activity.javaClass.simpleName} never ended") {
            scope.coroutineContext.job.isCompleted
        }
    }

    /**
     * Launches the screen [A], runs [block] on it, closes it and waits for its
     * work. A failure of [block] is the one the test reports, also when the
     * wait fails after it.
     */
    inline fun <reified A : ComponentActivity> onScreen(crossinline block: (ActivityScenario<A>) -> Unit) {
        var opened: A? = null
        runEach(
            listOf(
                {
                    ActivityScenario.launch(A::class.java).use { scenario ->
                        scenario.onActivity { opened = it }
                        block(scenario)
                    }
                },
                { opened?.let { awaitEnd(it) } },
            )
        )
    }
}

/**
 * Runs every one of [steps] in order, also after one has failed, then throws
 * the first failure with the later ones suppressed in it. For a tear-down whose
 * later steps have to run whatever happens to the earlier ones.
 *
 * Not for use inside a coroutine: it holds back every failure, also the
 * CancellationException that ends a cancelled coroutine, so the later steps
 * would still run in a coroutine that should have stopped.
 */
fun runEach(steps: List<() -> Unit>) {
    val failures = steps.mapNotNull { step -> runCatching { step() }.exceptionOrNull() }
    val first = failures.firstOrNull() ?: return
    // A failure cannot suppress itself: two steps may throw the same one.
    failures.filter { it !== first }.forEach { first.addSuppressed(it) }
    throw first
}
