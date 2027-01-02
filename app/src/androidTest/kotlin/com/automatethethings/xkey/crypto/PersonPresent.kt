// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Copyright (c) 2026 Jeremy Hahn
 * Copyright (c) 2026 Automate The Things, LLC
 *
 * This file is part of xkey-android.
 *
 * xkey-android is dual-licensed:
 *
 * 1. GNU Affero General Public License, version 3 only (AGPL-3.0-only)
 *    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
 *
 * 2. Commercial License
 *    Contact licensing@automatethethings.com for commercial licensing options.
 */

package com.automatethethings.xkey.crypto

import android.app.Instrumentation
import android.content.Context
import android.os.Bundle
import android.os.SystemClock
import android.util.Log
import androidx.biometric.BiometricManager
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Assert.fail
import org.junit.Assume.assumeTrue
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

/**
 * Support for tests that need a person holding the phone.
 *
 * Such a test runs only when the instrumentation is started with
 * `-e xkey.personPresent true`; everywhere else (CI, a plain
 * `connectedAndroidTest`) it is skipped by an assumption, never failed.
 *
 * Before each prompt the test announces what the person must do, in logcat
 * under [TAG] and on the `am instrument` console, and every wait for a touch
 * is bounded by [TOUCH_TIMEOUT_SECONDS] so a run nobody attends ends with a
 * failure that names the step instead of hanging.
 */
object PersonPresent {

    /** The instrumentation argument that opts a run in. */
    const val ARGUMENT = "xkey.personPresent"

    /** Logcat tag for the step announcements. */
    const val TAG = "XKeyPersonPresent"

    /** How long a step waits for the person to touch the sensor or the screen. */
    const val TOUCH_TIMEOUT_SECONDS = 60L

    /**
     * Status code for the announcements. The test runner reports test
     * progress with codes 1, 0 and negatives; 2 is outside that set, so the
     * console prints the stream text and result parsers ignore it.
     */
    private const val ANNOUNCEMENT_STATUS = 2

    /** Whether this run was started with `-e xkey.personPresent true`. */
    fun requested(): Boolean =
        InstrumentationRegistry.getArguments().getString(ARGUMENT) == "true"

    /** Skips the calling test unless the run opted in with [ARGUMENT]. */
    fun assumePersonPresent() {
        assumeTrue(
            "needs a person at the phone: run with -e $ARGUMENT true",
            requested()
        )
    }

    /** Skips the calling test unless a Class 3 (strong) biometric is enrolled. */
    fun assumeStrongBiometricEnrolled(context: Context) {
        val status = BiometricManager.from(context)
            .canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG)
        assumeTrue(
            "needs an enrolled Class 3 fingerprint (canAuthenticate=$status)",
            status == BiometricManager.BIOMETRIC_SUCCESS
        )
    }

    /**
     * Announces a step on logcat and on the instrumentation console.
     *
     * @return the announcement, for use as a prompt subtitle.
     */
    fun announce(step: Int, total: Int, action: String): String {
        val text = "Step $step of $total: $action"
        Log.i(TAG, text)
        InstrumentationRegistry.getInstrumentation().sendStatus(
            ANNOUNCEMENT_STATUS,
            Bundle().apply { putString(Instrumentation.REPORT_KEY_STREAMRESULT, "\n$text\n") }
        )
        return text
    }

    /** Logs a finding the report needs (for example which refusal a device took). */
    fun note(text: String) {
        Log.i(TAG, text)
        InstrumentationRegistry.getInstrumentation().sendStatus(
            ANNOUNCEMENT_STATUS,
            Bundle().apply { putString(Instrumentation.REPORT_KEY_STREAMRESULT, "$text\n") }
        )
    }

    /** Waits for [latch], failing with the step and the expected [touch] when it does not open. */
    fun awaitTouch(latch: CountDownLatch, step: Int, touch: String) {
        if (!latch.await(TOUCH_TIMEOUT_SECONDS, TimeUnit.SECONDS)) {
            fail("no $touch within $TOUCH_TIMEOUT_SECONDS s at step $step")
        }
    }

    /** Polls [done] until it holds, failing with the step and the expected [touch] when it does not. */
    fun awaitTouch(step: Int, touch: String, done: () -> Boolean) {
        val deadline = SystemClock.elapsedRealtime() + TimeUnit.SECONDS.toMillis(TOUCH_TIMEOUT_SECONDS)
        while (!done()) {
            if (SystemClock.elapsedRealtime() > deadline) {
                fail("no $touch within $TOUCH_TIMEOUT_SECONDS s at step $step")
            }
            SystemClock.sleep(250)
        }
    }
}
