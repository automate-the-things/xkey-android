// SPDX-License-Identifier: AGPL-3.0-only
package com.automatethethings.xkey.testing

import android.os.SystemClock
import android.util.Log
import com.automatethethings.xkey.lock.AppLock
import io.mockk.every
import io.mockk.mockkStatic

/**
 * Replaces the app lock with a fresh machine on a fixed clock and unlocks it.
 *
 * The app lock starts locked, and while locked a paired desktop's
 * stored-secret reads are refused; a test that is not about the lock runs
 * unlocked. A test about the lock locks it again with
 * `AppLock.machine.lock(...)`.
 *
 * On the plain JVM, where the android.jar stubs throw, the first touch of
 * [AppLock] reads [SystemClock] and each transition writes the audit log,
 * which logs through [Log]; whichever of the two still throws is stubbed
 * here, and one the test already stubs is left as it is. [releaseMocks]
 * ends the stubs.
 */
fun unlockAppLockForTest() {
    if (throws { SystemClock.elapsedRealtime() }) {
        mockkStatic(SystemClock::class)
        every { SystemClock.elapsedRealtime() } returns 0L
    }
    if (throws { Log.w("AppLockForTest", "probe") }) {
        mockkStatic(Log::class)
        every { Log.w(any(), any<String>()) } returns 0
    }
    AppLock.resetForTest { 0L }
    AppLock.machine.unlocked()
}

/** Whether [call] throws, as an android.jar stub does outside Robolectric. */
private fun throws(call: () -> Unit): Boolean = try {
    call()
    false
} catch (_: RuntimeException) {
    true
}
