// SPDX-License-Identifier: AGPL-3.0-only
package com.automatethethings.xkey.testing

import org.junit.Assert.fail
import java.lang.ref.WeakReference

/** Asks for garbage collections until one has cleared a weak reference, 20 times at most. */
fun collectGarbage() {
    val collected = WeakReference(Any())
    repeat(20) {
        System.gc()
        if (collected.get() == null) return
        Thread.sleep(50)
    }
    fail("no garbage collection cleared a weak reference")
}
