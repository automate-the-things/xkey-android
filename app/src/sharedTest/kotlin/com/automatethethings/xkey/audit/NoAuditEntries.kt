// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Copyright (c) 2026 Jeremy Hahn
 * Copyright (c) 2026 Automate The Things, LLC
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

package com.automatethethings.xkey.audit

import java.util.concurrent.atomic.AtomicReference
import kotlin.coroutines.ContinuationInterceptor
import kotlin.coroutines.CoroutineContext
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.cancel
import org.junit.rules.ExternalResource

/**
 * Keeps what the test itself does out of the audit log of the app.
 *
 * A settings repository writes an audit entry with each change, also when its
 * store belongs to the test. That entry would go into the log the app keeps for
 * the person who uses it, and it names no value only this run has, so it could not
 * be told from a change that person made. With this rule it is never written: the
 * log starts a coroutine for each entry, on the thread of the caller, and one that
 * is started on the thread of the test ends before it writes. Entries from every
 * other thread are written as always.
 *
 * It fits a test that calls a repository from its own thread, as in `runBlocking`.
 */
class NoAuditEntries(
    private val logScope: AtomicReference<CoroutineScope?> = scopeOfTheLog()
) : ExternalResource() {

    private var original: CoroutineScope? = null
    private var silent: CoroutineScope? = null

    override fun before() {
        // A log that was not started drops every entry by itself.
        val scope = logScope.get() ?: return
        val dispatcher = scope.coroutineContext[ContinuationInterceptor] as CoroutineDispatcher
        original = scope
        silent = CoroutineScope(scope.coroutineContext + NothingFrom(Thread.currentThread(), dispatcher))
        logScope.set(silent)
    }

    override fun after() {
        silent?.let { logScope.compareAndSet(it, original) }
    }

    /** [real], but a coroutine that [test] starts is cancelled before its first line. */
    private class NothingFrom(private val test: Thread, private val real: CoroutineDispatcher) : CoroutineDispatcher() {
        override fun dispatch(context: CoroutineContext, block: Runnable) {
            if (Thread.currentThread() === test) context.cancel()
            real.dispatch(context, block)
        }
    }

    private companion object {
        fun scopeOfTheLog(): AtomicReference<CoroutineScope?> =
            AuditLogger::class.java.getDeclaredField("scopeRef").apply { isAccessible = true }
                .get(AuditLogger) as AtomicReference<CoroutineScope?>
    }
}
