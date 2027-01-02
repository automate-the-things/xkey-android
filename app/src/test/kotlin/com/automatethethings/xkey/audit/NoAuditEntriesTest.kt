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

import java.util.Collections
import java.util.concurrent.atomic.AtomicReference
import kotlin.concurrent.thread
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.job
import kotlinx.coroutines.joinAll
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Test
import org.junit.runner.Description
import org.junit.runners.model.Statement

/** [NoAuditEntries] over a log of the same shape as the app's. */
class NoAuditEntriesTest {

    private val written: MutableList<String> = Collections.synchronizedList(mutableListOf())
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val log = AtomicReference<CoroutineScope?>(scope)

    private fun write(entry: String) {
        log.get()!!.launch { written += entry }
    }

    private fun under(rule: NoAuditEntries, test: () -> Unit) {
        rule.apply(object : Statement() { override fun evaluate() = test() }, Description.EMPTY).evaluate()
    }

    private fun entries(): List<String> {
        runBlocking { scope.coroutineContext.job.children.toList().joinAll() }
        return written.toList()
    }

    @Test
    fun `an entry of the test is not written and one of another thread is`() {
        under(NoAuditEntries(log)) {
            write("test")
            thread { write("app") }.join()
        }

        assertEquals(listOf("app"), entries())
    }

    @Test
    fun `the log is as before once the test is over, also after a failure`() {
        runCatching { under(NoAuditEntries(log)) { error("the test fails") } }

        write("later")

        assertSame(scope, log.get())
        assertEquals(listOf("later"), entries())
    }

    @Test
    fun `a log that was not started stays so`() {
        val none = AtomicReference<CoroutineScope?>(null)

        under(NoAuditEntries(none)) { assertNull(none.get()) }

        assertNull(none.get())
    }

    @Test
    fun `the log of the app has the field the rule looks for`() {
        under(NoAuditEntries()) { }
    }
}
