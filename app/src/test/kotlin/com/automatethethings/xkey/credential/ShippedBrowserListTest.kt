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

package com.automatethethings.xkey.credential

import com.automatethethings.xkey.credential.handler.BrowserAllowlist
import com.automatethethings.xkey.testing.ReleaseMocks
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertSame
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.Description
import org.junit.runners.model.Statement

/**
 * The rule the device tests take to replace the shipped browser list, run by
 * hand around a statement that stands for a device test.
 */
class ShippedBrowserListTest {

    @get:Rule
    val releaseMocks = ReleaseMocks()

    private val shipped = BrowserAllowlist.PRIVILEGED_BROWSERS
    private val installed = BrowserAllowlist.allowlistJson(listOf("com.example.browser" to "AB".repeat(32)))

    @Test
    fun `the shipped list is back after a test that passed`() {
        var seen: String? = null

        underTheRule {
            ShippedBrowserList.install(installed)
            seen = BrowserAllowlist.PRIVILEGED_BROWSERS
        }

        assertNotEquals(shipped, installed)
        assertEquals("the installed list is in force inside the test", installed, seen)
        assertEquals(shipped, BrowserAllowlist.PRIVILEGED_BROWSERS)
    }

    @Test
    fun `the shipped list is back after a test that failed, and the failure comes out`() {
        val failure = AssertionError("the test's own failure")
        var seen: String? = null

        val thrown = assertThrows(AssertionError::class.java) {
            underTheRule {
                ShippedBrowserList.install(installed)
                seen = BrowserAllowlist.PRIVILEGED_BROWSERS
                throw failure
            }
        }

        assertSame(failure, thrown)
        assertEquals("the installed list is in force inside the test", installed, seen)
        assertEquals(shipped, BrowserAllowlist.PRIVILEGED_BROWSERS)
    }

    @Test
    fun `no list is installed without the rule`() {
        assertInstallIsRefused()
    }

    @Test
    fun `no list is installed once the rule has ended`() {
        underTheRule { ShippedBrowserList.install(installed) }

        assertInstallIsRefused()
    }

    private fun assertInstallIsRefused() {
        val refused = assertThrows(IllegalStateException::class.java) { ShippedBrowserList.install(installed) }

        assertTrue("got ${refused.message}", refused.message.orEmpty().contains("takes the rule ShippedBrowserList"))
        assertEquals(shipped, BrowserAllowlist.PRIVILEGED_BROWSERS)
    }

    /** Runs [test] as JUnit runs a test whose class takes the rule. */
    private fun underTheRule(test: () -> Unit) {
        val statement = object : Statement() {
            override fun evaluate() = test()
        }
        ShippedBrowserList().apply(statement, Description.EMPTY).evaluate()
    }
}
