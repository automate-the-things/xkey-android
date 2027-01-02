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
import io.mockk.every
import io.mockk.mockkObject
import io.mockk.unmockkObject
import org.junit.rules.ExternalResource

/**
 * Puts the shipped browser list back after every test, passed or failed, so
 * no later test in the process sees the one [install] set. It runs after the
 * class's own `@After` methods and releases nothing but the list. The device
 * tests take it as `CredentialRequestFixtures.ShippedBrowserList`; the unit
 * test ShippedBrowserListTest checks this same class.
 */
class ShippedBrowserList : ExternalResource() {
    override fun before() {
        isPutBack = true
    }

    override fun after() {
        isPutBack = false
        unmockkObject(BrowserAllowlist)
    }

    companion object {
        /** Whether a [ShippedBrowserList] is in force for the running test. */
        private var isPutBack = false

        /**
         * Puts [list] where the ceremonies read the shipped list. Only the
         * list changes; the check that reads it stays real. Without the rule
         * nothing would put the shipped list back, so this refuses.
         */
        fun install(list: String) {
            check(isPutBack) {
                "A test that replaces the shipped browser list takes the rule ShippedBrowserList"
            }
            mockkObject(BrowserAllowlist)
            every { BrowserAllowlist.PRIVILEGED_BROWSERS } returns list
        }
    }
}
