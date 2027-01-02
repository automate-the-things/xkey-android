// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Copyright (c) 2025 Jeremy Hahn
 * Copyright (c) 2025 Automate The Things, LLC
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
package com.automatethethings.xkey.ui

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * Signing a file from the file screen is a user's own act on a screen that
 * can show a prompt, so a key that needs authentication gets one: the screen
 * signs through the prompting signer, on one turn of the prompt queue, never
 * through the silent signer that only fails such a key.
 */
class FileSignPromptTest {

    private val activity = File("src/main/kotlin/com/automatethethings/xkey/ui/FileOperationActivity.kt")

    private fun performSign(): String {
        val source = activity.readText()
        val start = source.indexOf("private fun performSign()")
        assertTrue("performSign exists", start >= 0)
        return source.substring(start, source.indexOf("\n    }\n", start))
    }

    @Test
    fun `file signing signs through the prompting signer`() {
        val body = performSign()
        assertTrue("signs with signApprovedWithPrompt", body.contains("signApprovedWithPrompt("))
        assertFalse("never the silent signer", body.contains("signWithAlgorithm("))
    }

    @Test
    fun `file signing holds its key use on one prompt turn`() {
        val body = performSign()
        assertTrue("the use and its prompt share one turn", body.contains("withKeyUseInOneTurn("))
    }
}
