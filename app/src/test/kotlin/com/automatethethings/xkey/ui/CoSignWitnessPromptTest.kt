/*
 * Copyright (c) 2025 Jeremy Hahn
 * Copyright (c) 2025 Automate The Things, LLC
 *
 * This file is part of xKey.
 *
 * xKey is dual-licensed:
 *
 * 1. GNU Affero General Public License v3.0 (AGPL-3.0)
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
 * Signing as a co-sign witness is the user's own act on a screen that can
 * show a prompt, so a key that needs authentication gets one: the witness
 * signs through the prompting signer ([signWitnessHash]), on one turn of the
 * prompt queue, never through the silent approved signer that only fails
 * such a key.
 */
class CoSignWitnessPromptTest {

    private val source = File("src/main/kotlin/com/automatethethings/xkey/ui/CoSignActivity.kt").readText()

    private fun body(signature: String, end: String): String {
        val start = source.indexOf(signature)
        assertTrue("$signature exists", start >= 0)
        val stop = source.indexOf(end, start)
        return if (stop < 0) source.substring(start) else source.substring(start, stop)
    }

    private fun signAsWitness() = body("private fun signAsWitness(", "\n    }\n")

    private fun signWitnessHash() = body("internal suspend fun signWitnessHash(", "\n}\n")

    @Test
    fun `the witness never signs through the silent approved signer`() {
        val witness = signAsWitness()
        assertFalse("signAsWitness calls no unprompted signApproved", Regex("""\bsignApproved\(""").containsMatchIn(witness))
        assertFalse("signAsWitness calls no silent signWithAlgorithm", witness.contains("signWithAlgorithm("))
    }

    @Test
    fun `the witness signs through the prompting signer on one prompt turn`() {
        assertTrue("signAsWitness signs with signWitnessHash", signAsWitness().contains("signWitnessHash("))
        val signer = signWitnessHash()
        assertTrue("signWitnessHash signs with signApprovedWithPrompt", signer.contains("signApprovedWithPrompt("))
        assertTrue("the use and its prompt share one turn", signer.contains("withKeyUseInOneTurn("))
        assertFalse("signWitnessHash calls no unprompted signApproved", Regex("""\bsignApproved\(""").containsMatchIn(signer))
    }
}
