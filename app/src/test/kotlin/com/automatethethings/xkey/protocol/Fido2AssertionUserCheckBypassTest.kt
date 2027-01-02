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

package com.automatethethings.xkey.protocol

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * Every `local.signFido2Assertion` takes its user check, builds its flags and
 * signs in one place, [RequestHandler]'s signRpcAssertion. A flags byte built,
 * a WebAuthn signature made or a prompt taken anywhere else, or a cached
 * session approval read in that path, is the bypass that let an assertion
 * claim user presence with no prompt, or skip the prompt its verification
 * needed.
 */
class Fido2AssertionUserCheckBypassTest {

    private val source: String by lazy {
        val main = listOf(File("src/main/kotlin"), File("app/src/main/kotlin")).first { it.isDirectory }
        stripComments(File(main, "com/automatethethings/xkey/protocol/Handler.kt").readText())
    }

    private val chokePoint: IntRange by lazy { bodyOf("private suspend fun signRpcAssertion(") }
    private val handler: IntRange by lazy { bodyOf("private suspend fun handleLocalSignFido2Assertion(") }

    @Test
    fun flagsAreBuiltOnlyInTheChokePoint() {
        assertOnlyInChokePoint("UserVerificationCompliance.flags(")
        val flags = text(chokePoint).substringAfter("UserVerificationCompliance.flags(").substringBefore(")")
        assertTrue("flags must come from the check's value: $flags", "check.present" in flags && "check.verified" in flags)
    }

    @Test
    fun verificationIsEnforcedOnlyInTheChokePoint() {
        assertOnlyInChokePoint("UserVerificationCompliance.enforce(")
    }

    @Test
    fun aWebAuthnAssertionIsSignedOnlyInTheChokePoint() {
        assertOnlyInChokePoint(".signWebAuthn(")
    }

    @Test
    fun theAssertionsPromptsAreTakenOnlyInTheChokePoint() {
        val body = text(chokePoint)
        assertTrue("the choke point takes no generic prompt", "requestAuthentication(" in body)
        assertTrue("the choke point takes no key-bound prompt", "requestCryptoSignatureOnTurn(" in body)
        for (call in listOf("requestAuthentication(", "requestCryptoSignatureOnTurn(", "authenticateWithoutCrypto(")) {
            assertTrue("the handler takes a prompt of its own: $call", call !in text(handler))
        }
    }

    @Test
    fun noCachedApprovalIsReadInTheAssertionPath() {
        for (region in listOf(handler, chokePoint)) {
            assertTrue(
                "a cached approval decides a prompt at line ${lineOf(region.first)}",
                "isBiometricRequired(" !in text(region)
            )
        }
    }

    @Test
    fun theHandlerSignsThroughTheChokePoint() {
        val body = text(handler)
        assertTrue("the handler does not call the choke point", "signRpcAssertion(" in body)
        assertTrue("the handler takes the counter itself", "passkeySignCounter.next(" !in body)
    }

    private fun assertOnlyInChokePoint(call: String, atLeast: Int = 1) {
        val at = Regex(Regex.escape(call)).findAll(source).map { it.range.first }.toList()
        val outside = at.filter { it !in chokePoint }
        assertEquals("$call outside signRpcAssertion at lines ${outside.map { lineOf(it) }}", emptyList<Int>(), outside)
        assertTrue("$call is gone from signRpcAssertion", at.size >= atLeast)
    }

    /** The function starting at [signature], to its closing brace at member indent. */
    private fun bodyOf(signature: String): IntRange {
        val start = source.indexOf(signature)
        assertTrue("$signature is gone", start >= 0)
        val end = source.indexOf("\n    }\n", start)
        assertTrue("$signature has no end", end > start)
        return start..end
    }

    private fun text(range: IntRange): String = source.substring(range.first, range.last)

    private fun lineOf(offset: Int): Int = source.substring(0, offset).count { it == '\n' } + 1

    private fun stripComments(text: String): String =
        text.replace(Regex("""/\*.*?\*/""", RegexOption.DOT_MATCHES_ALL)) { m -> m.value.filter { it == '\n' } }
            .replace(Regex("""//[^\n]*"""), "")
}
