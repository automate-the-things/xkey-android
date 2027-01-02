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
package com.automatethethings.xkey.protocol

import com.automatethethings.xkey.testing.GateScopeScanner
import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * A signature's `userVerified` comes from one evidence check,
 * `userVerifiedBy`: a prompt the request completed, or a window or approved
 * session the session manager holds. Fails when a result sets it any other
 * way, when an authentication is recorded with no prompt before it or around
 * `recordPrompt`, which decides whether it approves a session, or when a
 * signature made without a prompt stands without that check.
 */
class UserVerifiedEvidenceChokePointTest {

    private val source: String =
        listOf(File("src/main/kotlin"), File("app/src/main/kotlin")).first { it.isDirectory }
            .resolve("com/automatethethings/xkey/protocol/Handler.kt").readText()

    private val scanner = GateScopeScanner(source, emptyList())

    private val signingFunctions = setOf("handleSign", "signWithBiometric", "handleLocalSign")

    private val prompt =
        Regex("""\.(requestAuthentication|requestCryptoSignature(OnTurn)?|authenticateWithoutCrypto)\(""")

    private fun functionOf(offset: Int): String = scanner.enclosingFunction(offset)?.name ?: "<top>"

    private fun bodyOf(name: String): String {
        val function = scanner.functions.single { it.name == name }
        return source.substring(function.body.first, function.body.last + 1)
    }

    private fun lineAt(offset: Int): String {
        val start = source.lastIndexOf('\n', offset) + 1
        val end = source.indexOf('\n', offset).let { if (it < 0) source.length else it }
        return source.substring(start, end)
    }

    @Test
    fun everyUserVerifiedComesFromTheEvidenceCheck() {
        // The evidence check, the `false` a result starts from, or a value
        // passed on unchanged.
        val allowed = Regex("""^\s*(userVerifiedBy\(|false\b|userVerified\b(?!By))""")
        val assignment = Regex("""\buserVerified\s*=(?!=)""")
        // An RPC passkey assertion's flags come from the check its own prompt
        // gave in signRpcAssertion; a session window never sets them.
        val ownPromptCheck = Regex("""^\s*check\.verified\b""")
        val rpcAssertion = scanner.functions.single { it.name == "signRpcAssertion" }.body
        val other = scanner.calls(assignment)
            .filterNot { call ->
                val end = assignment.find(source, call.offset)!!.range.last + 1
                val value = source.substring(end, minOf(source.length, end + 80))
                allowed.containsMatchIn(value) ||
                    (call.offset in rpcAssertion && ownPromptCheck.containsMatchIn(value))
            }
            .map { "line ${it.line + 1}: ${lineAt(it.offset).trim()}" }
        assertEquals("userVerified set without the evidence check", emptyList<String>(), other)
    }

    @Test
    fun anAuthenticationIsRecordedOnlyAfterAPrompt() {
        val silent = Regex("""keystoreManager\.(sign|signWithoutBiometric|signApproved)\(""")
        val events = (scanner.calls(prompt).map { it.offset to true } + scanner.calls(silent).map { it.offset to false })
            .sortedBy { it.first }
        val records = scanner.calls(Regex("""(\brecordPrompt|\.recordAuthentication)\("""))
            .filter { functionOf(it.offset) in signingFunctions }
        assertTrue("no signing function records its prompt", records.isNotEmpty())
        val unprompted = records
            .filterNot { call ->
                // Recorded only on this request's own prompt: guarded by it,
                // or with a prompt, not a signature, the last step before it.
                "if (prompted)" in lineAt(call.offset) ||
                    events.lastOrNull { (offset, _) ->
                        offset < call.offset && functionOf(offset) == functionOf(call.offset)
                    }?.second == true
            }
            .map { "line ${it.line + 1}" }
        assertEquals("an authentication recorded with no prompt before it", emptyList<String>(), unprompted)
    }

    @Test
    fun aPromptIsRecordedOnlyThroughTheOneHelper() {
        val around = scanner.calls(Regex("""\b(recordAuthentication|recordVerification|approveSession)\("""))
            .filter { functionOf(it.offset) != "recordPrompt" }
            .map { "line ${it.line + 1}: ${lineAt(it.offset).trim()}" }
        assertEquals("a prompt recorded around recordPrompt", emptyList<String>(), around)
        assertTrue("recordPrompt takes the lock of updateSettings", "synchronized(settingsLock)" in bodyOf("recordPrompt"))
        assertTrue("updateSettings takes its lock", "synchronized(settingsLock)" in bodyOf("updateSettings"))
    }

    @Test
    fun whatAPromptMayApproveIsReadBeforeIt() {
        val recording = scanner.calls(Regex("""\brecordPrompt\("""))
            .map { functionOf(it.offset) }.filter { it != "recordPrompt" && it != "<top>" }.toSet()
        assertTrue("no function records a prompt", recording.isNotEmpty())
        val late = recording.filter { name ->
            val body = bodyOf(name)
            val read = body.indexOf("val session = sessionBeforePrompt()")
            read < 0 || (prompt.find(body)?.range?.first ?: -1) < read
        }
        assertEquals("a prompt shown before its session is read", emptyList<String>(), late)
    }

    @Test
    fun aSilentLegacySignatureStandsOnlyOnEvidence() {
        val body = bodyOf("signWithBiometric")
        val optimistic = body.indexOf("keystoreManager.signWithoutBiometric(")
        assertTrue("signWithBiometric tries a silent signature", optimistic >= 0)
        assertTrue(
            "the silent signature is not guarded by the evidence check",
            body.lastIndexOf("if (userVerifiedBy(promptCompleted = false)) try", optimistic) >= 0
        )
        // The activity path signs silently first; that signature stands only
        // after a prompt or on the evidence check.
        assertTrue(
            "the activity path keeps a silent signature without the evidence check",
            "if (prompted || userVerifiedBy(promptCompleted = false))" in body
        )
    }

    @Test
    fun theEvidenceCheckIsTheSessionManagersWindow() {
        val body = bodyOf("userVerifiedBy")
        listOf("promptCompleted", "UserVerificationPolicy.DISABLED", "isBiometricRequired(").forEach {
            assertTrue("userVerifiedBy no longer reads $it", it in body)
        }
    }
}
