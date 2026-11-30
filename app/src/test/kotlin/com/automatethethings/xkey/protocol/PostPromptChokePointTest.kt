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
package com.automatethethings.xkey.protocol

import com.automatethethings.xkey.testing.GateScopeScanner
import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Every key use that follows a prompt releases its result through the one
 * check after the prompt, [releasedAfterPrompt].
 *
 * The sweep finds each function in app/src/main that shows the owner a
 * prompt: a call of the prompt launcher, of BiometricHelper or a
 * BiometricPrompt, of the co-sign approvals, or of a function that wraps
 * one of them ([PROMPTS]). Each such function is either in [ROUTED], with
 * the number of [releasedAfterPrompt] calls it makes, or in [EXEMPT], with
 * the reason it needs none. A new prompting function in neither list, a
 * listed one that no longer prompts, and a routed one that lost a
 * [releasedAfterPrompt] call each fail this test.
 */
class PostPromptChokePointTest {

    @Test
    fun `every key use after a prompt is released through releasedAfterPrompt`() {
        val root = listOf(File("src/main/kotlin"), File("app/src/main/kotlin")).first { it.isDirectory }
        val found = mutableMapOf<String, Int>()
        val declarationLine = Regex("""\bfun\b""")
        root.walkTopDown().filter { it.extension == "kt" }.forEach { file ->
            val text = file.readText()
            val scanner = GateScopeScanner(text, emptyList())
            val name = file.relativeTo(root).invariantSeparatorsPath.substringAfter("com/automatethethings/xkey/")
            val released = scanner.calls(Regex("""\breleasedAfterPrompt\("""))
            for (call in scanner.calls(PROMPTS)) {
                val lineStart = text.lastIndexOf('\n', call.offset) + 1
                if (declarationLine.containsMatchIn(text.substring(lineStart, call.offset))) continue
                val function = scanner.enclosingFunction(call.offset)
                val site = "$name:${function?.name ?: "<top level>"}"
                found[site] = function?.let { f -> released.count { it.offset in f.body } } ?: 0
            }
        }
        assertTrue("the sweep finds the handler's prompts", found.keys.count { it.startsWith("protocol/Handler.kt:") } >= 10)

        // Each unlisted function with the releasedAfterPrompt calls it makes.
        val unlisted = (found.keys - ROUTED.keys - EXEMPT.keys).associateWith { found[it] }
        assertEquals("a function shows a prompt and is neither routed nor exempt", emptyMap<String, Int?>(), unlisted)
        val stale = (ROUTED.keys + EXEMPT.keys) - found.keys
        assertEquals("a listed function shows no prompt any more", emptySet<String>(), stale)
        val unrouted = ROUTED.filter { (site, expected) -> found[site] != expected }
            .map { (site, expected) -> "$site: ${found[site]} releasedAfterPrompt calls, expected $expected" }
        assertEquals("a key use after a prompt bypasses releasedAfterPrompt", emptyList<String>(), unrouted)
    }

    @Test
    fun `the retry of a general key use releases its prompted result through the check`() {
        val root = listOf(File("src/main/kotlin"), File("app/src/main/kotlin")).first { it.isDirectory }
        val handler = File(root, "com/automatethethings/xkey/protocol/Handler.kt").readText()
        val retry = handler.substringAfter("fun <T> useGeneralKeyWithAuthentication(").substringBefore("\n    }\n")
        assertTrue(
            "the prompted run's result passes releasedAfterPrompt",
            Regex("""if \(prompted\)[\s\S]*releasedAfterPrompt\(use\(permit\)\)""").containsMatchIn(retry)
        )
    }

    /**
     * A key-use callback hands its output back to the helper that runs it;
     * it never returns out of its handler. Such a return (an unlabelled
     * `return` in an inline callback) leaves past the helper's check after
     * the prompt, and releases the output unchecked. withUsableSoftwareKey
     * takes its callback crossinline, so the compiler refuses one there, and
     * no callback of a key-use helper in the handler holds one.
     */
    @Test
    fun `no key-use callback returns out of its handler past the check after the prompt`() {
        val root = listOf(File("src/main/kotlin"), File("app/src/main/kotlin")).first { it.isDirectory }
        val handler = File(root, "com/automatethethings/xkey/protocol/Handler.kt").readText()

        val declaration = handler.substringAfter("fun <T> withUsableSoftwareKey(").substringBefore("{")
        val notCrossinline = listOf("protocol/Handler.kt: withUsableSoftwareKey's callback is not crossinline")
            .filterNot { Regex("""\bcrossinline\s+use\s*:""").containsMatchIn(declaration) }

        val scanner = GateScopeScanner(handler, KEY_USE_CALLBACKS)
        assertTrue(
            "the sweep finds the software key uses",
            scanner.gates.count { it.name == "withUsableSoftwareKey" } >= 3
        )
        val escapes = scanner.calls(Regex("""\breturn\b(?!@)""")).filter { ret ->
            // A return in a function declared inside the callback returns from that function.
            val function = scanner.enclosingFunction(ret.offset)
            scanner.gatesAround(ret.offset).any { gate -> function == null || function.offset < gate.body.first }
        }.map { "protocol/Handler.kt:${it.line + 1} in ${scanner.enclosingFunction(it.offset)?.name}" }
        assertEquals(
            "a key-use callback returns out of its handler past the check after the prompt",
            emptyList<String>(),
            notCrossinline + escapes
        )
    }

    private companion object {
        /** Each helper that runs a key-use callback; its callback returns its output to it. */
        val KEY_USE_CALLBACKS = listOf("withUsableSoftwareKey", "withUsableGeneralKey", "withUsableKey")

        /** A prompt, or a call of a function that shows one for its caller. */
        val PROMPTS = Regex(
            """\brequestAuthentication\(|\brequestCryptoSignature(OnTurn)?\(|\binOneTurn\(|\bapprovals\.(sign|approve)\(""" +
                """|\bauthenticateKeyUse\(|\buseWithAuthentication\(|\bBiometricPrompt\(|\.authenticate\(""" +
                """|\bkeystoreManager\.sign\(|\bcheckSoftwareKeyUser\("""
        )

        /** Each function whose key use follows a prompt, with its [releasedAfterPrompt] calls. */
        val ROUTED: Map<String, Int> = mapOf(
            "protocol/Handler.kt:signWithBiometric" to 4,
            "protocol/Handler.kt:handleLocalSign" to 2,
            "protocol/Handler.kt:signRpcAssertion" to 1,
            "protocol/Handler.kt:useGeneralKeyWithAuthentication" to 1,
            "protocol/Handler.kt:withUsableSoftwareKey" to 1,
            "protocol/Handler.kt:handleCosignRequest" to 1,
        )

        private const val WRAPPER = "shows the prompt for a caller listed here; the key use is the caller's"
        private const val PRIMITIVE = "the prompt mechanism itself; it returns to a caller listed here"

        /** Each function that shows a prompt and releases no key use after it, and why. */
        val EXEMPT: Map<String, String> = mapOf(
            "protocol/Handler.kt:authenticateKeyUse" to WRAPPER,
            "protocol/Handler.kt:checkSoftwareKeyUser" to WRAPPER,
            "protocol/Handler.kt:approveRegistration" to "approves making a new key; no existing key is used",
            "protocol/Handler.kt:approveLocalKeyGeneration" to "approves making a new key; no existing key is used",
            "protocol/Handler.kt:handleLocalSetKeyPolicy" to
                "approves a policy edit, which the store commits against the policy it started from; no key output",
            "protocol/Handler.kt:requireUserPresenceForAttestation" to
                "approves an attestation of the device; no user key is used",
            "protocol/Handler.kt:promptWithUserVerificationKey" to
                "signs with the device's user-verification key, which no sharing policy or key delete governs",
            "protocol/CosignApprovalPrompts.kt:approve" to PRIMITIVE,
            "protocol/CosignApprovalPrompts.kt:sign" to PRIMITIVE,
            "crypto/BiometricHelper.kt:prompt" to PRIMITIVE,
            "crypto/KeystoreManager.kt:signWithPrompt" to PRIMITIVE,
            "storage/KeyPolicyStore.kt:withKeyUseInOneTurn" to
                "takes the prompt queue's turn for a use; shows no prompt, and its callers release the result",
            "ui/CryptoSigningActivity.kt:showBiometricPrompt" to PRIMITIVE,
            "ui/TransparentBiometricActivity.kt:showBiometricPrompt" to PRIMITIVE,
            "credential/ui/CredentialSelectorActivity.kt:attemptUserVerification" to PRIMITIVE,
            "ble/fido/FidoGattServer.kt:verify" to PRIMITIVE,
            "ble/fido/FidoGattServer.kt:signWithKey" to PRIMITIVE,
            "ble/fido/AndroidFidoCredentialBackend.kt:signSilently" to
                "its signature returns through signSelected, which releases it through releasedAfterPrompt",
            "credential/handler/GetCredentialHandler.kt:handleGetCredential" to
                "an assertion for an app on this phone, no peer to share with; it signs after the prompt " +
                "inside the key's use gate, which refuses a deleted key",
            "crypto/FileEncryptor.kt:decryptWithKey" to
                "the owner's own file decryption on this phone, no peer to share with; it agrees after " +
                "the prompt inside the key's use gate, refusing a deleted or replaced key",
        )
    }
}
