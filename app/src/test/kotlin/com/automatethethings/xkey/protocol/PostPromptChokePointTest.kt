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

import com.automatethethings.xkey.crypto.DecryptResult
import com.automatethethings.xkey.crypto.HmacResult
import com.automatethethings.xkey.testing.GateScopeScanner
import java.io.File
import kotlinx.coroutines.runBlocking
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
     * Every [releasedAfterPrompt] call in app/src/main is in [RESULT_TYPES]
     * with each type its result can have, and a refusal of each of those
     * types wipes every byte it holds. A new call, or a new caller of a
     * generic key-use helper ([GENERIC_CALLERS]), fails here until its type
     * is listed; a listed type with no wipe in [wipeOfRefusedResult] fails
     * the refusal below.
     */
    @Test
    fun `every result the check after a prompt refuses is wiped`() {
        val root = listOf(File("src/main/kotlin"), File("app/src/main/kotlin")).first { it.isDirectory }
        val declarationLine = Regex("""\bfun\b""")
        fun callsIn(file: File, call: Regex): List<String> {
            val text = file.readText()
            val scanner = GateScopeScanner(text, emptyList())
            val name = file.relativeTo(root).invariantSeparatorsPath.substringAfter("com/automatethethings/xkey/")
            val ordinals = mutableMapOf<String, Int>()
            return scanner.calls(call).filterNot { found ->
                declarationLine.containsMatchIn(text.substring(text.lastIndexOf('\n', found.offset) + 1, found.offset))
            }.map { found ->
                val function = scanner.enclosingFunction(found.offset)?.name ?: "<top level>"
                "$name:$function#${ordinals.merge(function, 1, Int::plus)}"
            }
        }

        val calls = root.walkTopDown().filter { it.extension == "kt" }
            .flatMap { callsIn(it, Regex("""\breleasedAfterPrompt\(""")) }.toList()
        assertTrue("the sweep finds the handler's calls", calls.count { it.startsWith("protocol/Handler.kt:") } >= 10)
        assertEquals(
            "a releasedAfterPrompt call is not listed with its result type, or a listed one is gone",
            RESULT_TYPES.keys.sorted(),
            calls.sorted()
        )
        val handler = File(root, "com/automatethethings/xkey/protocol/Handler.kt")
        for ((helper, callers) in GENERIC_CALLERS) {
            assertEquals(
                "a caller of $helper is not listed with the type it passes the check, or a listed one is gone",
                callers.keys.sorted(),
                callsIn(handler, Regex("""\b$helper\(""")).sorted()
            )
            val listed = RESULT_TYPES.getValue("protocol/Handler.kt:$helper#1")
            assertEquals(
                "a type a caller of $helper passes is not listed for its call of the check",
                emptySet<String>(),
                callers.values.toSet() - listed.toSet()
            )
        }

        val unwiped = RESULT_TYPES.flatMap { (site, types) ->
            types.mapNotNull { type -> leftUnwiped(type)?.let { "$site, $type: $it" } }
        }
        assertEquals("a result releasedAfterPrompt refuses is not wiped", emptyList<String>(), unwiped)
    }

    @Test
    fun `a result type with no wipe never passes the check after a prompt`() {
        val unlisted = Pair(1L, ByteArray(4) { 9 })
        for (refused in listOf(false, true)) {
            val failure = runCatching {
                runBlocking { releasedAfterPrompt(unlisted) { if (refused) throw Refusal() } }
            }.exceptionOrNull()
            assertTrue(
                "a result with no wipe passed the check (refused=$refused): $failure",
                failure is IllegalStateException
            )
        }
    }

    /** Refuses a sample of [type] through the check; why it was not wiped, or null. */
    private fun leftUnwiped(type: String): String? {
        val sample = SAMPLES[type] ?: return "no sample of this type in SAMPLES"
        val (result, bytes) = sample()
        val failure = runCatching {
            runBlocking { releasedAfterPrompt(result) { throw Refusal() } }
        }.exceptionOrNull()
        return when {
            failure !is Refusal -> "the refusal was not thrown: $failure"
            bytes.any { array -> array.any { it != 0.toByte() } } -> "bytes left unwiped"
            else -> null
        }
    }

    private class Refusal : Exception("refused after the prompt")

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

        /**
         * Each [releasedAfterPrompt] call, as file:function#n (its n-th call
         * in that function), with every type its result can have.
         */
        val RESULT_TYPES: Map<String, List<String>> = mapOf(
            "protocol/Handler.kt:signWithBiometric#1" to listOf("ByteArray"),
            "protocol/Handler.kt:signWithBiometric#2" to listOf("ByteArray"),
            "protocol/Handler.kt:signWithBiometric#3" to listOf("ByteArray"),
            "protocol/Handler.kt:signWithBiometric#4" to listOf("ByteArray"),
            "protocol/Handler.kt:handleLocalSign#1" to listOf("ByteArray"),
            "protocol/Handler.kt:handleLocalSign#2" to listOf("ByteArray"),
            "protocol/Handler.kt:signRpcAssertion#1" to listOf("SignedAssertion"),
            // Generic: each type a caller in GENERIC_CALLERS passes.
            "protocol/Handler.kt:useGeneralKeyWithAuthentication#1" to listOf("DecryptResult", "ByteArray", "HmacResult"),
            "protocol/Handler.kt:withUsableSoftwareKey#1" to listOf("ByteArray", "null"),
            "protocol/Handler.kt:handleCosignRequest#1" to listOf("ByteArray"),
            "ble/fido/AndroidFidoCredentialBackend.kt:signSelected#1" to listOf("ByteArray"),
        )

        /** Each caller of a generic key-use helper, with the type its use returns. */
        val GENERIC_CALLERS: Map<String, Map<String, String>> = mapOf(
            "useGeneralKeyWithAuthentication" to mapOf(
                "protocol/Handler.kt:handleLocalDecrypt#1" to "DecryptResult",
                "protocol/Handler.kt:handleLocalSymmetricEncrypt#1" to "ByteArray",
                "protocol/Handler.kt:handleLocalSymmetricDecrypt#1" to "ByteArray",
                "protocol/Handler.kt:handleLocalHMAC#1" to "HmacResult",
                "protocol/Handler.kt:handleLocalECDH#1" to "ByteArray",
            ),
            "withUsableSoftwareKey" to mapOf(
                "protocol/Handler.kt:handleLocalSymmetricEncrypt#1" to "ByteArray",
                "protocol/Handler.kt:handleLocalSymmetricDecrypt#1" to "ByteArray",
                "protocol/Handler.kt:handleLocalHMAC#1" to "ByteArray",
            ),
        )

        /** A result of each type, with secret bytes in every array it holds. */
        val SAMPLES: Map<String, () -> Pair<Any?, List<ByteArray>>> = mapOf(
            "ByteArray" to { ByteArray(8) { 1 }.let { it to listOf(it) } },
            "HmacResult" to { ByteArray(32) { 2 }.let { HmacResult(it, "HmacSHA256") to listOf(it) } },
            "DecryptResult" to {
                ByteArray(16) { 3 }.let { DecryptResult(it, "RSA/ECB/OAEPWithSHA-256AndMGF1Padding") to listOf(it) }
            },
            "SignedAssertion" to {
                val authenticatorData = ByteArray(37) { 4 }
                val signature = ByteArray(70) { 5 }
                SignedAssertion(7L, authenticatorData, signature) to listOf(authenticatorData, signature)
            },
            "null" to { null to emptyList() },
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
