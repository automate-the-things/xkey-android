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
            Regex("""if \(prompted\)[\s\S]*val made = use\(permit\)\s*releasedAfterPrompt\(keyId, made\)""").containsMatchIn(retry)
        )
        // Its bookkeeping runs inside that check, before the check decides.
        assertTrue(
            "the prompted run's usage record and audit entry run inside the check, before it decides",
            Regex("""releasedAfterPrompt\(keyId, made\) \{\s*(//[^\n]*\s*)*record\(made\)""").containsMatchIn(retry)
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
                runBlocking { releasedAfterPrompt("key", unlisted) { if (refused) throw Refusal() } }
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
            runBlocking { releasedAfterPrompt("key", result) { throw Refusal() } }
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

    /**
     * Nothing suspends between the check after a prompt and the release of
     * the result it passed: a sharing edit, a grant withdrawn or a delete that
     * commits in such a suspension would find the result already allowed.
     * Every suspending step of a use (its usage record, its audit entry) runs
     * before the check decides.
     *
     * A structural sweep, over the code with comments and strings blanked:
     * from the end of each [releasedAfterPrompt] call, it walks the code that
     * can run next, to the end of the function, and fails on each call of a
     * suspending function there. A private helper that returns such a result
     * (anything but a [Response]) is followed to each of its call sites, and
     * the walk goes on from the end of that call; that covers each caller of
     * useGeneralKeyWithAuthentication.
     *
     * A suspending function is one declared `suspend fun` anywhere in
     * app/src/main, a coroutine primitive ([COROUTINE_SUSPENDS]), or a
     * parameter or local of a `suspend` function type in the function walked.
     * [NEVER_SUSPENDS] lists the suspend functions that never reach a
     * suspension, with the reason; [EXPLAINED] the calls met that cannot
     * suspend before the release, by site, with the reason.
     *
     * The walk skips what cannot follow: the `else` or `catch` after a block
     * it leaves, the other branches of a `when`, and everything after a
     * `return` it meets outside any nested block; a `return@label` goes on
     * after that label's lambda. After a helper whose result is held and
     * tested (`val x = helper(...)`, then `if (x != null) { ... return ... }`)
     * it walks that block alone ([Code.resumeAfter]).
     */
    @Test
    fun `nothing suspends between the check after a prompt and the release of its result`() {
        val root = listOf(File("src/main/kotlin"), File("app/src/main/kotlin")).first { it.isDirectory }
        val files = root.walkTopDown().filter { it.extension == "kt" }
            .associate { it.relativeTo(root).invariantSeparatorsPath.substringAfter("com/automatethethings/xkey/") to it.readText() }
        val declared = files.values.flatMap { text ->
            GateScopeScanner(text, emptyList()).calls(SUSPEND_FUN).map { SUSPEND_FUN.find(text, it.offset)!!.groupValues[1] }
        }.toSet()
        val suspending = declared + COROUTINE_SUSPENDS - NEVER_SUSPENDS.keys
        assertTrue("the sweep finds the suspend functions", "logKeyUse" in suspending && "recordUsage" in suspending)

        val sites = mutableSetOf<String>()
        val found = mutableListOf<String>()
        val followed = mutableSetOf<String>()
        val pending = ArrayDeque<Pair<String, String>>()
        for ((name, text) in files) {
            val code = Code(text)
            val ordinals = mutableMapOf<String, Int>()
            for (gate in GateScopeScanner(text, listOf("releasedAfterPrompt")).gates) {
                val function = code.scanner.enclosingFunction(gate.offset) ?: continue
                val site = "$name:${function.name}#${ordinals.merge(function.name, 1, Int::plus)}"
                sites += site
                code.walk(code.after(gate.body.last), function, suspending)
                    .forEach { found += "$site: ${code.values[it]} (line ${code.lines[it] + 1})" }
                if (code.handsOut(function)) pending += name to function.name
            }
        }
        while (pending.isNotEmpty()) {
            val (name, helper) = pending.removeFirst()
            if (!followed.add("$name:$helper")) continue
            val code = Code(files.getValue(name))
            for (at in code.callsOf(helper)) {
                val function = code.scanner.enclosingFunction(code.offsets[at]) ?: continue
                val site = "$name:${function.name} after $helper"
                sites += site
                if (!code.isReturned(at)) {
                    code.walk(code.resumeAfter(at), function, suspending)
                        .forEach { found += "$site: ${code.values[it]} (line ${code.lines[it] + 1})" }
                }
                if (code.handsOut(function)) pending += name to function.name
            }
        }

        val expected = RESULT_TYPES.keys + GENERIC_CALLERS.getValue("useGeneralKeyWithAuthentication").keys
            .map { "${it.substringBefore('#')} after useGeneralKeyWithAuthentication" }
        assertEquals("the sweep misses a release of a checked result", emptySet<String>(), expected - sites)
        val unexplained = found.filterNot { line ->
            val site = line.substringBefore(": ")
            val call = line.substringAfter(": ").substringBefore(" (")
            EXPLAINED[site]?.containsKey(call) == true
        }
        assertEquals("a use suspends between the check after its prompt and its release", emptyList<String>(), unexplained)
    }

    /** A source as the sweep reads it: its tokens, in the code with comments and strings blanked. */
    private class Code(private val text: String) {
        val scanner = GateScopeScanner(text, emptyList())
        private val tokens = scanner.calls(TOKEN)
        val offsets = tokens.map { it.offset }
        val lines = tokens.map { it.line }
        val values = tokens.map { TOKEN.find(text, it.offset)!!.value }

        /** For each bracket token, the index of the one that matches it. */
        private val match = IntArray(values.size) { -1 }.also { match ->
            val open = ArrayDeque<Int>()
            values.forEachIndexed { i, v ->
                when (v) {
                    "{", "(" -> open.addLast(i)
                    "}", ")" -> open.removeLastOrNull()?.let { match[it] = i; match[i] = it }
                }
            }
        }

        /** The index of the first token after [offset]. */
        fun after(offset: Int): Int = offsets.indexOfFirst { it > offset }.let { if (it < 0) values.size else it }

        /** The call sites of [name], as the index of the name's token. */
        fun callsOf(name: String): List<Int> = values.indices.filter { i ->
            values[i] == name && isCall(i) && values.getOrNull(i - 1) != "fun"
        }

        /** The index just after the call whose name is at [at]: its arguments, then a trailing lambda on that line. */
        fun afterCall(at: Int): Int {
            var i = at + 1
            if (values.getOrNull(i) == "(") i = match[i] + 1
            if (values.getOrNull(i) == "{" && lines[i] == lines[i - 1]) i = match[i] + 1
            return i
        }

        /** Whether the call at [at] is what its function returns (`return call(...)`). */
        fun isReturned(at: Int): Boolean = values.getOrNull(at - 1) == "return"

        /**
         * Where the walk goes on after the call at [at]: just after it, or,
         * when its value is held (`val x = call(...)`) and the next statement
         * is `if (x != null) {` with a `return` directly in its block, into
         * that block alone. The code after such a block runs only when the
         * call released nothing (a null: not a software key, say), so no
         * checked result is held there.
         */
        fun resumeAfter(at: Int): Int {
            val next = afterCall(at)
            val held = values.getOrNull(at - 1) ?: return next
            if (values.getOrNull(at - 2) != "val" || between(at - 1, at) != "=") return next
            val guard = listOf("if", "(", held, "null", ")", "{")
            if ((guard.indices).any { values.getOrNull(next + it) != guard[it] }) return next
            if (between(next + 2, next + 3) != "!=") return next
            val open = next + 5
            var depth = 0
            for (i in open + 1 until match[open]) {
                when (values[i]) {
                    "{" -> depth++
                    "}" -> depth--
                    "return" -> if (depth == 0) return open + 1
                }
            }
            return next
        }

        /** The code between tokens [a] and [b], trimmed. */
        private fun between(a: Int, b: Int): String = text.substring(offsets[a] + values[a].length, offsets[b]).trim()

        /** Whether [function] is a private helper that returns a result to its callers rather than a response. */
        fun handsOut(function: GateScopeScanner.Function): Boolean {
            if (!function.isPrivate) return false
            val type = RETURN_TYPE.find(text.substring(function.offset, function.body.first).trimEnd())
                ?.groupValues?.get(1)?.trim()
            return type != null && type != "Response" && type != "Unit"
        }

        /** The suspending calls that can run from token [from] to the end of [function]. */
        fun walk(from: Int, function: GateScopeScanner.Function, suspending: Set<String>): List<Int> {
            val local = SUSPEND_LOCAL.findAll(text.substring(function.offset, function.body.last + 1))
                .map { it.groupValues[1] }.toSet()
            val calls = mutableListOf<Int>()
            val starts = ArrayDeque(listOf(from))
            val seen = mutableSetOf<Int>()
            while (starts.isNotEmpty()) {
                var i = starts.removeFirst()
                if (!seen.add(i)) continue
                var depth = 0
                while (i < values.size && offsets[i] <= function.body.last) {
                    val v = values[i]
                    when {
                        v == "{" -> depth++
                        v == "}" && --depth < 0 -> {
                            // Leaving a block: past the other branches of its `when`, or its else and catch.
                            depth = 0
                            val open = match[i]
                            i = if (open > 0 && values[open - 1] == "->") closeOf(i + 1) else skipAlternatives(i + 1)
                            continue
                        }
                        // A branch arrow of a `when` (a function type's arrow follows its `)`).
                        v == "->" && depth == 0 && values.getOrNull(i - 1) != ")" -> {
                            i = closeOf(i + 1)
                            continue
                        }
                        v == "return" && depth == 0 -> {
                            // The returned expression: the rest of its line,
                            // and each bracket opened there to its close.
                            val line = lines[i]
                            var open = 0
                            while (i < values.size && (lines[i] == line || open > 0)) {
                                when (values[i]) {
                                    "(", "{" -> open++
                                    ")", "}" -> if (--open < 0) break
                                }
                                if (isSuspendingCall(i, suspending, local)) calls += i
                                i++
                            }
                            break
                        }
                        v.startsWith("return@") -> {
                            val end = labelledEnd(i, v.removePrefix("return@"))
                            if (end != null) {
                                if (depth == 0) {
                                    i = end + 1
                                    continue
                                }
                                starts += end + 1
                            }
                        }
                        isSuspendingCall(i, suspending, local) -> calls += i
                    }
                    i++
                }
            }
            return calls.distinct().sorted()
        }

        private fun isSuspendingCall(i: Int, suspending: Set<String>, local: Set<String>): Boolean {
            val v = values[i]
            if (v !in suspending && v !in local) return false
            return isCall(i) && values.getOrNull(i - 1) != "fun"
        }

        private fun isCall(i: Int): Boolean {
            val next = values.getOrNull(i + 1) ?: return false
            return (next == "(" || next == "{") && text.substring(offsets[i] + values[i].length, offsets[i + 1]).isBlank()
        }

        /** The index of the `}` that closes the block holding token [from]. */
        private fun closeOf(from: Int): Int {
            var depth = 0
            var i = from
            while (i < values.size) {
                when (values[i]) {
                    "{" -> depth++
                    "}" -> if (depth-- == 0) return i
                }
                i++
            }
            return values.size
        }

        /** Past the `else` and `catch` branches that follow a block left at [from]; a `finally` runs, so it stays. */
        private fun skipAlternatives(from: Int): Int {
            var i = from
            while (i < values.size) {
                when (values[i]) {
                    "else" -> {
                        i++
                        if (values.getOrNull(i) == "if" && values.getOrNull(i + 1) == "(") i = match[i + 1] + 1
                        if (values.getOrNull(i) == "{") {
                            i = match[i] + 1
                        } else {
                            val line = lines[i - 1]
                            while (i < values.size && lines[i] == line) i++
                        }
                    }
                    "catch" -> {
                        if (values.getOrNull(i + 1) == "(") i = match[i + 1] + 1 else i++
                        if (values.getOrNull(i) == "{") i = match[i] + 1
                    }
                    else -> return i
                }
            }
            return i
        }

        /** The index of the `}` ending the innermost lambda around [at] that [label] names, or null. */
        private fun labelledEnd(at: Int, label: String): Int? {
            var depth = 0
            var i = at - 1
            while (i >= 0) {
                when (values[i]) {
                    "}" -> depth++
                    "{" -> if (depth > 0) depth-- else {
                        val before = i - 1
                        val owner = when {
                            before >= 0 && values[before] == ")" -> values.getOrNull(match[before] - 1)
                            before >= 0 -> values[before]
                            else -> null
                        }
                        if (owner == label) return match[i]
                    }
                }
                i--
            }
            return null
        }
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
            "crypto/BiometricHelper.kt:showAndWait" to PRIMITIVE,
            "crypto/KeystoreManager.kt:signWithPrompt" to PRIMITIVE,
            "storage/KeyPolicyStore.kt:withKeyUseInOneTurn" to
                "takes the prompt queue's turn for a use; shows no prompt, and its callers release the result",
            "ui/CryptoSigningActivity.kt:showBiometricPrompt" to PRIMITIVE,
            "ui/TransparentBiometricActivity.kt:showBiometricPrompt" to PRIMITIVE,
            "ui/UnsealActivity.kt:showCredentialPrompt" to
                "unwraps the app's own data key with the screen lock; no user key is used and nothing goes to a peer",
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

        /** The sweep's tokens: brackets, a when or lambda arrow, a labelled return, and each word. */
        val TOKEN = Regex("""\breturn@\w+|->|[{}()]|\b[A-Za-z_]\w*\b""")

        /** A suspend function's declaration; group 1 is its name. */
        val SUSPEND_FUN = Regex(
            """\bsuspend\s+(?:(?:inline|operator|infix)\s+)*fun\s+(?:<[^>]*>\s*)?(?:[\w.<>?, ]+\.)?`?(\w+)"""
        )

        /** A parameter or local of a suspend function type; group 1 is its name. */
        val SUSPEND_LOCAL = Regex("""\b(\w+)\s*:\s*suspend\b""")

        /** The declared return type at the end of a function's header; group 1 is the type. */
        val RETURN_TYPE = Regex("""\)\s*:\s*([^():{}=]+)$""")

        /** Coroutine library calls that suspend. */
        val COROUTINE_SUSPENDS = setOf(
            "withContext", "delay", "yield", "await", "awaitAll", "join", "joinAll", "withTimeout",
            "withTimeoutOrNull", "suspendCoroutine", "suspendCancellableCoroutine", "withLock",
            "receive", "send", "emit", "coroutineScope", "supervisorScope",
        )

        /** Each suspend function that never reaches a suspension, and why. */
        val NEVER_SUSPENDS: Map<String, String> = mapOf(
            "requestSessionId" to "reads the session id from the coroutine context it runs in; it calls nothing that suspends",
            "userVerifiedBy" to
                "reads requestSessionId and the session manager's biometric setting, neither of which suspends",
        )

        private const val DROPPED_UNPROMPTED =
            "the else branch drops the signature made with no prompt, prompts, and signs again; " +
                "that signature is released through signWithBiometric#4"

        /**
         * Each call the walk meets after a check that cannot suspend between
         * that check and the release of its result, by release site, and why:
         * it runs only once the checked result is dropped, or it is a call of
         * a function that is not suspending and shares a suspend function's name.
         */
        val EXPLAINED: Map<String, Map<String, String>> = mapOf(
            "protocol/Handler.kt:signWithBiometric#3" to mapOf(
                "authenticateWithoutCrypto" to DROPPED_UNPROMPTED,
                "withKeyUseInOneTurn" to DROPPED_UNPROMPTED,
                "sign" to DROPPED_UNPROMPTED,
                "releasedAfterPrompt" to DROPPED_UNPROMPTED,
                "requirePasskeyUse" to DROPPED_UNPROMPTED,
            ),
            "protocol/Handler.kt:handleCosignRequest#1" to mapOf(
                "put" to "JSONObject.put on the answer, not a suspend put; the signature is in that answer",
            ),
        )
    }
}
