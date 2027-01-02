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

package com.automatethethings.xkey.protocol

import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * No key path stores a generated key's row outside the one creation step
 * ([com.automatethethings.xkey.crypto.createKeyAndCommit]), and key creation
 * is recorded only by that step's audit, after the row is stored, never by
 * the Keystore generators it calls.
 */
class KeyCreationBypassTest {

    private val root = File("src/main/kotlin/com/automatethethings/xkey")

    /** The generator calls of the key paths: Keystore generators and the software key write. */
    private val generator = Regex(
        """\.(generateSymmetricKey|generateHMACKey|generateKeyForAlgorithm|generateRSAEncryptionKey)\(|softwareKeys\.put\("""
    )
    private val rowWrite = Regex("""\.insertKey\(|keyDao\.insert\(""")

    @Test
    fun `every key the key paths generate is made and stored inside the creation step`() {
        for (path in KEY_PATHS) {
            val source = File(root, path).readText()
            assertTrue("$path: no generator call found", generator.containsMatchIn(source))
            val found = findings(source)
            println("$path: ${found.size} findings $found")
            assertTrue("$path: $found", found.isEmpty())
        }
        // A row written by a helper is written only from a step's commit.
        val handler = File(root, "protocol/Handler.kt").readText()
        val helpers = Regex("""private suspend fun (commit\w+Key)\(""").findAll(handler).map { it.groupValues[1] }.toList()
        assertEquals(listOf("commitSymmetricKey", "commitAsymmetricKey"), helpers)
        for (helper in helpers) {
            val code = code(handler)
            val commits = commitRanges(code)
            val calls = Regex("""\b$helper\(""").findAll(code).filter { !code.startsWith("fun $helper(", it.range.first - 4) }.toList()
            assertTrue("$helper is not called", calls.isNotEmpty())
            for (call in calls) {
                assertTrue("$helper outside a commit at line ${line(handler, call.range.first)}", commits.any { call.range.first in it })
            }
            val body = handler.substring(handler.indexOf("fun $helper("))
            assertTrue("$helper does not store the row", body.indexOf(".insertKey(") in 0 until body.indexOf("\n    /**"))
        }
    }

    @Test
    fun `key creation is audited by the creation step after the row and never by a generator it calls`() {
        val manager = File(root, "crypto/KeystoreManager.kt").readText()
        for (name in GENERATORS) {
            val start = Regex("""\n    (suspend )?fun $name\(""").find(manager)?.range?.first
            assertTrue("KeystoreManager.$name not found", start != null)
            val end = manager.indexOf("\n    /**", start!! + 1).let { if (it < 0) manager.length else it }
            assertFalse("KeystoreManager.$name records key creation", "logKeyCreated(" in manager.substring(start, end))
        }

        val unit = File(root, "crypto/KeyCreationCommit.kt").readText()
        val commit = unit.indexOf("commit(generate())")
        val rethrow = unit.indexOf("throw e", commit)
        assertTrue("the step does not commit what it generates", commit >= 0)
        assertTrue("the audit is not after the commit and its rollback", unit.indexOf("audit(", rethrow) > rethrow)

        for (path in KEY_PATHS + "crypto/MlDsaKeyCommit.kt") {
            val source = File(root, path).readText()
            val steps = Regex("""createKeyAndCommit\(\n""").findAll(source).map { it.range.first }.toList()
            assertTrue("$path: no creation step", steps.isNotEmpty())
            for (step in steps) {
                val audit = source.indexOf("audit = ", step)
                val next = source.indexOf("createKeyAndCommit(", step + 1).let { if (it < 0) source.length else it }
                assertTrue("$path:${line(source, step)}: a step with no audit", audit in step until next)
                val recorded = source.substring(audit, (audit + 600).coerceAtMost(source.length))
                    .substringBefore("\n    )").substringBefore("\n        )")
                assertTrue(
                    "$path:${line(source, step)}: the audit does not record the key's creation",
                    Regex("""(logKeyCreated|auditKeyCreated)\(""").containsMatchIn(recorded)
                )
            }
        }
    }

    /**
     * The checker's negative fixtures, run through the same [findings]: a
     * generation after its creation call has closed, and a row write after
     * the commit lambda has closed, are both flagged, though each follows a
     * creation call and a commit block in its function.
     */
    @Test
    fun `the checker flags a generation or a row write outside the step's brackets`() {
        val generationAfter = """
            fun make() {
                createKeyAndCommit(
                    held,
                    generate = { keystore.generateSymmetricKey(id) },
                    commit = { keyDao.insert(row) },
                    audit = { logKeyCreated(id) }
                )
                keystore.generateHMACKey(other)
            }
        """.trimIndent()
        val writeAfterCommit = """
            fun make() {
                createKeyAndCommit(
                    held,
                    generate = { keystore.generateSymmetricKey(id) },
                    commit = { keyDao.insert(row) },
                    audit = { logKeyCreated(id) }
                )
                db.keyDao().insertKey(second)
            }
        """.trimIndent()
        val inside = """
            fun make() {
                val label = "} ) {"
                createKeyAndCommit(held, generate = { keystore.generateHMACKey(id) /* ) } */ }) { _ ->
                    commit = { keyDao.insert(row(label, '}')) }
                }
            }
        """.trimIndent()
        for ((name, fixture) in listOf("generation after the step" to generationAfter, "row write after the commit" to writeAfterCommit)) {
            val found = findings(fixture)
            println("fixture $name: $found")
            assertEquals("fixture $name: $found", 1, found.size)
        }
        assertEquals(listOf("generation at line 8 outside createKeyAndCommit"), findings(generationAfter))
        assertEquals(listOf("row write at line 8 after a generation, outside a step's commit"), findings(writeAfterCommit))
        val ok = findings(inside)
        println("fixture inside a trailing lambda: $ok")
        assertTrue("a generation and write inside the step's brackets: $ok", ok.isEmpty())
    }

    /**
     * The generations and row writes in [source] outside the creation step:
     * a generator call outside every `createKeyAndCommit(` call's brackets
     * (its arguments and a trailing lambda), and a row write that follows a
     * generation in its function outside every `commit = {` block's braces
     * within such a call. Ranges come from bracket matching over the code
     * with comments and literals blanked.
     */
    private fun findings(source: String): List<String> {
        val code = code(source)
        val creations = creationRanges(code)
        val commits = commitRanges(code).filter { commit -> creations.any { commit.first in it && commit.last in it } }
        val calls = generator.findAll(code).map { it.range.first }.toList()
        val found = mutableListOf<String>()
        for (call in calls) {
            if (creations.none { call in it }) found += "generation at line ${line(source, call)} outside createKeyAndCommit"
        }
        for (write in rowWrite.findAll(code).map { it.range.first }) {
            val function = Regex("""\bfun\s""").findAll(code.substring(0, write)).lastOrNull()?.range?.first ?: 0
            if (calls.none { it in function until write }) continue
            if (commits.none { write in it }) found += "row write at line ${line(source, write)} after a generation, outside a step's commit"
        }
        return found
    }

    /** Each `createKeyAndCommit(` call: from its name to its closing parenthesis, or a trailing lambda's closing brace. */
    private fun creationRanges(code: String): List<IntRange> =
        Regex("""\bcreateKeyAndCommit\(""").findAll(code).map { call ->
            val close = closing(code, call.range.last)
            var next = close + 1
            while (next < code.length && code[next].isWhitespace()) next++
            val end = if (next < code.length && code[next] == '{') closing(code, next) else close
            call.range.first..end
        }.toList()

    /** Each `commit = {` block: its braces. */
    private fun commitRanges(code: String): List<IntRange> =
        Regex("""\bcommit\s*=\s*\{""").findAll(code).map { it.range.first..closing(code, it.range.last) }.toList()

    /** The index of the bracket closing the one at [open] in [code] (with literals blanked). */
    private fun closing(code: String, open: Int): Int {
        var depth = 0
        for (i in open until code.length) {
            when (code[i]) {
                '(', '[', '{' -> depth++
                ')', ']', '}' -> if (--depth == 0) return i
            }
        }
        throw AssertionError("unbalanced bracket at line ${line(code, open)}")
    }

    /** [source] with comments and string and char literals blanked, newlines and offsets kept. */
    private fun code(source: String): String {
        val out = source.toCharArray()
        fun blank(from: Int, to: Int) { for (k in from until to.coerceAtMost(out.size)) if (out[k] != '\n') out[k] = ' ' }
        var i = 0
        while (i < source.length) {
            val end = when {
                source.startsWith("//", i) -> source.indexOf('\n', i).let { if (it < 0) source.length else it }
                source.startsWith("/*", i) -> source.indexOf("*/", i + 2).let { if (it < 0) source.length else it + 2 }
                source[i] == '"' -> stringEnd(source, i)
                source[i] == '\'' -> if (source.getOrNull(i + 1) == '\\') source.indexOf('\'', i + 3) + 1 else i + 3
                else -> -1
            }
            if (end < 0) i++ else { blank(i, end); i = end }
        }
        return String(out)
    }

    /** The index after the string literal opening at [start], templates and nested strings included. */
    private fun stringEnd(source: String, start: Int): Int {
        val raw = source.startsWith("\"\"\"", start)
        var i = start + if (raw) 3 else 1
        while (i < source.length) {
            when {
                raw && source.startsWith("\"\"\"", i) -> {
                    var end = i + 3
                    while (end < source.length && source[end] == '"') end++
                    return end
                }
                !raw && source[i] == '\\' -> i += 2
                !raw && source[i] == '"' -> return i + 1
                source.startsWith("\${", i) -> i = templateEnd(source, i + 2)
                else -> i++
            }
        }
        return source.length
    }

    /** The index after the `}` closing a string template whose code starts at [start]. */
    private fun templateEnd(source: String, start: Int): Int {
        var depth = 1
        var i = start
        while (i < source.length) {
            when (source[i]) {
                '"' -> { i = stringEnd(source, i); continue }
                '{' -> depth++
                '}' -> if (--depth == 0) return i + 1
            }
            i++
        }
        return source.length
    }

    private fun line(source: String, index: Int) = source.substring(0, index).count { it == '\n' } + 1

    private companion object {
        val KEY_PATHS = listOf(
            "protocol/Handler.kt",
            "ui/KeyManagementActivity.kt",
            "ui/CertificateSigningKey.kt"
        )
        val GENERATORS = listOf(
            "generateKeyForAlgorithm",
            "generateMlDsaKey",
            "generateSymmetricKey",
            "generateHMACKey",
            "generateRSAEncryptionKey"
        )
    }
}
