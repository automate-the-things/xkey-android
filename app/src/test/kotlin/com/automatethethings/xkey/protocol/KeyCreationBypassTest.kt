/*
 * Copyright (c) 2026 Jeremy Hahn
 * Copyright (c) 2026 Automate The Things, LLC
 *
 * This file is part of xkey-android.
 *
 * xkey-android is dual-licensed:
 *
 * 1. GNU Affero General Public License v3.0 (AGPL-3.0)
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
            val calls = generator.findAll(source).map { it.range.first }.toList()
            assertTrue("$path: no generator call found", calls.isNotEmpty())
            for (call in calls) {
                val function = source.lastIndexOf(" fun ", call)
                assertTrue(
                    "$path:${line(source, call)}: a generation outside createKeyAndCommit",
                    source.lastIndexOf("createKeyAndCommit(", call) > function
                )
            }
            for (write in rowWrite.findAll(source).map { it.range.first }) {
                val function = source.lastIndexOf(" fun ", write)
                if (calls.none { it in function until write }) continue
                assertTrue(
                    "$path:${line(source, write)}: a row write after a generation is not the step's commit",
                    source.lastIndexOf("commit = {", write) > function &&
                        source.lastIndexOf("createKeyAndCommit(", write) > function
                )
            }
        }
        // A row written by a helper is written only from a step's commit.
        val handler = File(root, "protocol/Handler.kt").readText()
        val helpers = Regex("""private suspend fun (commit\w+Key)\(""").findAll(handler).map { it.groupValues[1] }.toList()
        assertEquals(listOf("commitSymmetricKey", "commitAsymmetricKey"), helpers)
        for (helper in helpers) {
            val uses = handler.lines().filter { "$helper(" in it && "fun $helper(" !in it }
            assertTrue("$helper is not used", uses.isNotEmpty())
            uses.forEach { assertTrue("$helper outside a commit: $it", "commit = {" in it) }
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

    private fun line(source: String, index: Int) = source.substring(0, index).count { it == '\n' } + 1

    private companion object {
        val KEY_PATHS = listOf(
            "protocol/Handler.kt",
            "ui/KeyManagementActivity.kt",
            "ui/CertificateManagementActivity.kt"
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
