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
package com.automatethethings.xkey

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * Every direct call of the unprompted approved signer
 * ([com.automatethethings.xkey.crypto.KeystoreManager.signApproved]) is
 * either the prompting signer's own inner call or a caller classed here with
 * the reason it needs no prompt of its own. A screen that signs for the user
 * signs through `signApprovedWithPrompt`, so a key that needs authentication
 * gets a prompt instead of failing or signing without the user present. A new
 * direct caller fails this test until it is classed; a classed caller that no
 * longer calls the signer fails it too.
 */
class ApprovedSignerCallersTest {

    @Test
    fun `every direct approved-signer caller is the prompting signer or classed`() {
        val found = directCalls(File(SOURCE_ROOT))
        assertTrue("the source tree was scanned", found.isNotEmpty())
        assertEquals(
            "direct signApproved( calls by file#function; prompt through signApprovedWithPrompt or class the caller here",
            CLASSED.keys.sorted(),
            found.sorted()
        )
    }

    @Test
    fun `a new direct caller is caught`() {
        val scratch = kotlin.io.path.createTempDirectory("approved-signer").toFile()
        try {
            File(scratch, "ui").mkdirs()
            File(scratch, "ui/Scratch.kt").writeText(
                """
                class Scratch {
                    // keystoreManager.signApproved(alias) in a comment is not a call
                    suspend fun signForUser() {
                        keystoreManager.signApproved(alias, der, data, algorithm)
                    }
                    suspend fun signApproved(alias: String) = Unit
                }
                """.trimIndent()
            )
            assertEquals(listOf("ui/Scratch.kt#signForUser"), directCalls(scratch))
        } finally {
            scratch.deleteRecursively()
        }
    }

    private companion object {
        const val SOURCE_ROOT = "src/main/kotlin/com/automatethethings/xkey"

        /** Every classed direct caller, by `file#enclosing function`, with its reason. */
        val CLASSED = mapOf(
            "crypto/KeystoreManager.kt#signApprovedWithPrompt" to
                "the prompting signer's own inner call, with its prompt-bound signer for a per-operation key",
            "crypto/KeystoreManager.kt#authenticateThenSign" to
                "the prompting signer's retry (signWithPrompt): signs right after its own prompt",
            "ble/fido/AndroidFidoCredentialBackend.kt#signSilently" to
                "FIDO assertion inside its own approval; a key that needs authentication goes to its re-authentication prompt",
            "media/MediaSigningService.kt#signContentHash" to
                "background auto-sign of a capture: no screen to prompt on; a key that needs authentication fails, audited",
            "protocol/Handler.kt#signWithBiometric" to
                "request handler: signs right after its own biometric prompt, in the fresh authentication window",
            "protocol/Handler.kt#handleLocalSign" to
                "request handler: presence from its approval flow; a per-operation key signs through its prompt-bound signer",
            "protocol/Handler.kt#sign" to
                "the request handler's approved-key snapshot, signing with the caller's prompt-bound signer"
        )

        private val CALL = Regex("""(?<!fun\s)\bsignApproved\(""")
        private val FUNCTION = Regex("""\bfun\s+(?:<[^>]*>\s*)?(?:[\w.]+\.)?(\w+)\s*\(""")
        /**
         * [source] with its comments and string literals blanked, so that only
         * code is matched (a MIME wildcard string never opens a comment).
         */
        fun codeOnly(source: String): String {
            val out = StringBuilder(source.length)
            var i = 0
            fun blank(until: Int) {
                for (j in i until until) out.append(if (source[j] == '\n') '\n' else ' ')
                i = until
            }
            while (i < source.length) {
                when {
                    source.startsWith("//", i) ->
                        blank(source.indexOf('\n', i).let { if (it < 0) source.length else it })
                    source.startsWith("/*", i) ->
                        blank(source.indexOf("*/", i + 2).let { if (it < 0) source.length else it + 2 })
                    source.startsWith("\"\"\"", i) ->
                        blank(source.indexOf("\"\"\"", i + 3).let { if (it < 0) source.length else it + 3 })
                    source[i] == '"' || source[i] == '\'' -> {
                        val quote = source[i]
                        var j = i + 1
                        while (j < source.length && source[j] != quote && source[j] != '\n') {
                            j += if (source[j] == '\\') 2 else 1
                        }
                        blank(minOf(j + 1, source.length))
                    }
                    else -> { out.append(source[i]); i++ }
                }
            }
            return out.toString()
        }

        /** `file#enclosing function` of each direct call under [root], one entry per call. */
        fun directCalls(root: File): List<String> =
            root.walkTopDown().filter { it.isFile && it.extension == "kt" }.flatMap { file ->
                val code = codeOnly(file.readText())
                val path = file.relativeTo(root).invariantSeparatorsPath
                CALL.findAll(code).map { call ->
                    val enclosing = FUNCTION.findAll(code.substring(0, call.range.first)).lastOrNull()
                    "$path#${enclosing?.groupValues?.get(1) ?: "<top level>"}"
                }.toList()
            }.toList()
    }
}
