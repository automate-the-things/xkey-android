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

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * Every decrypt, encrypt and key agreement with a user's Keystore key runs
 * through the one retry that prompts for an expired time-window key and
 * refuses a key bound to each use (`useWithAuthentication`). A new caller
 * that runs the operation outside it, so silently failing an auth-bound
 * key again, fails here.
 */
class AuthBoundKeyUseChokePointTest {

    private val root = File("src/main/kotlin/com/automatethethings/xkey")
    private val operation = Regex("""\.(performECDH|rsaDecryptWithAlgorithm|rsaDecrypt|symmetricEncrypt|symmetricDecrypt)\(""")
    private val retry = Regex("""\b(useGeneralKeyWithAuthentication|useWithAuthentication)\(""")

    /** Calls that use no user key: the ephemeral key a file encryption makes and deletes. */
    private val exempt = mapOf("crypto/FileEncryptor.kt" to "performECDH(ephemeralKeyId,")

    @Test
    fun `every user-key operation outside the manager runs through the retry`() {
        val unguarded = mutableListOf<String>()
        val callers = sortedSetOf<String>()
        root.walk().filter { it.extension == "kt" && it.name != "KeystoreManager.kt" }.forEach { file ->
            val path = file.relativeTo(root).path
            val source = file.readText()
            for (call in operation.findAll(source)) {
                callers += path
                val line = source.substring(source.lastIndexOf('\n', call.range.first) + 1, source.indexOf('\n', call.range.first))
                if (exempt[path]?.let { line.contains(it) } == true) continue
                // The call is inside the retry's block: the nearest retry
                // call before it opens a block still open at the call.
                // Its arguments come first: a lambda among them (the use's
                // bookkeeping) opens and closes before the block.
                val start = retry.findAll(source.substring(0, call.range.first)).lastOrNull()?.range?.last
                    ?.let { closingParen(source, it) }
                if (start == null || !openAt(source, start, call.range.first)) unguarded += "$path: ${line.trim()}"
            }
        }
        assertEquals(sortedSetOf("crypto/FileEncryptor.kt", "protocol/Handler.kt"), callers)
        assertTrue("operations outside the retry: $unguarded", unguarded.isEmpty())
    }

    @Test
    fun `the handler's key-use helper is the shared retry`() {
        val handler = File(root, "protocol/Handler.kt").readText()
        val helper = handler.indexOf("private suspend fun <T> useGeneralKeyWithAuthentication(")
        assertTrue("the helper exists", helper >= 0)
        val body = handler.substring(helper, handler.indexOf("\n    }\n", helper))
        assertTrue("the helper runs the shared retry", body.contains("keystoreManager.useWithAuthentication("))
    }

    /** The index of the `)` closing the `(` at [open]. */
    private fun closingParen(source: String, open: Int): Int {
        var depth = 0
        for (i in open until source.length) {
            when (source[i]) {
                '(' -> depth++
                ')' -> if (--depth == 0) return i
            }
        }
        return source.length
    }

    /** True when a brace opened after [from] is still open at [at]. */
    private fun openAt(source: String, from: Int, at: Int): Boolean {
        var depth = 0
        var opened = false
        for (i in from until at) {
            when (source[i]) {
                '{' -> { depth++; opened = true }
                '}' -> depth--
            }
            if (opened && depth <= 0) return false
        }
        return opened && depth > 0
    }
}
