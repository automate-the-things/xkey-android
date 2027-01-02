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
 * A reply names or counts stored credentials only through one source, so a
 * count always agrees with its list and reveals no passkey the peer may not
 * use. getInfo counts and legacy listKeys names `credentialsUsableBy`;
 * local.getCapabilities counts and local.listKeys names `keyRowsUsableBy`.
 * Fails when a member of the handler reads the Keystore's credential list
 * anywhere but its choke point, or when one of those replies stops taking it.
 */
class CredentialCountChokePointTest {

    private val source: String =
        listOf(File("src/main/kotlin"), File("app/src/main/kotlin")).first { it.isDirectory }
            .resolve("com/automatethethings/xkey/protocol/Handler.kt").readText()

    private val scanner = GateScopeScanner(source, emptyList())

    private fun functionOf(offset: Int): String = scanner.enclosingFunction(offset)?.name ?: "<top>"

    private fun bodyOf(name: String): String {
        val function = scanner.functions.single { it.name == name }
        return source.substring(function.body.first, function.body.last + 1)
    }

    @Test
    fun onlyTheChokePointReadsTheKeystoreCredentialList() {
        val readers = scanner.calls(Regex("""keystoreManager\.listCredentials\(""")).map { functionOf(it.offset) }
        assertTrue("the choke point reads the credential list", readers.isNotEmpty())
        assertEquals(
            "a member reads the credential list without the passkey decision; take credentialsUsableBy",
            setOf("credentialsUsableBy"),
            readers.toSet()
        )
    }

    @Test
    fun theChokePointsTakeThePasskeyDecision() {
        assertTrue("passkeyUsableBy(" in bodyOf("credentialsUsableBy"))
        assertTrue("passkeyUsableBy(" in bodyOf("keyRowsUsableBy"))
    }

    @Test
    fun eachCountAndItsListTakeTheSameChokePoint() {
        mapOf(
            "handleGetInfo" to "credentialsUsableBy(",
            "handleListKeys" to "credentialsUsableBy(",
            "handleLocalGetCapabilities" to "keyRowsUsableBy(",
            "handleLocalListKeys" to "keyRowsUsableBy("
        ).forEach { (reply, chokePoint) ->
            assertTrue("$reply must take its set from $chokePoint", chokePoint in bodyOf(reply))
        }
    }
}
