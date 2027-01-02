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
 * The legacy methods use or name a passkey only through the one decision on
 * its sharing policy (`passkeyUsableBy`, with `requirePasskeyUse` refusing on
 * it). Fails when a signature in legacy sign is made in a key-use block that
 * does not recheck it, when legacy sign reaches a prompt before it, or when a
 * method lists keys without it.
 */
class LegacyPasskeyGateChokePointTest {

    private val source: String =
        listOf(File("src/main/kotlin"), File("app/src/main/kotlin")).first { it.isDirectory }
            .resolve("com/automatethethings/xkey/protocol/Handler.kt").readText()

    private val scanner = GateScopeScanner(
        source,
        listOf("withUsableKey", "withKeyUseOnTurn", "withKeyUseInOneTurn")
    )

    private val signature = Regex(
        """keystoreManager\.(sign|signWithoutBiometric|signApproved)\(|\.requestCryptoSignature(OnTurn)?\("""
    )

    private val listing = Regex(
        """keystoreManager\.listCredentials\(|keyDao\.(getAll|getByType|getBySource|getFido2ByRpId)\("""
    )

    private fun functionOf(offset: Int): String = scanner.enclosingFunction(offset)?.name ?: "<top>"

    private fun bodyOf(name: String): String {
        val function = scanner.functions.single { it.name == name }
        return source.substring(function.body.first, function.body.last + 1)
    }

    @Test
    fun everyLegacySignatureIsMadeInAKeyUseBlockThatRechecksThePasskey() {
        val legacy = setOf("handleSign", "signWithBiometric")
        val unchecked = scanner.calls(signature)
            .filter { functionOf(it.offset) in legacy }
            .filterNot { call ->
                scanner.gatesAround(call.offset).any { gate ->
                    "requirePasskeyUse(" in source.substring(gate.body.first, gate.body.last + 1)
                }
            }
            .map { "line ${it.line + 1}" }
        assertEquals("a legacy signature outside a rechecking key-use block", emptyList<String>(), unchecked)
    }

    // The key uses of local.sign, where a passkey is refused outright.
    private val signerUses = GateScopeScanner(source, listOf("withSignerKeyUse"))

    // local.sign also signs through the approved key it selected.
    private val localSignature = Regex(
        """keystoreManager\.(signApproved|signApprovedMlDsa)\(|\bsigningKey\.(sign|signMlDsa)\("""
    )

    /**
     * Whether [call] signs in a key use that refuses every passkey, or is a
     * key-bound prompt whose signed data, made once its use is reserved,
     * refuses one.
     */
    private fun refusesPasskeyInKeyUse(call: GateScopeScanner.Call): Boolean =
        call.arguments.any { "refusePasskeySigning(" in it } ||
            signerUses.gatesAround(call.offset).any { gate ->
                "refusePasskeySigning(" in source.substring(gate.body.first, gate.body.last + 1)
            }

    @Test
    fun onlyTheKnownFunctionsSign() {
        // The verification key signs no user key; signRpcAssertion signs an
        // RPC passkey assertion, rechecking the passkey's sharing
        // (canShareKeyWithPeer) inside its key-use block. A signature made in
        // a key use that refuses every passkey (local.sign) needs no entry.
        assertEquals(
            "a new signing path must take the passkey decision or be named here with its reason",
            setOf("handleSign", "signWithBiometric", "promptWithUserVerificationKey", "signRpcAssertion"),
            scanner.calls(signature)
                .filterNot { refusesPasskeyInKeyUse(it) }
                .map { functionOf(it.offset) }.toSet()
        )
    }

    @Test
    fun everyLocalSignSignatureRefusesAPasskeyInItsKeyUse() {
        val signatures = scanner.calls(localSignature).filter { functionOf(it.offset) == "handleLocalSign" }
        assertTrue("local.sign makes its signatures", signatures.isNotEmpty())
        val unchecked = signatures.filterNot { refusesPasskeyInKeyUse(it) }.map { "line ${it.line + 1}" }
        assertEquals("a local.sign signature outside a key use that refuses a passkey", emptyList<String>(), unchecked)
    }

    @Test
    fun localSignRefusesAPasskeyBeforeAnyPrompt() {
        val body = bodyOf("handleLocalSign")
        val decision = body.indexOf("refusePasskeySigning(")
        assertTrue("local.sign refuses a passkey", decision >= 0)
        listOf("requestAuthentication(", "requestCryptoSignatureOnTurn(", "withUsableGeneralKey(").forEach { use ->
            assertTrue("local.sign reaches $use before the passkey refusal", decision < body.indexOf(use))
        }
    }

    @Test
    fun legacySignDecidesBeforeAnyPrompt() {
        val body = bodyOf("handleSign")
        val decision = body.indexOf("requirePasskeyUse(")
        assertTrue("legacy sign takes the passkey decision", decision >= 0)
        listOf("signWithBiometric(", "keyPolicyStore.").forEach { use ->
            assertTrue("legacy sign reaches $use before the passkey decision", decision < body.indexOf(use))
        }
    }

    @Test
    fun everyListingTakesThePasskeyDecision() {
        // A count takes the decision too: a count of keys the peer may not
        // use reveals that they exist, and disagrees with the list.
        val deciders = listOf(
            "passkeyUsableBy(", "requirePasskeyUse(", "canShareKeyWithPeer(",
            "credentialsUsableBy(", "keyRowsUsableBy("
        )
        val undecided = scanner.calls(listing)
            .map { functionOf(it.offset) }
            .distinct()
            .filterNot { name -> deciders.any { it in bodyOf(name) } }
        assertEquals("a listing that does not take the passkey decision", emptyList<String>(), undecided)
    }

    @Test
    fun theLegacyMethodsAreServedByTheGatedHandlers() {
        val table = Regex("""\b(METHOD_SIGN|METHOD_LIST_KEYS|MethodNames\.LOCAL_LIST_KEYS)\s+to\s+::(\w+)""")
            .findAll(source).associate { it.groupValues[1] to it.groupValues[2] }
        assertEquals(
            mapOf(
                "METHOD_SIGN" to "handleSign",
                "METHOD_LIST_KEYS" to "handleListKeys",
                "MethodNames.LOCAL_LIST_KEYS" to "handleLocalListKeys"
            ),
            table
        )
    }
}
