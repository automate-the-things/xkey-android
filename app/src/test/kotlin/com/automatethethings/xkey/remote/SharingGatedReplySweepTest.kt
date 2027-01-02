// SPDX-License-Identifier: AGPL-3.0-only
package com.automatethethings.xkey.remote

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * Every member of the request handler that reads the share ledger or a share
 * permission before a reply is built, classed against the reply scope.
 *
 * A reply that carries key material must take its baseline from the reply
 * scope, so the transport refuses it at admission when a revoke overtook it
 * (see [ReplyScopeTest]). Every other reader is listed here with the reason
 * it is not that class. A new reader that is in neither list fails this test
 * until it is classed.
 */
class SharingGatedReplySweepTest {

    /**
     * Replies that carry key material, and the check every result released
     * after a prompt passes through: each takes the reply scope baseline.
     */
    private val scoped = mapOf(
        // Returns wrapped_key, the key material itself, to the peer.
        "handleImportSharedKey" to "returns the wrapped key material",
        // The one check after a prompt: holds the result it releases to the
        // sharing that check read, through the reply scope's baseline.
        "releasedAfterPrompt" to "releases what a key made after a prompt, held to the reply scope"
    )

    /** Readers whose reply is not the same class, each with its reason. */
    private val notTheSameClass = mapOf(
        // Credential ids and metadata only; each later use is checked again.
        "handleLocalListFido2Credentials" to "returns credential metadata, no key material",
        // Rechecked under the credential lock as it signs; one signature over one challenge.
        "handleLocalSignFido2Assertion" to "returns one challenge-bound signature, no key material",
        // Reads the enforced policy to decide a widening; the reply is the policy it set.
        "handleLocalSetKeyPolicy" to "a policy writer; returns the new policy, no key material",
        // The share permission check itself; its callers are classed here.
        "canShareKeyWithPeer" to "a gate, not a reply; its callers are classed",
        // Loads the row and runs the share permission check; its callers are classed here.
        "authorizeShare" to "a gate, not a reply; its callers are classed",
        // The SharePermission instance the gates ask.
        "sharePermission" to "a gate, not a reply; its users are classed",
        // The sharing policy store SharePermission reads.
        "keySharingPolicyDao" to "a store, not a reply; its users are classed",
        // Rechecks the passkey's sharing under its lock as it signs one RPC assertion.
        "signRpcAssertion" to "returns one challenge-bound signature, no key material",
        // The passkey decision of the legacy methods and local.listKeys; its callers are classed here.
        "passkeyUsableBy" to "a gate, not a reply; its callers are classed",
        // Refuses a legacy use the passkey decision does not admit; its callers are classed here.
        "requirePasskeyUse" to "a gate, not a reply; its callers are classed",
        // The credential ids the passkey decision admits; getInfo counts them and listKeys names them.
        "credentialsUsableBy" to "a gate, not a reply; its callers are classed",
        // getInfo counts the credentials this peer may use, as listKeys names them.
        "handleGetInfo" to "returns a credential count, no key material",
        // The key rows the passkey decision admits; local.getCapabilities counts them and local.listKeys names them.
        "keyRowsUsableBy" to "a gate, not a reply; its callers are classed",
        // local.getCapabilities counts the keys this peer may use, as local.listKeys names them.
        "handleLocalGetCapabilities" to "returns a key count, no key material",
        // Legacy listKeys names the credential ids this peer may use.
        "handleListKeys" to "returns credential ids, no key material",
        // local.listKeys names the keys this peer may use, with their metadata.
        "handleLocalListKeys" to "returns key metadata, no key material",
        // local.getPublicKey hides a passkey this peer may not use as an unknown key.
        "handleLocalGetPublicKey" to "returns a public key, no key material",
        // Legacy sign: one signature over the data the peer sent.
        "handleSign" to "returns one signature, no key material",
        // The prompted legacy signature handleSign makes.
        "signWithBiometric" to "returns one signature, no key material",
        // Refuses a general-key use of a passkey this peer may not use; its callers are classed here.
        "requireGeneralKeyUse" to "a gate, not a reply; its callers are classed",
        // Runs one prompted operation with the stored key, before and again after the prompt.
        "useGeneralKeyWithAuthentication" to "returns one operation's output, never the stored key",
        // The software-key twin of the helper above: hands back one operation's output.
        "withUsableSoftwareKey" to "returns one operation's output, never the stored key",
        // local.decrypt: the plaintext of the ciphertext the peer sent.
        "handleLocalDecrypt" to "returns one decryption's output, never the stored key",
        // local.symmetricEncrypt: the ciphertext of the data the peer sent.
        "handleLocalSymmetricEncrypt" to "returns one encryption's output, never the stored key",
        // local.symmetricDecrypt: the plaintext of the ciphertext the peer sent.
        "handleLocalSymmetricDecrypt" to "returns one decryption's output, never the stored key",
        // local.hmac: one MAC over the data the peer sent.
        "handleLocalHMAC" to "returns one MAC, never the stored key",
        // local.ecdh: the secret agreed with the public key the peer sent.
        "handleLocalECDH" to "returns one agreed secret, never the stored key",
        // local.sign: one signature over the digest the peer sent, released after its prompt.
        "handleLocalSign" to "returns one signature, never the stored key",
        // cosign.request: one co-signature over the request the peer sent, released after its prompt.
        "handleCosignRequest" to "returns one co-signature, never the stored key"
    )

    @Test
    fun everySharingGatedReaderIsClassed() {
        val found = gatedMembers(members(File(HANDLER).readText()))
        val classed = scoped.keys + notTheSameClass.keys
        val unclassed = found.keys - classed
        assertTrue(
            "sharing-gated members of $HANDLER with no class against the reply scope: $unclassed. " +
                "A reply carrying key material must take reply.baseline from the reply scope and be " +
                "listed as scoped; any other reader goes in notTheSameClass with its reason.",
            unclassed.isEmpty()
        )
        assertEquals("classed members that no longer read the share ledger or permission", emptySet<String>(), classed - found.keys)
    }

    @Test
    fun eachScopedReplyTakesTheReplyScopeBaseline() {
        val bodies = members(File(HANDLER).readText())
        for (name in scoped.keys) {
            val body = bodies[name] ?: ""
            assertTrue("$name must take the reply scope from its context", "currentCoroutineContext()[SharePermissionLedger.ReplyScope]" in body)
            assertTrue("$name must take its baseline from the reply scope", "reply.baseline(" in body)
        }
    }

    @Test
    fun noReaderOutsideTheScopedListTakesAReplyBaseline() {
        val bodies = members(File(HANDLER).readText())
        for (name in notTheSameClass.keys) {
            assertFalse("$name takes a reply baseline, so it belongs in the scoped list", "reply.baseline(" in (bodies[name] ?: ""))
            assertTrue("$name needs a reason", notTheSameClass.getValue(name).isNotBlank())
        }
    }

    private companion object {
        val MAIN = listOf(File("src/main/kotlin"), File("app/src/main/kotlin")).first { it.isDirectory }
            .resolve("com/automatethethings/xkey").path
        val HANDLER = "$MAIN/protocol/Handler.kt"

        /** A read of the share ledger or of a share permission. Revoking is a write and is left out. */
        val READS = listOf(
            Regex("""\bSharePermissionLedger\.(?!revoking\b)"""),
            Regex("""\bSharePermission\("""),
            Regex("""\bsharePermission\."""),
            Regex("""\.canShare\("""),
            Regex("""\breadShareable\("""),
            Regex("""\bshareableFor\("""),
            Regex("""\benforcedPolicy\("""),
            Regex("""\bkeySharingPolicyDao\b""")
        )

        val DECLARATION = Regex(
            """^(    )?(?:(?:private|internal|public|protected|override|suspend|inline|operator|infix|tailrec|open|abstract|final|data|enum|sealed|inner|companion|const|lateinit|value)\s+)*""" +
                """(fun|val|var|class|object|interface)\b\s*(?:<[^>]*>\s*)?(?:\w+\.)?(\w+)?"""
        )

        /**
         * The members declared at class-body depth in [source], and the
         * file's top-level declarations, by name, with comments dropped;
         * overloads share one body. A top-level function is its own member,
         * so a read in it is never put down to the class member above it.
         */
        fun members(source: String): Map<String, String> {
            val bodies = linkedMapOf<String, StringBuilder>()
            var current: StringBuilder? = null
            // Inside a top-level function, a declaration at class-body depth is one of its locals.
            var inTopLevelFunction = false
            for (line in source.lines()) {
                val trimmed = line.trimStart()
                if (trimmed.startsWith("//") || trimmed.startsWith("*") || trimmed.startsWith("/*")) continue
                val declared = DECLARATION.find(line)
                val topLevel = declared != null && declared.groupValues[1].isEmpty()
                if (topLevel) inTopLevelFunction = declared!!.groupValues[2] == "fun"
                if (declared != null && (topLevel || !inTopLevelFunction)) {
                    val name = declared.groupValues[3].ifEmpty { "Companion" }
                    current = bodies.getOrPut(name) { StringBuilder() }
                }
                current?.appendLine(line.substringBefore(" // "))
            }
            return bodies.mapValues { it.value.toString() }
        }

        /**
         * The members that read the ledger or a permission directly, and those
         * that reach such a read through a gated helper or property. A request
         * handler (handle*) does not spread the mark to its dispatcher.
         */
        fun gatedMembers(bodies: Map<String, String>): Map<String, String> {
            val gated = bodies.filter { (_, body) -> READS.any { it.containsMatchIn(body) } }.toMutableMap()
            while (true) {
                val helpers = gated.keys.filterNot { it.startsWith("handle") }
                val reached = bodies.filter { (name, body) ->
                    name !in gated && helpers.any { Regex("""\b${Regex.escape(it)}\b""").containsMatchIn(body) }
                }
                if (reached.isEmpty()) return gated
                gated.putAll(reached)
            }
        }
    }
}
