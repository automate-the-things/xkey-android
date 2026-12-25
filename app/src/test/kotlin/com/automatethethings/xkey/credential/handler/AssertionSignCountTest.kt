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

package com.automatethethings.xkey.credential.handler

import android.app.Application
import androidx.credentials.GetPublicKeyCredentialOption
import androidx.credentials.provider.CallingAppInfo
import androidx.credentials.provider.ProviderGetCredentialRequest
import com.automatethethings.xkey.audit.AuditLogger
import com.automatethethings.xkey.credential.NoCredentialsFoundException
import com.automatethethings.xkey.crypto.BiometricHelper
import com.automatethethings.xkey.crypto.KeystoreManager
import com.automatethethings.xkey.settings.BiometricSettingsData
import com.automatethethings.xkey.settings.BiometricSettingsRepository
import com.automatethethings.xkey.storage.XKeyDatabase
import com.automatethethings.xkey.storage.dao.CredentialMetadataDao
import com.automatethethings.xkey.storage.dao.KeyDao
import com.automatethethings.xkey.storage.entity.CredentialMetadataEntity
import io.mockk.coEvery
import io.mockk.every
import io.mockk.mockk
import io.mockk.mockkConstructor
import io.mockk.mockkObject
import io.mockk.mockkStatic
import com.automatethethings.xkey.testing.releaseMocks
import java.security.KeyStore
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config

/**
 * Two assertions for one credential, each waiting on its user-verification
 * prompt, sign distinct, increasing counters: the counter is read and bumped
 * only once an assertion's queue turn has come, one credential at a time.
 */
@OptIn(ExperimentalCoroutinesApi::class)
@RunWith(RobolectricTestRunner::class)
@Config(application = Application::class, sdk = [36])
class AssertionSignCountTest {

    private var stored = 7L

    /** Whether the credential's delete has been acknowledged. */
    @Volatile private var deleted = false
    private val signedCounters = mutableListOf<Long>()

    /** Each prompt the helper shows, answered when the test completes it. */
    private val prompts = Channel<CompletableDeferred<Unit>>(Channel.UNLIMITED)

    private val credential = CredentialMetadataEntity(
        credentialId = CREDENTIAL_ID,
        rpId = RP_ID,
        rpName = "Example",
        userId = "dXNlcg",
        userName = "user",
        userDisplayName = "User",
        publicKeyCose = ByteArray(0),
    )

    private lateinit var helper: BiometricHelper

    @Before
    fun setUp() {
        mockkStatic(KeyStore::class)
        every { KeyStore.getInstance("AndroidKeyStore") } returns mockk(relaxed = true)
        mockkConstructor(KeystoreManager::class)
        every { anyConstructed<KeystoreManager>().soleKind(CREDENTIAL_ID) } returns
            com.automatethethings.xkey.crypto.UserKeyKind.CREDENTIAL
        coEvery { anyConstructed<KeystoreManager>().sign(any(), any(), any(), any(), any(), any(), any(), any()) } answers {
            val data = thirdArg<ByteArray>()
            // authData = rpIdHash (32) || flags (1) || signCount (4, big-endian)
            signedCounters += (33..36).fold(0L) { acc, i -> (acc shl 8) or (data[i].toLong() and 0xFF) }
            ByteArray(8)
        }
        mockkConstructor(BiometricSettingsRepository::class)
        coEvery { anyConstructed<BiometricSettingsRepository>().getSettings() } returns BiometricSettingsData()

        val credentialDao = mockk<CredentialMetadataDao>(relaxed = true)
        coEvery { credentialDao.getByCredentialId(CREDENTIAL_ID) } answers { credential.copy(signCount = stored) }
        coEvery { credentialDao.updateSignCount(CREDENTIAL_ID, any(), any()) } answers { stored = secondArg() }
        val keyDao = mockk<KeyDao>(relaxed = true)
        coEvery { keyDao.getByKeyId(any()) } returns null
        val database = mockk<XKeyDatabase>(relaxed = true)
        every { database.credentialMetadataDao() } returns credentialDao
        every { database.keyDao() } returns keyDao
        // No key has a pending deletion until a test acknowledges one.
        every { database.keyPolicyDao() } returns mockk<com.automatethethings.xkey.storage.dao.KeyPolicyDao>(relaxed = true) {
            io.mockk.coEvery { deletion(any()) } answers {
                if (deleted) com.automatethethings.xkey.storage.entity.KeyDeletionEntity(firstArg(), 1L, "android", null) else null
            }
        }
        mockkObject(XKeyDatabase.Companion)
        every { XKeyDatabase.getInstance(any()) } returns database
        mockkObject(AuditLogger)
        every { AuditLogger.logFido2Authentication(any(), any(), any(), any(), any(), any()) } returns Unit

        helper = mockk(relaxed = true)
        every { helper.isBiometricAvailable() } returns true
        coEvery { helper.authenticateWithoutCrypto(any(), any(), any(), any()) } coAnswers {
            CompletableDeferred<Unit>().also { prompts.send(it) }.await()
        }
    }

    @After
    fun tearDown() = releaseMocks()

    @Test
    fun `two queued assertions for one credential sign distinct increasing counters`() = runTest {
        val handler = GetCredentialHandler(RuntimeEnvironment.getApplication(), helper)

        val assertions = List(2) { async { handler.handleGetCredential(request(), CREDENTIAL_ID) } }
        runCurrent()
        repeat(2) {
            prompts.receive().complete(Unit)
            runCurrent()
        }
        assertions.awaitAll()

        assertEquals(listOf(8L, 9L), signedCounters)
        assertEquals(9L, stored)
    }

    /**
     * A passkey delete acknowledged while an assertion waits on its prompt
     * (#255 review): the signature, taken under the material-use lock and
     * its deleted-key recheck, never happens, and the assertion reports the
     * credential gone.
     */
    @Test
    fun `a delete acknowledged while the prompt waits signs nothing`() = runTest {
        val handler = GetCredentialHandler(RuntimeEnvironment.getApplication(), helper)

        val assertion = async { runCatching { handler.handleGetCredential(request(), CREDENTIAL_ID) } }
        runCurrent()
        val prompt = prompts.receive()
        deleted = true
        prompt.complete(Unit)
        runCurrent()

        val failure = assertion.await().exceptionOrNull()
        assertTrue("a deleted passkey signed an assertion: $failure", failure is NoCredentialsFoundException)
        assertEquals("a deleted passkey was signed with", emptyList<Long>(), signedCounters)
    }

    /**
     * Bypass guard (#255 review, r4): every use of user key material in the
     * app (signature, ECDH, decryption, encryption, MAC) is taken inside
     * [com.automatethethings.xkey.storage.KeyPolicyStore.withUsableKey], the
     * file encryptor's key agreement included.
     */
    @Test
    fun `every user key signature is taken under the material-use lock`() {
        val root = listOf(java.io.File("src/main/kotlin"), java.io.File("app/src/main/kotlin")).first { it.isDirectory }
        val call = Regex(
            """[kK]eystoreManager\??\.(sign|signWithoutBiometric|signWithAlgorithm|performECDH|rsaDecrypt|rsaDecryptWithAlgorithm|""" +
                """symmetricEncrypt|symmetricDecrypt|computeHMAC|computeHMACWithAlgorithm)\("""
        )
        val encryptor = java.io.File(root, "com/automatethethings/xkey/crypto/FileEncryptor.kt").readText()
        assertEquals("the file encryptor's ECDH calls", 2, call.findAll(encryptor).count())
        // Handler's general-key gate (#270 review r5) and its software-key
        // gate both end in withUsableKey: a use inside either is gated.
        // withKeyUseOnTurn and withKeyUseInOneTurn reserve the same use once
        // the prompt's turn is held (#255 review r4).
        // useGeneralKeyWithAuthentication runs each use, before and after its
        // prompt, inside the general-key gate.
        val gates = listOf("withUsableKey(", "withUsableGeneralKey(", "withUsableSoftwareKey(", "withKeyUseOnTurn(", "withKeyUseInOneTurn(", "useGeneralKeyWithAuthentication(")
        val handler = java.io.File(root, "com/automatethethings/xkey/protocol/Handler.kt").readText()
        val general = handler.substring(handler.indexOf("fun <T> withUsableGeneralKey("))
        assertTrue(
            "withUsableGeneralKey takes the use gate",
            "keyPolicyStore.withUsableKey(keyId, com.automatethethings.xkey.crypto.UserKeyKind.GENERAL, use)" in general.substring(0, general.indexOf("\n    }\n"))
        )
        val software = handler.substring(handler.indexOf("fun <T> withUsableSoftwareKey("))
        assertTrue("withUsableSoftwareKey takes the general-key gate", "withUsableGeneralKey(keyId)" in software.substring(0, software.indexOf("\n    }\n")))
        val authenticated = handler.substring(handler.indexOf("fun <T> useGeneralKeyWithAuthentication("))
        assertTrue(
            "useGeneralKeyWithAuthentication takes the general-key gate",
            "withUsableGeneralKey(keyId)" in authenticated.substring(0, authenticated.indexOf("\n    }\n"))
        )
        // A use is gated only inside the trailing lambda of a gate call (a
        // gate's own argument list, such as useGeneralKeyWithAuthentication's
        // record, is not the use), read in the code with its comments and
        // string text blanked, however many lines the arguments take.
        val unguarded = root.walkTopDown()
            .filter { it.isFile && it.extension == "kt" }
            .flatMap { file ->
                val text = file.readText()
                val code = codeOnly(text)
                val gated = gateBodies(code, gates)
                call.findAll(code)
                    .filter { use -> gated.none { use.range.first in it } }
                    .map { use -> "${file.name}:${text.substring(0, use.range.first).count { it == '\n' } + 1}" }
            }
            .toList()
        assertEquals("a signature outside the material-use lock", emptyList<String>(), unguarded)
    }

    /**
     * The sweep above counts a use as gated only inside a gate call's
     * trailing lambda: not in the gate's own arguments, not after the gate
     * returns, not in a gate's declaration, and a gate named in a comment or
     * a string gates nothing.
     */
    @Test
    fun `the material-use sweep reads a gate's trailing lambda`() {
        val gates = listOf("withUsableKey(", "useGeneralKeyWithAuthentication(")
        val source = """
            |fun a() = useGeneralKeyWithAuthentication(
            |    id, "decrypt", "decrypt data",
            |    record = { made ->
            |        log("${'$'}{made.size} {(")
            |    }
            |) { USE_GATED_1 }
            |fun b() = useGeneralKeyWithAuthentication(id, "x", "y", record = { USE_IN_RECORD }) { it }
            |fun c() { keyPolicyStore.withUsableKey(id, kind) { first(); USE_GATED_2 }; USE_AFTER_GATE }
            |// withUsableKey(id, kind) {
            |fun d() { USE_UNDER_COMMENT }
            |fun e() { val s = "withUsableKey(id) {"; USE_AFTER_STRING }
            |fun <T> withUsableKey(id: String) { USE_IN_DECLARATION }
            |fun f() { val c = '{'; withUsableKey(id) { /* } */ USE_GATED_3 } }
        """.trimMargin()
        val code = codeOnly(source)
        assertEquals("the code reading keeps every offset", source.length, code.length)
        val gated = gateBodies(code, gates)
        val outside = Regex("""USE_\w+""").findAll(code)
            .filter { use -> gated.none { use.range.first in it } }
            .map { it.value }
            .toList()
        assertEquals(
            listOf("USE_IN_RECORD", "USE_AFTER_GATE", "USE_UNDER_COMMENT", "USE_AFTER_STRING", "USE_IN_DECLARATION"),
            outside
        )
    }

    /**
     * [text] with its comments and string literal text blanked (newlines
     * and string template expressions kept), so its brackets balance and a
     * name in a comment or a string is not code. Offsets are unchanged.
     */
    private fun codeOnly(text: String): String {
        val out = StringBuilder(text)
        fun blank(from: Int, to: Int) {
            for (k in from until minOf(to, text.length)) if (out[k] != '\n') out[k] = ' '
        }
        // Each open string template: whether its string is raw, and the
        // brace depth its closing brace returns to.
        val templates = ArrayDeque<Pair<Boolean, Int>>()
        var mode = 0 // 0 code, 1 string, 2 raw string
        var depth = 0
        var i = 0
        while (i < text.length) {
            val c = text[i]
            when (mode) {
                0 -> when {
                    text.startsWith("//", i) -> {
                        val end = text.indexOf('\n', i).let { if (it < 0) text.length else it }
                        blank(i, end)
                        i = end
                    }
                    text.startsWith("/*", i) -> {
                        var nested = 0
                        var j = i
                        while (j < text.length) {
                            if (text.startsWith("/*", j)) {
                                nested++
                                j += 2
                            } else if (text.startsWith("*/", j)) {
                                nested--
                                j += 2
                                if (nested == 0) break
                            } else {
                                j++
                            }
                        }
                        blank(i, j)
                        i = j
                    }
                    text.startsWith("\"\"\"", i) -> {
                        mode = 2
                        i += 3
                    }
                    c == '"' -> {
                        mode = 1
                        i++
                    }
                    c == '\'' -> {
                        var j = if (text.getOrNull(i + 1) == '\\') i + 3 else i + 2
                        while (j < text.length && text[j] != '\'') j++
                        blank(i, j + 1)
                        i = j + 1
                    }
                    c == '{' -> {
                        depth++
                        i++
                    }
                    c == '}' -> {
                        if (templates.isNotEmpty() && templates.last().second == depth) {
                            mode = if (templates.removeLast().first) 2 else 1
                            blank(i, i + 1)
                        } else {
                            depth--
                        }
                        i++
                    }
                    else -> i++
                }
                else -> when {
                    mode == 1 && c == '\\' -> {
                        blank(i, i + 2)
                        i += 2
                    }
                    text.startsWith("\${", i) -> {
                        templates.addLast((mode == 2) to depth)
                        blank(i, i + 2)
                        mode = 0
                        i += 2
                    }
                    mode == 1 && c == '"' -> {
                        mode = 0
                        i++
                    }
                    mode == 2 && text.startsWith("\"\"\"", i) && !text.startsWith("\"\"\"\"", i) -> {
                        mode = 0
                        i += 3
                    }
                    else -> {
                        blank(i, i + 1)
                        i++
                    }
                }
            }
        }
        return out.toString()
    }

    /**
     * The offsets of each gate call's trailing lambda in [code] (read by
     * [codeOnly]): a gate's declaration and its own argument list are not
     * gated.
     */
    private fun gateBodies(code: String, gates: List<String>): List<IntRange> = gates.flatMap { gate ->
        Regex("""(?<!\w)""" + Regex.escape(gate)).findAll(code).mapNotNull { at ->
            val lineStart = code.lastIndexOf('\n', at.range.first) + 1
            val before = code.substring(lineStart, at.range.first)
            if (Regex("""\bfun\s+(<[^>]*>\s*)?([\w.<>?]+\.)?$""").containsMatchIn(before)) return@mapNotNull null
            val close = matching(code, at.range.last, '(', ')') ?: return@mapNotNull null
            var open = close + 1
            while (open < code.length && code[open].isWhitespace()) open++
            if (code.getOrNull(open) != '{') return@mapNotNull null
            matching(code, open, '{', '}')?.let { open..it }
        }.toList()
    }

    /** The offset of the bracket that closes the one at [open], or null. */
    private fun matching(code: String, open: Int, opening: Char, closing: Char): Int? {
        var depth = 0
        for (i in open until code.length) {
            if (code[i] == opening) {
                depth++
            } else if (code[i] == closing) {
                depth--
                if (depth == 0) return i
            }
        }
        return null
    }

    private fun request(): ProviderGetCredentialRequest {
        val json = JSONObject()
            .put("rpId", RP_ID)
            .put("challenge", "Y2hhbGxlbmdl")
            .put("userVerification", "required")
            .toString()
        val option = GetPublicKeyCredentialOption(json, clientDataHash = ByteArray(32))
        // A caller-supplied hash is taken only from a privileged browser on the RP.
        val browser = mockk<CallingAppInfo>(relaxed = true) {
            every { isOriginPopulated() } returns true
            every { getOrigin(any()) } returns "https://$RP_ID"
        }
        return mockk(relaxed = true) {
            every { credentialOptions } returns listOf(option)
            every { callingAppInfo } returns browser
        }
    }

    private companion object {
        const val CREDENTIAL_ID = "Y3JlZGVudGlhbA"
        const val RP_ID = "example.com"
    }
}
