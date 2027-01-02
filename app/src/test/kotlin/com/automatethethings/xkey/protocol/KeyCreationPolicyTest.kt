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

import android.app.KeyguardManager
import android.app.NotificationManager
import android.content.Context
import android.os.Looper
import android.util.Log
import com.automatethethings.xkey.audit.AuditLogger
import com.automatethethings.xkey.auth.BiometricActivityLauncher
import com.automatethethings.xkey.crypto.KeystoreManager
import com.automatethethings.xkey.enterprise.EffectivePolicy
import com.automatethethings.xkey.piv.PivKeyManager
import com.automatethethings.xkey.policy.PhonePolicy
import com.automatethethings.xkey.policy.PolicyPayload
import com.automatethethings.xkey.settings.PairedDeviceRepository
import com.automatethethings.xkey.storage.XKeyDatabase
import com.automatethethings.xkey.testing.releaseMocks
import io.mockk.Runs
import io.mockk.coVerify
import io.mockk.every
import io.mockk.just
import io.mockk.mockk
import io.mockk.mockkObject
import io.mockk.mockkStatic
import io.mockk.verify
import java.time.Instant
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.test.UnconfinedTestDispatcher
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.test.setMain
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

/**
 * The enterprise policy's creation locks over `local.generateKey` and
 * `local.pivGenerateKey`: an algorithm the policy does not list, a key that
 * will not be in StrongBox when the policy requires it, and an exportable
 * key when export is forbidden are refused with
 * [ErrorCodes.OPERATION_DENIED] and one POLICY_DENIED row, before any key
 * material is made, so no key is left behind.
 */
@OptIn(ExperimentalCoroutinesApi::class)
class KeyCreationPolicyTest {

    private lateinit var handler: RequestHandler
    private lateinit var keystore: KeystoreManager
    private lateinit var piv: PivKeyManager
    private val policy = MutableStateFlow<EffectivePolicy>(EffectivePolicy.None)

    @Before
    fun setUp() {
        mockkStatic(Log::class)
        every { Log.v(any(), any<String>()) } returns 0
        every { Log.d(any(), any<String>()) } returns 0
        every { Log.i(any(), any<String>()) } returns 0
        every { Log.w(any(), any<String>()) } returns 0
        every { Log.e(any(), any<String>()) } returns 0
        every { Log.w(any(), any<String>(), any()) } returns 0
        every { Log.e(any(), any<String>(), any()) } returns 0

        mockkStatic(Looper::class)
        every { Looper.getMainLooper() } returns mockk(relaxed = true)

        mockkObject(XKeyDatabase.Companion)
        every { XKeyDatabase.getInstance(any()) } returns mockk(relaxed = true)

        mockkObject(AuditLogger)
        every { AuditLogger.logPolicyDenied(any(), any(), any(), any(), any(), any()) } just Runs

        Dispatchers.setMain(UnconfinedTestDispatcher())

        val context = mockk<Context>(relaxed = true)
        every { context.getSystemService(Context.KEYGUARD_SERVICE) } returns
            mockk<KeyguardManager>(relaxed = true)
        every { context.getSystemService(NotificationManager::class.java) } returns
            mockk<NotificationManager>(relaxed = true)

        val pairedDevices = mockk<PairedDeviceRepository>(relaxed = true)
        every { pairedDevices.isDeviceKnown(any()) } answers { firstArg<String>() == PEER }

        keystore = mockk(relaxed = true)
        every { keystore.isStrongBoxAvailable() } returns false
        piv = mockk(relaxed = true)

        handler = RequestHandler(
            context = context,
            keystoreManager = keystore,
            biometricLauncher = mockk<BiometricActivityLauncher>(relaxed = true),
            sessionAuthManager = null,
            pairedDeviceRepository = pairedDevices,
            pivKeyManager = piv
        )
        handler.enterprisePolicy = policy
    }

    @After
    fun tearDown() {
        Dispatchers.resetMain()
        releaseMocks()
    }

    // --- local.generateKey ------------------------------------------

    @Test
    fun anUnlistedAlgorithmIsRefused() = runTest {
        policy.value = applied(PhonePolicy(phoneAllowedKeyAlgorithms = listOf("ES256", "Ed25519")))

        val response = generate("ES384")

        assertRefused(response, "enterprise policy does not allow ES384 keys", MethodNames.LOCAL_GENERATE_KEY)
        assertNoLocalKey()
    }

    @Test
    fun aKeyOutsideStrongBoxIsRefusedWhenThePolicyRequiresIt() = runTest {
        policy.value = applied(PhonePolicy(phoneRequireStrongbox = true))

        val response = generate("ES256")

        assertRefused(response, "enterprise policy requires StrongBox keys", MethodNames.LOCAL_GENERATE_KEY)
        assertNoLocalKey()
    }

    @Test
    fun anExportableKeyIsRefusedWhenExportIsForbidden() = runTest {
        policy.value = applied(PhonePolicy(phoneAllowKeyExport = false))

        val response = generate("AES-256", exportable = true)

        assertRefused(response, "enterprise policy does not allow exportable keys", MethodNames.LOCAL_GENERATE_KEY)
        assertNoLocalKey()
    }

    @Test
    fun aShareableKeyIsRefusedWhenSharingIsNotListed() = runTest {
        policy.value = applied(PhonePolicy(phoneAllowedSharingPolicies = listOf("PRIVATE")))

        val response = generate("ES256", shareable = true)

        assertRefused(
            response,
            "enterprise policy does not allow sharing policy ALL_PEERS",
            MethodNames.LOCAL_GENERATE_KEY
        )
        assertNoLocalKey()
    }

    @Test
    fun anUnreadablePolicyRefusesEveryKey() = runTest {
        policy.value = EffectivePolicy.Unreadable

        val response = generate("ES256")

        assertRefused(response, "enterprise policy unreadable: key creation refused", MethodNames.LOCAL_GENERATE_KEY)
        assertNoLocalKey()
    }

    // --- local.pivGenerateKey ---------------------------------------

    @Test
    fun anUnlistedPivAlgorithmIsRefused() = runTest {
        policy.value = applied(PhonePolicy(phoneAllowedKeyAlgorithms = listOf("ES256")))

        // The go-xkms spelling is matched by the slot algorithm's name.
        val response = pivGenerate("ECDSA-P384")

        assertRefused(response, "enterprise policy does not allow ES384 keys", MethodNames.LOCAL_PIV_GENERATE_KEY)
        assertNoPivKey()
    }

    @Test
    fun aListedPivAlgorithmPassesTheGate() = runTest {
        policy.value = applied(PhonePolicy(phoneAllowedKeyAlgorithms = listOf("ES256")))

        pivGenerate("ECDSA-P256")

        verify(exactly = 0) { AuditLogger.logPolicyDenied(any(), any(), any(), any(), any(), any()) }
        coVerify(exactly = 1) { piv.generateKey(any(), any(), any()) }
    }

    @Test
    fun aPivKeyIsRefusedWhenThePolicyRequiresStrongBox() = runTest {
        policy.value = applied(PhonePolicy(phoneRequireStrongbox = true))

        val response = pivGenerate("ES256")

        assertRefused(response, "enterprise policy requires StrongBox keys", MethodNames.LOCAL_PIV_GENERATE_KEY)
        assertNoPivKey()
    }

    // --- no path around the gate -----------------------------------

    /**
     * Every handler function that makes key material or releases secret
     * material is listed with the dispatched handler that reaches it, and
     * that handler calls the gate before it makes or releases anything. A
     * new path that creates or exports a key fails here until it is gated
     * and listed.
     */
    @Test
    fun everyKeyCreatingOrExportingPathCallsTheGate() {
        val functions = handlerFunctions()
        val unlisted = functions.filter { (name, body) ->
            CREATION_MARKERS.any { it in body } && name !in GATED_BY
        }.keys
        assertEquals("key-creating or exporting functions not behind the gate", emptySet<String>(), unlisted)

        for ((name, handlerName) in GATED_BY) {
            val body = functions[name] ?: throw AssertionError("$name is gone from Handler.kt; update the list")
            val handler = functions[handlerName] ?: throw AssertionError("$handlerName is gone from Handler.kt")
            val gate = handler.indexOf("policyGate.check")
            assertTrue("$handlerName does not call the enterprise policy gate", gate >= 0)
            val first = FIRST_EFFECTS.map { handler.indexOf(it) }.filter { it >= 0 }.minOrNull()
            if (first != null) {
                assertTrue("$handlerName makes or releases key material before the gate", gate < first)
            }
            assertTrue("$name is not reached from $handlerName", name == handlerName || "$name(" in handler ||
                functions.any { (caller, callerBody) -> "$name(" in callerBody && GATED_BY[caller] == handlerName })
        }
        for (name in STRONGBOX_BACKSTOPS) {
            assertTrue("$name stores a key without the StrongBox backstop", "refuseOutsideStrongBox(" in functions.getValue(name))
        }
        assertTrue(
            "local.importSharedKey releases material without the export lock",
            "policyGate.checkExport()" in functions.getValue("handleImportSharedKey")
        )
        assertTrue(
            "local.setKeyPolicy widens sharing without the sharing lock",
            "policyGate.checkSharingPolicy(" in functions.getValue("handleLocalSetKeyPolicy")
        )
    }

    /**
     * Every production file that calls a key generator is listed, calls
     * [com.automatethethings.xkey.enterprise.EnterprisePolicyGate.checkKeyCreation]
     * before its first generator call, and (unless listed otherwise) calls
     * the StrongBox backstop after it. A new file that makes key material
     * fails here, by path, until it is gated and listed; a listed file whose
     * gate or backstop is removed fails too.
     */
    @Test
    fun everyFileThatMakesKeyMaterialCallsTheGateAndTheBackstop() {
        val root = listOf(
            "src/main/kotlin/com/automatethethings/xkey",
            "app/src/main/kotlin/com/automatethethings/xkey"
        ).map { java.io.File(it) }.first { it.isDirectory }
        val makers = root.walkTopDown()
            .filter { it.isFile && it.extension == "kt" }
            .associateBy { it.relativeTo(root).invariantSeparatorsPath }
            .filterKeys { it !in GENERATOR_DEFINITIONS }
            .mapValues { (_, file) -> codeOf(file) }
            .filterValues { code -> GENERATORS.any { it in code } }

        assertEquals(
            "files that make key material but are not listed in KEY_CREATING_FILES",
            emptySet<String>(),
            makers.keys - KEY_CREATING_FILES.keys
        )
        for ((path, backstop) in KEY_CREATING_FILES) {
            val code = makers[path] ?: throw AssertionError("$path makes no key material any more; update the list")
            val first = GENERATORS.map { code.indexOf(it) }.filter { it >= 0 }.min()
            val gate = code.indexOf("checkKeyCreation(")
            assertTrue("$path makes key material without calling checkKeyCreation first", gate in 0 until first)
            if (backstop) {
                assertTrue(
                    "$path stores a key without the StrongBox backstop after it is made",
                    code.lastIndexOf("refuseOutsideStrongBox(") > first
                )
            }
        }
    }

    /** [file]'s text without its comment lines. */
    private fun codeOf(file: java.io.File): String = file.readLines()
        .filterNot { line -> line.trim().let { it.startsWith("*") || it.startsWith("//") || it.startsWith("/*") } }
        .joinToString("\n")

    private fun handlerFunctions(): Map<String, String> {
        val path = listOf(
            "src/main/kotlin/com/automatethethings/xkey/protocol/Handler.kt",
            "app/src/main/kotlin/com/automatethethings/xkey/protocol/Handler.kt"
        ).map { java.io.File(it) }.first { it.exists() }
        val header = Regex("""^    (?:(?:private|internal|override|public) )*(?:suspend )?fun (?:[A-Za-z.<>?]+\.)?([A-Za-z0-9_]+)\(""")
        val functions = linkedMapOf<String, StringBuilder>()
        var current: StringBuilder? = null
        for (line in path.readLines()) {
            header.find(line)?.let { match ->
                current = StringBuilder().also { functions[match.groupValues[1]] = it }
            }
            val trimmed = line.trim()
            if (!trimmed.startsWith("*") && !trimmed.startsWith("//") && !trimmed.startsWith("/*")) {
                current?.append(line)?.append('\n')
            }
        }
        return functions.mapValues { it.value.toString() }
    }

    // --- helpers ----------------------------------------------------

    private fun assertRefused(response: Response, reason: String, method: String) {
        assertEquals(ErrorCodes.OPERATION_DENIED, response.error?.code)
        assertEquals(reason, response.error?.message)
        verify(exactly = 1) { AuditLogger.logPolicyDenied(any(), any(), any(), any(), any(), any()) }
        verify(exactly = 1) { AuditLogger.logPolicyDenied(any(), any(), PEER, any(), reason, method) }
    }

    private fun assertNoLocalKey() {
        coVerify(exactly = 0) { keystore.generateKeyForAlgorithm(any(), any(), any(), any(), any()) }
        coVerify(exactly = 0) { keystore.generateSymmetricKey(any(), any(), any()) }
        coVerify(exactly = 0) { keystore.generateHMACKey(any(), any(), any()) }
        verify(exactly = 0) {
            AuditLogger.logKeyCreated(any(), any(), any(), any(), any(), any(), any(), any())
        }
    }

    private fun assertNoPivKey() {
        coVerify(exactly = 0) { piv.generateKey(any(), any(), any()) }
    }

    private suspend fun generate(algorithm: String, exportable: Boolean = false, shareable: Boolean = false): Response {
        val params = JSONObject()
            .put("keyId", "policy-key")
            .put("algorithm", algorithm)
            .put("requireUserVerification", false)
            .put("exportable", exportable)
            .put("shareable", shareable)
        return send(MethodNames.LOCAL_GENERATE_KEY, params)
    }

    private suspend fun pivGenerate(algorithm: String): Response =
        send(MethodNames.LOCAL_PIV_GENERATE_KEY, JSONObject().put("slot", "9a").put("algorithm", algorithm))

    private suspend fun send(method: String, params: JSONObject): Response {
        val request = Request(id = 1, method = method, params = params).toJson()
        return Response.fromJson(handler.handleRawRequest(request, binding, PEER))
    }

    private fun applied(phone: PhonePolicy) = EffectivePolicy.Applied(
        PolicyPayload(
            policyVersion = 1,
            policySerial = 1,
            orgId = "org.example",
            notBefore = Instant.parse("2026-01-01T00:00:00Z"),
            expires = Instant.parse("2027-01-01T00:00:00Z"),
            organizationName = "Example Org",
            nextSoKeySpki = null,
            phone = phone,
        )
    )

    private companion object {
        /** Calls that make key material, or put secret material in a reply. */
        val CREATION_MARKERS = listOf(
            "generateKeyWithAuthDuration(",
            "generateKeyForAlgorithm(",
            "generateSymmetricKey(",
            "generateHMACKey(",
            "generateRSAEncryptionKey(",
            "generateMlDsaKeyAndCommit(",
            "pkm.generateKey(",
            "put(\"wrapped_key\"",
        )

        /** Each function holding a marker, and the dispatched handler that gates it. */
        val GATED_BY = mapOf(
            "handleGenerateKey" to "handleGenerateKey",
            "createCredential" to "handleGenerateKey",
            "handleLocalGenerateKey" to "handleLocalGenerateKey",
            "createLocalKey" to "handleLocalGenerateKey",
            "createMlDsaKey" to "handleLocalGenerateKey",
            "generateSoftwareKey" to "handleLocalGenerateKey",
            "handlePivGenerateKey" to "handlePivGenerateKey",
            "handleImportSharedKey" to "handleImportSharedKey",
        )

        /** The first call in a handler that makes or releases key material. */
        val FIRST_EFFECTS = listOf("withKeyMaterial(", "pkm.generateKey(", "put(\"wrapped_key\"", "approveRegistration(")

        /** Functions that store a generated key's row: each refuses one placed outside StrongBox. */
        val STRONGBOX_BACKSTOPS = listOf("commitSymmetricKey", "commitAsymmetricKey", "createMlDsaKey", "createCredential")

        /** Calls that make key material. */
        val GENERATORS = CREATION_MARKERS.filter { it.startsWith("generate") || it.endsWith(".generateKey(") } +
            "pivKeyManager.generateKey("

        /** The files that define the generators, not callers of them. */
        val GENERATOR_DEFINITIONS = setOf("crypto/KeystoreManager.kt", "crypto/MlDsaKeyCommit.kt")

        /**
         * Each production file that makes key material, and whether it must
         * call the StrongBox backstop after the key is made. The PIV screen
         * asks the gate for a key outside StrongBox (`strongBox = false`),
         * so a policy requiring StrongBox refuses it before it is made and no
         * backstop applies, as on `local.pivGenerateKey`.
         */
        val KEY_CREATING_FILES = mapOf(
            "protocol/Handler.kt" to true,
            "ui/KeyManagementActivity.kt" to true,
            "ui/CertificateSigningKey.kt" to true,
            "ble/fido/AndroidFidoCredentialBackend.kt" to true,
            "credential/handler/CreateCredentialHandler.kt" to true,
            "ui/PivActivity.kt" to false,
        )

        const val PEER = "bb22bb22bb22bb22bb22bb22bb22bb22bb22bb22bb22bb22bb22bb22bb22bb22"

        val binding = SessionBindingProvider {
            SessionBinding(ByteArray(32) { 1 }, ByteArray(32) { 2 }, ByteArray(0))
        }
    }
}
