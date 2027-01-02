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

package com.automatethethings.xkey.crypto

import android.app.Activity
import android.app.Instrumentation
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.os.Build
import android.os.Bundle
import android.security.keystore.KeyInfo
import android.security.keystore.UserNotAuthenticatedException
import androidx.core.content.ContextCompat
import androidx.credentials.CreatePublicKeyCredentialRequest
import androidx.credentials.exceptions.CreateCredentialUnknownException
import androidx.credentials.exceptions.GetCredentialCancellationException
import androidx.credentials.provider.PendingIntentHandler
import androidx.credentials.provider.ProviderCreateCredentialRequest
import androidx.lifecycle.Lifecycle
import androidx.test.core.app.ActivityScenario
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import androidx.test.uiautomator.By
import androidx.test.uiautomator.UiDevice
import androidx.test.uiautomator.Until
import com.automatethethings.xkey.auth.NotificationKeys
import com.automatethethings.xkey.auth.PromptOwnership
import com.automatethethings.xkey.credential.AuthenticatorData
import com.automatethethings.xkey.credential.CredentialRequestFixtures
import com.automatethethings.xkey.credential.parseAttestationObject
import com.automatethethings.xkey.credential.ui.CredentialSelectorActivity
import com.automatethethings.xkey.storage.XKeyDatabase
import com.automatethethings.xkey.storage.entity.CredentialMetadataEntity
import com.automatethethings.xkey.storage.entity.KeyEntity
import com.automatethethings.xkey.ui.CryptoSigningActivity
import com.automatethethings.xkey.ui.KeyDetailActivity
import io.mockk.every
import io.mockk.mockk
import io.mockk.mockkObject
import io.mockk.unmockkAll
import kotlinx.coroutines.runBlocking
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Assume.assumeTrue
import org.junit.Before
import org.junit.FixMethodOrder
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.junit.runners.MethodSorters
import java.security.KeyFactory
import java.security.KeyStore
import java.security.PrivateKey
import java.security.SecureRandom
import java.security.Signature
import java.security.SignatureException
import java.security.cert.X509Certificate
import java.util.UUID
import java.util.concurrent.CountDownLatch

/**
 * Person-present tests: each path where xkey asks for a Class 3 biometric and
 * then goes on, driven end to end with a real fingerprint.
 *
 * Nothing here runs unattended. Every test is skipped (an assumption, not a
 * failure) unless the run passes `-e xkey.personPresent true`, and skipped
 * again when no Class 3 biometric is enrolled. No CI workflow passes the
 * argument. The tests never enroll or remove a biometric and change no
 * setting; each removes the Keystore keys and database rows it made.
 *
 * Run, with the phone unlocked and in hand:
 *
 * ```
 * adb shell am instrument -w -e class com.automatethethings.xkey.crypto.FingerprintPresentDeviceTest -e xkey.personPresent true com.automatethethings.xkey.debug.test/com.automatethethings.xkey.XKeyTestRunner
 * ```
 *
 * The console (and logcat tag `XKeyPersonPresent`) announces each step before
 * its prompt appears. A step waits at most 60 s for the touch, then fails
 * naming the step.
 *
 * | Test | Path | Needs | Touches |
 * |------|------|-------|---------|
 * | t1 | user-verification key signs through CryptoSigningActivity | any API | 1 fingerprint |
 * | t2 | passkey create, userVerification required, via the selector | API 34+ | 1 fingerprint |
 * | t3 | passkey sign-in, userVerification required, via the selector | API 34+ | 1 fingerprint |
 * | t4 | malformed create refused after the selector's prompt | API 34+ | 1 fingerprint |
 * | t5 | passkey sign-in cancelled at the signing prompt | API 34+ | none (the test presses Cancel), else 1 tap |
 *
 * A whole session: 4 fingerprints and at most 1 tap. Each test also needs a
 * Class 3 fingerprint enrolled.
 *
 * Use the fingerprint at every fingerprint step, never the PIN: at t2 and t4
 * the prompt also offers the screen lock, which would prove a different path.
 * At t5 do not touch the sensor.
 */
@RunWith(AndroidJUnit4::class)
@FixMethodOrder(MethodSorters.NAME_ASCENDING)
class FingerprintPresentDeviceTest {

    @get:Rule
    val shippedBrowserList = CredentialRequestFixtures.ShippedBrowserList()

    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val context: Context = instrumentation.targetContext

    /** Keystore aliases this test made, deleted in [tearDown]. */
    private val aliases = mutableListOf<String>()

    /** Passkeys this test made or seeded, deleted with their rows in [tearDown]. */
    private val createdCredentials = mutableListOf<String>()

    private val keystoreManager by lazy { KeystoreManager(context) }
    private val database by lazy { XKeyDatabase.getInstance(context) }

    private var receiver: BroadcastReceiver? = null
    private var heldPrompt: String? = null

    @Before
    fun setUp() {
        PersonPresent.assumePersonPresent()
        PersonPresent.assumeStrongBiometricEnrolled(context)
    }

    @After
    fun tearDown() {
        unmockkAll()
        receiver?.let { context.unregisterReceiver(it) }
        receiver = null
        heldPrompt?.let { PromptOwnership.process.end(it) }
        heldPrompt = null
        createdCredentials.forEach { credentialId ->
            keystoreManager.deleteKey(credentialId, UserKeyKind.CREDENTIAL)
            runBlocking {
                database.credentialMetadataDao().deleteByCredentialId(credentialId)
                database.keyDao().deleteByKeyId(credentialId)
            }
        }
        createdCredentials.clear()
        val keyStore = keyStore()
        aliases.forEach { alias ->
            if (keyStore.containsAlias(alias)) keyStore.deleteEntry(alias)
        }
        aliases.clear()
    }

    // ---------------------------------------------------------------------
    // T1: the user-verification key
    // ---------------------------------------------------------------------

    /**
     * A user-verification key signs only after a fingerprint, through the
     * activity `Handler.promptWithUserVerificationKey` reaches by way of
     * `BiometricActivityLauncher.requestCryptoSignature`.
     *
     * The key is minted under a test alias with the production key spec, so
     * the app's own user-verification key is never touched.
     */
    @Test
    fun t1_userVerificationKeySignsThroughCryptoSigningActivity() {
        val alias = "xkey-person-present-uv-${UUID.randomUUID()}"
        aliases += alias
        val uvk = KeystoreUserVerificationKey(context, alias)
        val leaf = uvk.chain().first() as X509Certificate

        val attestation = parseAttestation(leaf)
        assertArrayEquals(
            "the attestation challenge must be the verify-user constant",
            "xkey-user-verification-v1".toByteArray(Charsets.US_ASCII),
            field(attestation, "challenge") as ByteArray?
        )
        assertFalse(
            "the hardware-enforced list must not carry noAuthRequired",
            field(attestation, "noAuthRequired") as Boolean
        )
        assertEquals(
            "the hardware-enforced userAuthType must be biometric",
            "Fingerprint",
            field(attestation, "userAuthType")
        )
        val authTimeout = field(attestation, "authTimeout") as Int?
        assertTrue(
            "authTimeout must be absent or 0 (per use), got $authTimeout",
            authTimeout == null || authTimeout == 0
        )

        val dataHash = java.security.MessageDigest.getInstance("SHA-256")
            .digest("xkey-person-present-t1".toByteArray())
        val requestId = UUID.randomUUID().toString()
        val result = CountDownLatch(1)
        var outcome: Intent? = null
        receiver = object : BroadcastReceiver() {
            override fun onReceive(context: Context, intent: Intent) {
                if (intent.getStringExtra(CryptoSigningActivity.EXTRA_REQUEST_ID) == requestId) {
                    outcome = intent
                    result.countDown()
                }
            }
        }.also {
            ContextCompat.registerReceiver(
                context,
                it,
                IntentFilter(CryptoSigningActivity.ACTION_CRYPTO_SIGNING_RESULT),
                ContextCompat.RECEIVER_NOT_EXPORTED
            )
        }
        holdTheScreen(requestId)

        val step = PersonPresent.announce(1, TOTAL_STEPS, "touch the sensor (user-verification key)")
        ActivityScenario.launch<CryptoSigningActivity>(
            CryptoSigningActivity.createIntent(
                context,
                requestId,
                "user-verification",
                java.util.Base64.getEncoder().encodeToString(dataHash),
                "Verify it's you",
                step,
                keyAlias = alias
            )
        ).use {
            PersonPresent.awaitTouch(result, 1, "fingerprint")
        }

        val intent = requireNotNull(outcome)
        assertTrue(
            "signing must succeed: ${intent.getStringExtra(CryptoSigningActivity.EXTRA_ERROR_CODE)} " +
                "${intent.getStringExtra(CryptoSigningActivity.EXTRA_ERROR_MESSAGE)}",
            intent.getBooleanExtra(CryptoSigningActivity.EXTRA_SUCCESS, false)
        )
        val signature = java.util.Base64.getDecoder().decode(
            requireNotNull(intent.getStringExtra(CryptoSigningActivity.EXTRA_SIGNATURE)) {
                "a successful result must carry the signature"
            }
        )
        val verifier = Signature.getInstance("SHA256withECDSA").apply {
            initVerify(leaf.publicKey)
            update(dataHash)
        }
        assertTrue("the signature must verify under the attested key", verifier.verify(signature))

        // The fingerprint authorised that one operation and nothing after it.
        assertUnauthenticatedSignatureRefused("t1") { uvk.initSignature() }
    }

    // ---------------------------------------------------------------------
    // T2 to T5: passkeys through the credential selector
    // ---------------------------------------------------------------------

    /**
     * A passkey create with `userVerification: required` through
     * [CredentialSelectorActivity]: one fingerprint at the selector's prompt
     * mints a per-use, biometric-bound key and stores one credential.
     */
    @Test
    fun t2_passkeyCreateWithRequiredVerification() {
        assumeCredentialProviderApi()
        val json = CredentialRequestFixtures.createRequestJson(
            RP_ID,
            userVerification = "required",
            residentKey = "required"
        )
        val request = CredentialRequestFixtures.providerCreateRequest(json)
        mockkObject(PendingIntentHandler)
        every { PendingIntentHandler.retrieveProviderCreateCredentialRequest(any()) } returns request
        val before = storedCredentials()

        PersonPresent.announce(2, TOTAL_STEPS, "touch the sensor, not the PIN (passkey create)")
        val result = runSelector(
            2,
            "fingerprint",
            selector(CredentialSelectorActivity.ACTION_CREATE_CREDENTIAL, requestJson = json)
        )

        assertEquals(
            "the create must succeed: ${errorStrings(result, CREATE_MARKER)}",
            Activity.RESULT_OK,
            result.resultCode
        )
        val response = JSONObject(requireNotNull(responseJson(result)) { "the result must carry a credential" })
        val credentialId = response.getString("id")
        createdCredentials += credentialId
        val attestation = parseAttestationObject(
            CredentialRequestFixtures.decodeUrl(response.getJSONObject("response").getString("attestationObject"))
        )
        val authData = AuthenticatorData(attestation.authData)
        assertTrue("a registration must carry attested credential data", authData.attestedCredentialData)
        assertTrue("a required verification must set UV", authData.userVerified)
        assertArrayEquals(
            "the attested credential id must be the returned one",
            CredentialRequestFixtures.decodeUrl(credentialId),
            authData.credentialId
        )
        assertEquals("exactly one credential row must be stored", before + 1, storedCredentials())

        val policy = runBlocking { database.keyDao().getByKeyId(credentialId) }
        assertNotNull("the key's policy row must be stored", policy)
        assertTrue("the key must be biometric-bound", policy!!.biometricRequired)
        assertEquals("the key must verify per use", 0, policy.authDurationSeconds)

        val info = keyInfo(credentialId)
        assertTrue("the Keystore key must require user authentication", info.isUserAuthenticationRequired)
        @Suppress("DEPRECATION")
        assertEquals(
            "the Keystore key must authenticate per use (validity 0)",
            0,
            info.userAuthenticationValidityDurationSeconds
        )
    }

    /**
     * A passkey sign-in with `userVerification: required` through
     * [CredentialSelectorActivity]: one fingerprint at the signing prompt
     * returns an assertion that verifies, carries UV and advances the count;
     * a sign afterwards with no prompt is refused.
     */
    @Test
    fun t3_passkeySignInWithRequiredVerification() {
        assumeCredentialProviderApi()
        val credentialId = seedPerUseCredential()
        val json = CredentialRequestFixtures.getRequestJson(
            RP_ID,
            userVerification = "required",
            allowCredentialIds = listOf(credentialId)
        )
        val request = CredentialRequestFixtures.providerGetRequest(json)
        mockkObject(PendingIntentHandler)
        every { PendingIntentHandler.retrieveProviderGetCredentialRequest(any()) } returns request

        PersonPresent.announce(3, TOTAL_STEPS, "touch the sensor (passkey sign-in)")
        val result = runSelector(
            3,
            "fingerprint",
            selector(CredentialSelectorActivity.ACTION_GET_CREDENTIAL, credentialId, json)
        )

        assertEquals(
            "the sign-in must succeed: ${errorStrings(result, GET_MARKER)}",
            Activity.RESULT_OK,
            result.resultCode
        )
        val response = JSONObject(requireNotNull(responseJson(result)) { "the result must carry an assertion" })
            .getJSONObject("response")
        val authDataBytes = CredentialRequestFixtures.decodeUrl(response.getString("authenticatorData"))
        val signature = CredentialRequestFixtures.decodeUrl(response.getString("signature"))
        val authData = AuthenticatorData(authDataBytes)
        assertTrue("a required verification must set UV", authData.userVerified)
        assertTrue("the sign count must advance past the seeded 0", authData.signCount > 0)
        assertTrue("the stored sign count must advance", storedSignCount(credentialId) > 0)

        val verifier = Signature.getInstance("SHA256withECDSA").apply {
            initVerify(requireNotNull(keystoreManager.getPublicKey(credentialId, UserKeyKind.CREDENTIAL)))
            update(authDataBytes + CredentialRequestFixtures.BROWSER_CLIENT_DATA_HASH)
        }
        assertTrue("the assertion must verify over authData || clientDataHash", verifier.verify(signature))

        // The fingerprint authorised that one signature and nothing after it.
        val privateKey = keyStore().getKey(aliasOf(credentialId), null) as PrivateKey
        assertUnauthenticatedSignatureRefused("t3") {
            Signature.getInstance("SHA256withECDSA").apply { initSign(privateKey) }
        }
    }

    /**
     * A create whose request JSON does not parse, past a real verification:
     * the fingerprint at the selector's prompt is accepted, then the create
     * handler refuses the request with the malformed-request error and stores
     * nothing. The truncated-request variant stays unattended in
     * CredentialSelectorErrorPathTest; it would cost another touch here.
     */
    @Test
    fun t4_garbledCreateRefusedAfterVerification() {
        assumeCredentialProviderApi()
        val option = mockk<CreatePublicKeyCredentialRequest>(relaxed = true) {
            every { requestJson } returns GARBLED_JSON
            every { clientDataHash } returns CredentialRequestFixtures.BROWSER_CLIENT_DATA_HASH
        }
        val request = ProviderCreateCredentialRequest(option, CredentialRequestFixtures.privilegedBrowserOn(RP_ID))
        mockkObject(PendingIntentHandler)
        every { PendingIntentHandler.retrieveProviderCreateCredentialRequest(any()) } returns request
        val before = storedCredentials()

        PersonPresent.announce(4, TOTAL_STEPS, "touch the sensor (malformed create, expected to be refused)")
        val result = runSelector(
            4,
            "fingerprint",
            selector(CredentialSelectorActivity.ACTION_CREATE_CREDENTIAL, requestJson = GARBLED_JSON)
        )

        assertEquals(Activity.RESULT_CANCELED, result.resultCode)
        val errors = errorStrings(result, CREATE_MARKER)
        assertTrue(
            "expected ${CreateCredentialUnknownException().type}, found $errors",
            errors.contains(CreateCredentialUnknownException().type)
        )
        assertTrue(
            "expected the malformed-request error, found $errors",
            errors.any { it.contains(MALFORMED_JSON_ERROR) }
        )
        assertNoCredentialInResult(result)
        assertEquals("no credential row may be written", before, storedCredentials())
    }

    /**
     * A passkey sign-in cancelled at the signing prompt: the selector answers
     * with the user-cancelled error and signs nothing. The count was taken
     * before the prompt opened, so it may show a gap of at most one.
     * The test presses Cancel itself, finding the button again if the prompt
     * redraws; only when every attempt fails does it ask for one tap.
     */
    @Test
    fun t5_passkeySignInCancelledAtThePrompt() {
        assumeCredentialProviderApi()
        val credentialId = seedPerUseCredential()
        val json = CredentialRequestFixtures.getRequestJson(
            RP_ID,
            userVerification = "required",
            allowCredentialIds = listOf(credentialId)
        )
        val request = CredentialRequestFixtures.providerGetRequest(json)
        mockkObject(PendingIntentHandler)
        every { PendingIntentHandler.retrieveProviderGetCredentialRequest(any()) } returns request
        val device = UiDevice.getInstance(instrumentation)
        val countBefore = storedSignCount(credentialId)

        PersonPresent.announce(5, TOTAL_STEPS, "do not touch the sensor; the test presses Cancel")
        val scenario = ActivityScenario.launchActivityForResult<CredentialSelectorActivity>(
            selector(CredentialSelectorActivity.ACTION_GET_CREDENTIAL, credentialId, json)
        )
        try {
            PersonPresent.awaitTouch(5, "signing prompt") {
                device.hasObject(By.text(SIGN_IN_PROMPT_TITLE))
            }
            // The system prompt can redraw between the find and the click, which
            // leaves the found button stale; each attempt finds it again.
            var pressed = false
            for (attempt in 1..3) {
                val cancel = device.wait(Until.findObject(By.text(CANCEL_BUTTON)), CANCEL_FIND_TIMEOUT_MS)
                    ?: continue
                try {
                    cancel.click()
                    pressed = true
                    break
                } catch (stale: androidx.test.uiautomator.StaleObjectException) {
                    PersonPresent.note("t5: $CANCEL_BUTTON went stale on attempt $attempt; finding it again")
                }
            }
            if (pressed) {
                PersonPresent.note("t5: pressed $CANCEL_BUTTON on the prompt")
            } else {
                PersonPresent.announce(5, TOTAL_STEPS, "tap $CANCEL_BUTTON on the prompt")
            }
            PersonPresent.awaitTouch(5, "tap on $CANCEL_BUTTON") {
                scenario.state == Lifecycle.State.DESTROYED
            }
            val result = scenario.result

            assertEquals(Activity.RESULT_CANCELED, result.resultCode)
            val errors = errorStrings(result, GET_MARKER)
            assertTrue(
                "expected ${GetCredentialCancellationException(CANCELLED_ERROR).type}, found $errors",
                errors.contains(GetCredentialCancellationException(CANCELLED_ERROR).type)
            )
            assertTrue("expected '$CANCELLED_ERROR', found $errors", errors.any { it.contains(CANCELLED_ERROR) })
            assertNoCredentialInResult(result)
            // The count is taken before the prompt opens, so a cancel may leave a
            // gap of one; a relying party accepts a gap, and nothing was signed.
            val countAfter = storedSignCount(credentialId)
            assertTrue(
                "a cancelled sign-in may leave a gap of at most one (count before $countBefore), was $countAfter",
                countAfter in countBefore..countBefore + 1
            )
        } finally {
            scenario.close()
        }
    }

    // ---------------------------------------------------------------------
    // Helpers
    // ---------------------------------------------------------------------

    /**
     * CryptoSigningActivity refuses a request whose prompt turn is not held,
     * so take the turn the production launcher would have taken.
     */
    private fun holdTheScreen(requestId: String) {
        val key = NotificationKeys.signature(requestId)
        PromptOwnership.process.enqueue(
            key,
            PromptOwnership.Kind.CRYPTO_SIGNING,
            clock = kotlinx.coroutines.CoroutineScope(kotlinx.coroutines.Job()),
            onQueueExpired = {}
        ) {}
        heldPrompt = key
    }

    /**
     * Runs `initSign`, `update` and `sign` with no authentication and asserts
     * one of them is refused for want of it. A signature produced here is the
     * failure. Logs which step refused, since devices differ.
     */
    private fun assertUnauthenticatedSignatureRefused(test: String, init: () -> Signature) {
        var step = "initSign"
        try {
            val signature = init()
            step = "update"
            signature.update(ByteArray(32))
            step = "sign"
            signature.sign()
        } catch (e: Exception) {
            PersonPresent.note("$test: a sign with no prompt was refused at $step with ${describe(e)}")
            assertRefusedForWantOfAuthentication(step, e)
            return
        }
        fail("$test: the key signed with no biometric authentication")
    }

    private fun assertRefusedForWantOfAuthentication(step: String, e: Throwable) {
        if (step == "initSign") {
            val cause = if (e is SigningException) e.cause else e
            assertTrue(
                "initSign must refuse with UserNotAuthenticatedException, got ${describe(e)}",
                cause is UserNotAuthenticatedException
            )
            return
        }
        assertTrue(
            "$step must refuse with SignatureException or KeyStoreException, got ${describe(e)}",
            e is SignatureException || e is java.security.KeyStoreException ||
                e.javaClass.name == "android.security.KeyStoreException"
        )
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            val keystoreCause = generateSequence(e) { it.cause }
                .filterIsInstance<android.security.KeyStoreException>()
                .firstOrNull()
            if (keystoreCause != null) {
                assertEquals(
                    "Keystore must refuse for want of user authentication",
                    android.security.KeyStoreException.ERROR_USER_AUTHENTICATION_REQUIRED,
                    keystoreCause.numericErrorCode
                )
            }
        }
    }

    private fun describe(e: Throwable): String =
        generateSequence(e) { it.cause }.joinToString(" <- ") { "${it.javaClass.name}(${it.message})" }

    /** The leaf's KeyDescription, read by the app's own attestation parser. */
    private fun parseAttestation(leaf: X509Certificate): Any {
        var activity: KeyDetailActivity? = null
        instrumentation.runOnMainSync { activity = KeyDetailActivity() }
        val method = KeyDetailActivity::class.java.getDeclaredMethod(
            "parseAttestationExtension", X509Certificate::class.java
        )
        method.isAccessible = true
        val parsed = method.invoke(activity, leaf)
        assertNotNull("the leaf must carry a parseable attestation extension", parsed)
        return parsed!!
    }

    private fun field(target: Any, name: String): Any? {
        val field = target.javaClass.getDeclaredField(name)
        field.isAccessible = true
        return field.get(target)
    }

    private fun assumeCredentialProviderApi() {
        assumeTrue(
            "the credential provider entry points need API 34",
            Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE
        )
    }

    private fun selector(action: String, credentialId: String? = null, requestJson: String? = null): Intent =
        Intent(context, CredentialSelectorActivity::class.java).apply {
            this.action = action
            credentialId?.let { putExtra(CredentialSelectorActivity.EXTRA_CREDENTIAL_ID, it) }
            requestJson?.let { putExtra(CredentialSelectorActivity.EXTRA_REQUEST_JSON, it) }
        }

    /** Launches the selector and waits, bounded, for the person to answer its prompt. */
    private fun runSelector(step: Int, touch: String, intent: Intent): Instrumentation.ActivityResult {
        val scenario = ActivityScenario.launchActivityForResult<CredentialSelectorActivity>(intent)
        try {
            PersonPresent.awaitTouch(step, touch) { scenario.state == Lifecycle.State.DESTROYED }
            return scenario.result
        } finally {
            scenario.close()
        }
    }

    /**
     * Seeds a passkey for [RP_ID] whose key verifies per use (validity 0,
     * biometric-bound), with its metadata and policy rows, so the sign-in
     * prompts once with the key's own CryptoObject.
     */
    private fun seedPerUseCredential(): String = runBlocking {
        val credentialId = CredentialRequestFixtures.encodeUrl(
            ByteArray(32).also { SecureRandom().nextBytes(it) }
        )
        createdCredentials += credentialId
        val cose = keystoreManager.generateKeyWithAuthDuration(
            credentialId = credentialId,
            authDurationSeconds = 0,
            requireStrongBox = false
        )
        database.credentialMetadataDao().insert(
            CredentialMetadataEntity(
                credentialId = credentialId,
                rpId = RP_ID,
                rpName = RP_NAME,
                userId = USER_ID,
                userName = USER_NAME,
                userDisplayName = USER_DISPLAY_NAME,
                publicKeyCose = cose,
                signCount = 0,
                isDiscoverable = true
            )
        )
        database.keyDao().insert(
            KeyEntity(
                keyId = credentialId,
                keyType = "fido2",
                algorithm = "ES256",
                label = RP_NAME,
                publicKeyCose = cose,
                keySizeBits = 256,
                biometricRequired = true,
                authDurationSeconds = 0,
                source = "local",
                rpId = RP_ID,
                rpName = RP_NAME,
                userId = USER_ID,
                userName = USER_NAME,
                userDisplayName = USER_DISPLAY_NAME,
                isDiscoverable = true,
                signCount = 0
            )
        )
        credentialId
    }

    private fun storedCredentials(): Int = runBlocking { database.credentialMetadataDao().countAll() }

    /** The larger of the two stored counts, so the test holds whichever row the handler advances. */
    private fun storedSignCount(credentialId: String): Long = runBlocking {
        val metadata = database.credentialMetadataDao().getByCredentialId(credentialId)?.signCount ?: 0L
        val policy = database.keyDao().getByKeyId(credentialId)?.signCount ?: 0L
        maxOf(metadata.toLong(), policy.toLong())
    }

    private fun keyStore(): KeyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }

    /** The Keystore alias holding [credentialId]'s key, found by its public key. */
    private fun aliasOf(credentialId: String): String {
        val publicKey = requireNotNull(keystoreManager.getPublicKey(credentialId, UserKeyKind.CREDENTIAL)) {
            "no Keystore key for $credentialId"
        }
        val keyStore = keyStore()
        return keyStore.aliases().toList().first { keyStore.getCertificate(it)?.publicKey == publicKey }
    }

    private fun keyInfo(credentialId: String): KeyInfo {
        val key = keyStore().getKey(aliasOf(credentialId), null) as PrivateKey
        return KeyFactory.getInstance(key.algorithm, ANDROID_KEYSTORE).getKeySpec(key, KeyInfo::class.java)
    }

    /**
     * The registration or assertion JSON `PendingIntentHandler` stored in a
     * successful result: the first JSON text found under a response key.
     */
    private fun responseJson(result: Instrumentation.ActivityResult): String? {
        val extras = result.resultData?.extras ?: return null
        return extras.keySet().filter { it.contains(RESPONSE) }.firstNotNullOfOrNull { findJson(extras.get(it)) }
    }

    @Suppress("DEPRECATION")
    private fun findJson(value: Any?): String? = when {
        value is String -> value.takeIf { it.trimStart().startsWith("{") }
        value is Bundle -> value.keySet().firstNotNullOfOrNull { findJson(value.get(it)) }
        value is android.credentials.CreateCredentialResponse -> findJson(value.data)
        value is android.credentials.GetCredentialResponse -> findJson(value.credential.data)
        else -> null
    }

    /** The error type and message stored for [marker]'s operation. */
    private fun errorStrings(result: Instrumentation.ActivityResult, marker: String): List<String> {
        val extras = result.resultData?.extras ?: return emptyList()
        return extras.keySet().filter { it.contains(marker) && it.contains(EXCEPTION) }.flatMap { key ->
            @Suppress("DEPRECATION")
            when (val value = extras.get(key)) {
                is android.credentials.CreateCredentialException -> listOfNotNull(value.type, value.message)
                is android.credentials.GetCredentialException -> listOfNotNull(value.type, value.message)
                is Bundle -> value.keySet().mapNotNull { value.getString(it) }
                null -> emptyList()
                else -> listOf(value.toString())
            }
        }
    }

    private fun assertNoCredentialInResult(result: Instrumentation.ActivityResult) {
        val keys = result.resultData?.extras?.keySet()?.toSet() ?: emptySet()
        assertFalse("an error result must not carry a credential: $keys", keys.any { it.contains(RESPONSE) })
    }

    private companion object {
        const val ANDROID_KEYSTORE = "AndroidKeyStore"

        /** Prompts in a whole session, for the step announcements. */
        const val TOTAL_STEPS = 5

        const val CREATE_MARKER = "CREATE"
        const val GET_MARKER = "GET"
        const val EXCEPTION = "EXCEPTION"
        const val RESPONSE = "RESPONSE"

        const val RP_ID = "example.com"
        const val RP_NAME = "Fixture RP"
        const val USER_ID = "dXNlci1pZA"
        const val USER_NAME = "user@example.com"
        const val USER_DISPLAY_NAME = "Fixture User"
        const val GARBLED_JSON = "{\"rpId\":\"example.com\",\"challenge\":"

        // What the selector and the get handler show and answer
        // (CredentialSelectorActivity, GetCredentialHandler, BiometricHelper).
        const val MALFORMED_JSON_ERROR = "Invalid request: Failed to parse request JSON"
        const val CANCELLED_ERROR = "User cancelled"
        const val SIGN_IN_PROMPT_TITLE = "Sign In"
        const val CANCEL_BUTTON = "Cancel"
        const val CANCEL_FIND_TIMEOUT_MS = 5_000L
    }
}
