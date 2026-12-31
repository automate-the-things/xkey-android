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

package com.automatethethings.xkey.credential

import android.content.pm.PackageManager
import android.content.pm.SigningInfo
import android.os.Bundle
import android.util.Base64
import androidx.credentials.CreatePublicKeyCredentialRequest
import androidx.credentials.GetPublicKeyCredentialOption
import androidx.credentials.provider.BeginCreatePublicKeyCredentialRequest
import androidx.credentials.provider.BeginGetCredentialOption
import androidx.credentials.provider.BeginGetCredentialRequest
import androidx.credentials.provider.BeginGetPublicKeyCredentialOption
import androidx.credentials.provider.CallingAppInfo
import androidx.credentials.provider.ProviderCreateCredentialRequest
import androidx.credentials.provider.ProviderGetCredentialRequest
import androidx.test.platform.app.InstrumentationRegistry
import com.automatethethings.xkey.credential.handler.BrowserAllowlist
import io.mockk.every
import io.mockk.mockkObject
import io.mockk.unmockkObject
import org.json.JSONArray
import org.json.JSONObject
import org.junit.rules.ExternalResource
import java.security.MessageDigest

/**
 * Builders for the WebAuthn request shapes the credential provider receives.
 *
 * `ProviderCreateCredentialRequest`, `ProviderGetCredentialRequest` and
 * `CallingAppInfo` all have public constructors in androidx.credentials 1.3.0,
 * so a test can hand the handlers exactly what the framework would — including
 * the two cases that decide whether a ceremony is allowed at all: a caller with
 * no verified web origin, and a caller claiming an origin it is not privileged
 * to use.
 */
object CredentialRequestFixtures {

    /** COSE identifier for ES256, the only algorithm this authenticator mints. */
    const val COSE_ES256 = -7

    /** An RS256-only request, which this authenticator must refuse. */
    const val COSE_RS256 = -257

    /** Whether a [ShippedBrowserList] is in force for the running test. */
    private var browserListIsPutBack = false

    /**
     * Puts the shipped browser list back after every test, passed or failed,
     * so no later test in the process sees the one [privilegedBrowserOn] set.
     * It runs after the class's own `@After` methods and releases nothing but
     * the list. Every class that uses these fixtures takes it:
     *
     * ```
     * @get:Rule
     * val shippedBrowserList = CredentialRequestFixtures.ShippedBrowserList()
     * ```
     */
    class ShippedBrowserList : ExternalResource() {
        override fun before() {
            browserListIsPutBack = true
        }

        override fun after() {
            browserListIsPutBack = false
            unmockkObject(BrowserAllowlist)
        }
    }

    /**
     * A caller with no origin at all — an ordinary app. `getOrigin` returns
     * null for it, which the handlers must treat as "refuse", not as
     * "invent https://<rpId>".
     */
    fun appWithoutOrigin(packageName: String = "com.example.testcaller"): CallingAppInfo =
        CallingAppInfo(packageName, SigningInfo())

    /**
     * A caller that claims a web origin but is not on the privileged browser
     * allowlist. `getOrigin(allowlist)` throws for it, exercising the handlers'
     * origin-verification failure branch.
     */
    fun unprivilegedAppClaimingOrigin(
        packageName: String = "com.example.fakebrowser",
        origin: String = "https://not-my-site.example.com"
    ): CallingAppInfo = CallingAppInfo(packageName, SigningInfo(), origin)

    /**
     * A privileged browser that Android verified to be on `https://<rpId>`:
     * the only caller whose own `clientDataHash` the handlers accept, and the
     * caller every successful ceremony needs. A browser is known by its package
     * and signing certificate. The caller here carries the certificate that
     * signed the running test package, as the device's package manager reports
     * it, and the shipped browser list is replaced with one that names
     * [packageName] with that certificate, made by the code that makes the
     * shipped list. The library's own check then decides, as it does for a
     * real browser. Every call sets the replaced list again, and
     * [ShippedBrowserList] puts the shipped one back after the test; without
     * that rule this refuses to replace it.
     */
    fun privilegedBrowserOn(
        rpId: String,
        packageName: String = "com.android.chrome"
    ): CallingAppInfo {
        check(browserListIsPutBack) {
            "A test that needs a privileged browser takes the rule CredentialRequestFixtures.ShippedBrowserList"
        }
        val signingInfo = testPackageSigningInfo()
        val certificate = signingInfo.apkContentsSigners.first().toByteArray()
        val sha256 = MessageDigest.getInstance("SHA-256").digest(certificate)
            .joinToString("") { "%02X".format(it) }
        val list = BrowserAllowlist.allowlistJson(listOf(packageName to sha256))
        mockkObject(BrowserAllowlist)
        every { BrowserAllowlist.PRIVILEGED_BROWSERS } returns list
        return CallingAppInfo(packageName, signingInfo, "https://$rpId")
    }

    /** How the running test package is signed, from the device's package manager. */
    private fun testPackageSigningInfo(): SigningInfo {
        val context = InstrumentationRegistry.getInstrumentation().context
        val info = context.packageManager
            .getPackageInfo(context.packageName, PackageManager.GET_SIGNING_CERTIFICATES)
        return checkNotNull(info.signingInfo) { "The test package has no signing information" }
    }

    /** The default caller: a privileged browser on [rpId], or no origin when there is none. */
    private fun browserFor(rpId: String?): CallingAppInfo =
        rpId?.takeIf { it.isNotEmpty() }?.let { privilegedBrowserOn(it) } ?: appWithoutOrigin()

    /** A registration request in the shape Chrome/Vanadium send. */
    fun createRequestJson(
        rpId: String,
        rpName: String = "Fixture RP",
        userId: String = "dXNlci1pZA",
        userName: String = "user@example.com",
        userDisplayName: String = "Fixture User",
        challenge: String = "Y2hhbGxlbmdl",
        algorithms: List<Int> = listOf(COSE_ES256),
        userVerification: String? = null,
        residentKey: String? = null,
        excludeCredentialIds: List<String> = emptyList(),
        omitRp: Boolean = false
    ): String = JSONObject().apply {
        put("challenge", challenge)
        if (!omitRp) {
            put("rp", JSONObject().put("id", rpId).put("name", rpName))
        }
        put(
            "user",
            JSONObject()
                .put("id", userId)
                .put("name", userName)
                .put("displayName", userDisplayName)
        )
        put(
            "pubKeyCredParams",
            JSONArray().apply {
                algorithms.forEach { put(JSONObject().put("type", "public-key").put("alg", it)) }
            }
        )
        if (userVerification != null || residentKey != null) {
            put(
                "authenticatorSelection",
                JSONObject().apply {
                    userVerification?.let { put("userVerification", it) }
                    residentKey?.let { put("residentKey", it) }
                }
            )
        }
        if (excludeCredentialIds.isNotEmpty()) {
            put(
                "excludeCredentials",
                JSONArray().apply {
                    excludeCredentialIds.forEach {
                        put(JSONObject().put("type", "public-key").put("id", it))
                    }
                }
            )
        }
    }.toString()

    /** An assertion request in the shape Chrome/Vanadium send. */
    fun getRequestJson(
        rpId: String,
        challenge: String = "Y2hhbGxlbmdl",
        userVerification: String? = null,
        allowCredentialIds: List<String> = emptyList(),
        omitChallenge: Boolean = false
    ): String = JSONObject().apply {
        put("rpId", rpId)
        if (!omitChallenge) {
            put("challenge", challenge)
        }
        userVerification?.let { put("userVerification", it) }
        if (allowCredentialIds.isNotEmpty()) {
            put(
                "allowCredentials",
                JSONArray().apply {
                    allowCredentialIds.forEach {
                        put(JSONObject().put("type", "public-key").put("id", it))
                    }
                }
            )
        }
    }.toString()

    /** Decodes a WebAuthn base64url field. */
    fun decodeUrl(value: String): ByteArray =
        Base64.decode(value, Base64.URL_SAFE or Base64.NO_WRAP or Base64.NO_PADDING)

    /** Encodes bytes the way WebAuthn identifies credentials. */
    fun encodeUrl(value: ByteArray): String =
        Base64.encodeToString(value, Base64.URL_SAFE or Base64.NO_WRAP or Base64.NO_PADDING)

    /**
     * The `clientDataHash` a privileged browser supplies through Credential
     * Manager. The browser, not this provider, authored the client data, so it
     * is taken only from a privileged browser on an origin the rpId is valid
     * for: the handlers verify the caller's origin whether or not it is present.
     */
    val BROWSER_CLIENT_DATA_HASH: ByteArray =
        MessageDigest.getInstance("SHA-256").digest("xkey-fixture-client-data".toByteArray())

    // ---------------------------------------------------------------------
    // Framework request objects
    // ---------------------------------------------------------------------

    /**
     * The final-phase registration request, exactly as
     * `CredentialProviderService` would hand it to the handler.
     *
     * @param clientDataHash non-null models a browser-authored hash; null forces
     *        the provider to author client data itself. Either way the caller
     *        needs a verified origin the rpId is valid for.
     * @param callingAppInfo defaults to a privileged browser on the request's
     *        rp.id (no origin when the request names none).
     */
    fun providerCreateRequest(
        requestJson: String,
        clientDataHash: ByteArray? = BROWSER_CLIENT_DATA_HASH,
        callingAppInfo: CallingAppInfo =
            browserFor(JSONObject(requestJson).optJSONObject("rp")?.optString("id"))
    ): ProviderCreateCredentialRequest = ProviderCreateCredentialRequest(
        CreatePublicKeyCredentialRequest(
            requestJson = requestJson,
            clientDataHash = clientDataHash
        ),
        callingAppInfo
    )

    /** The final-phase assertion request. See [providerCreateRequest]. */
    fun providerGetRequest(
        requestJson: String,
        clientDataHash: ByteArray? = BROWSER_CLIENT_DATA_HASH,
        callingAppInfo: CallingAppInfo = browserFor(JSONObject(requestJson).optString("rpId"))
    ): ProviderGetCredentialRequest = ProviderGetCredentialRequest(
        listOf(
            GetPublicKeyCredentialOption(
                requestJson = requestJson,
                clientDataHash = clientDataHash
            )
        ),
        callingAppInfo
    )

    /** The begin-phase registration request the system UI drives. */
    fun beginCreateRequest(
        requestJson: String,
        callingAppInfo: CallingAppInfo = appWithoutOrigin()
    ): BeginCreatePublicKeyCredentialRequest =
        BeginCreatePublicKeyCredentialRequest(requestJson, callingAppInfo, Bundle())

    /** A single public-key option for the begin-phase assertion request. */
    fun beginGetOption(
        requestJson: String,
        id: String = "fixture-option"
    ): BeginGetPublicKeyCredentialOption =
        BeginGetPublicKeyCredentialOption(Bundle(), id, requestJson)

    /** The begin-phase assertion request the system UI drives. */
    fun beginGetRequest(
        options: List<BeginGetCredentialOption>,
        callingAppInfo: CallingAppInfo = appWithoutOrigin()
    ): BeginGetCredentialRequest = BeginGetCredentialRequest(options, callingAppInfo)
}
