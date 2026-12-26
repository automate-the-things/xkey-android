/*
 * Copyright (c) 2025 Jeremy Hahn
 * Copyright (c) 2025 Automate The Things, LLC
 *
 * This file is part of xKey.
 *
 * xKey is dual-licensed:
 *
 * 1. GNU Affero General Public License v3.0 (AGPL-3.0)
 *    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
 *
 * 2. Commercial License
 *    Contact licensing@automatethethings.com for commercial licensing options.
 */
package com.automatethethings.xkey.protocol

import android.content.Context
import android.util.Base64
import android.util.Log
import androidx.annotation.StringRes
import com.automatethethings.xkey.R
import com.automatethethings.xkey.ble.BleClient
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import org.json.JSONObject
import java.security.SecureRandom

/**
 * Asks a paired laptop/desktop about itself (`remote.attestDevice`).
 *
 * When the user clicks "Re-attest" on a paired device, this class:
 * 1. Generates a challenge nonce
 * 2. Sends `remote.attestDevice` to the laptop
 * 3. Checks that the reply is well formed and repeats this request's nonce
 *
 * Any desktop can give such a reply, so it shows that the desktop answered and
 * nothing about its state. The result says so, and there is nothing in it to
 * store.
 */
class AttestationHelper(private val context: Context) {

    companion object {
        private const val TAG = "AttestationHelper"
        private const val METHOD_REMOTE_ATTEST_DEVICE = "remote.attestDevice"
        private const val JSONRPC_VERSION = "2.0"
        private const val NONCE_SIZE = 32
        private const val BASE64_FLAGS = Base64.NO_WRAP
    }

    private val secureRandom = SecureRandom()

    /**
     * Asks the laptop on [client] about itself. A refused, malformed or stale
     * reply and a lost link are a [AttestationResult.Failure]; cancellation is
     * passed on.
     */
    suspend fun requestLaptopAttestation(client: BleClient): AttestationResult {
        try {
            // Generate challenge nonce
            val nonce = ByteArray(NONCE_SIZE)
            secureRandom.nextBytes(nonce)
            Log.d(TAG, "Generated challenge nonce: ${nonce.size} bytes")

            // Build remote.attestDevice request
            val params = JSONObject().apply {
                put("nonce", Base64.encodeToString(nonce, BASE64_FLAGS))
            }

            val request = JSONObject().apply {
                put("jsonrpc", JSONRPC_VERSION)
                put("id", System.currentTimeMillis())
                put("method", METHOD_REMOTE_ATTEST_DEVICE)
                put("params", params)
            }

            Log.d(TAG, "Sending remote.attestDevice request to laptop")
            val responseBytes = client.sendRequest(request.toString().toByteArray(Charsets.UTF_8))
            val response = JSONObject(String(responseBytes, Charsets.UTF_8))

            // Check for error
            if (response.has("error")) {
                val error = response.getJSONObject("error")
                val message = error.optString("message", "Unknown error")
                Log.e(TAG, "Laptop attestation request failed: $message")
                return AttestationResult.Failure(message)
            }

            // Parse result
            val result = response.getJSONObject("result")

            // The reply must answer this request
            val returnedNonce = Base64.decode(result.getString("nonce"), BASE64_FLAGS)
            if (!returnedNonce.contentEquals(nonce)) {
                Log.e(TAG, "Nonce mismatch - possible replay attack")
                return AttestationResult.Failure("Nonce mismatch - attestation rejected")
            }

            val format = result.getString("format")
            val securityLevel = result.getString("securityLevel")

            // A leaf certificate that does not parse makes the reply malformed.
            val certChainArray = result.optJSONArray("certificateChain")
            if (certChainArray != null && certChainArray.length() > 0) {
                AttestedKeyFingerprint.hexOf(Base64.decode(certChainArray.getString(0), BASE64_FLAGS))
            }

            Log.i(TAG, "Laptop answered, nothing in it can be checked: it reports " +
                "format=$format, securityLevel=$securityLevel")

            return AttestationResult.NotVerified(R.string.desktop_trust_answered_not_verified)
        } catch (e: Exception) {
            // The client wraps a cancelled wait in its own exception.
            currentCoroutineContext().ensureActive()
            if (e is CancellationException) throw e
            Log.e(TAG, "Laptop attestation request failed", e)
            return AttestationResult.Failure(e.message ?: "Unknown error")
        }
    }

    /**
     * What came of asking a desktop about itself. There is no result for a
     * verified desktop: the reply carries nothing this phone can verify.
     */
    sealed class AttestationResult {
        /**
         * The desktop answered this request, and this phone could not verify
         * the answer. [reasonRes] is the text a screen shows for it.
         */
        data class NotVerified(@StringRes val reasonRes: Int) : AttestationResult()

        /**
         * The desktop could not be asked, refused, or its reply is malformed
         * or answers another request.
         */
        data class Failure(val reason: String) : AttestationResult()
    }
}
