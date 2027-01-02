// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Copyright (c) 2026 Jeremy Hahn
 * Copyright (c) 2026 Automate The Things, LLC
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
package com.automatethethings.xkey.ble.fido

import com.automatethethings.xkey.credential.UserVerificationCompliance
import com.automatethethings.xkey.credential.UserVerificationRequiredException
import com.automatethethings.xkey.credential.UvRequirement
import com.automatethethings.xkey.crypto.CborEncoder
import com.automatethethings.xkey.util.sha256
import java.nio.ByteBuffer
import kotlin.coroutines.cancellation.CancellationException

/** CTAP2 command bytes and status codes (CTAP 2.3, sections 8.1 and 8.2). */
object Ctap2 {
    const val CMD_MAKE_CREDENTIAL = 0x01
    const val CMD_GET_ASSERTION = 0x02
    const val CMD_GET_INFO = 0x04

    const val OK = 0x00
    const val ERR_INVALID_COMMAND = 0x01
    const val ERR_INVALID_PARAMETER = 0x02
    const val ERR_INVALID_LENGTH = 0x03
    const val ERR_CBOR_UNEXPECTED_TYPE = 0x11
    const val ERR_INVALID_CBOR = 0x12
    const val ERR_MISSING_PARAMETER = 0x14
    const val ERR_CREDENTIAL_EXCLUDED = 0x19
    const val ERR_UNSUPPORTED_ALGORITHM = 0x26
    const val ERR_OPERATION_DENIED = 0x27
    const val ERR_UNSUPPORTED_OPTION = 0x2B
    const val ERR_INVALID_OPTION = 0x2C
    const val ERR_KEEPALIVE_CANCEL = 0x2D
    const val ERR_NO_CREDENTIALS = 0x2E
    const val ERR_USER_ACTION_TIMEOUT = 0x2F
    const val ERR_OTHER = 0x7F

    /** COSE algorithm ES256, the only one this authenticator creates. */
    const val ALG_ES256 = -7
}

/**
 * A passkey the backend offers to a BLE client. [selection] is what the
 * backend read about it when it listed it, before any prompt: it signs with
 * that key only, and only while it still holds. The authenticator hands back
 * the same object it was given, never a copy.
 */
class FidoCredential(
    val id: ByteArray,
    val rpId: String,
    val userHandle: ByteArray?,
    val userName: String?,
    val userDisplayName: String?,
    val discoverable: Boolean,
    val selection: FidoCredentialSelection? = null
)

/** A backend's own record of a listed credential, opaque to the authenticator. */
interface FidoCredentialSelection

/** The outcome of asking the phone's user to approve a ceremony. */
enum class UserCheck {
    /** The user passed a biometric or device-credential prompt. */
    VERIFIED,

    /** The user cancelled or failed the prompt. */
    DECLINED,

    /** The prompt closed by itself because nobody answered it in time. */
    TIMED_OUT,

    /** The phone has no way to prompt (nothing enrolled, no prompt available). */
    UNAVAILABLE
}

/** A new passkey's parameters, as authenticatorMakeCredential received them. */
class CredentialRequest(
    val rpId: String,
    val rpName: String?,
    val userHandle: ByteArray,
    val userName: String?,
    val userDisplayName: String?,
    val discoverable: Boolean
)

/** A passkey just created: its id and its COSE_Key public key. */
class NewCredential(val id: ByteArray, val cosePublicKey: ByteArray)

/** Authenticator data and the signature over it and the client data hash. */
class SignedAssertion(val authenticatorData: ByteArray, val signature: ByteArray)

/** The backend refused; [status] is the CTAP2 status to answer. */
class FidoRefusedException(val status: Int, message: String) : Exception(message)

/**
 * What the authenticator needs from the phone. The Android implementation is
 * [AndroidFidoCredentialBackend]; it is the one place where the sharing policy,
 * the sign counter, user verification and Keystore meet this transport.
 */
interface FidoCredentialBackend {
    /** Whether [checkUser] can verify the user at all (getInfo option `uv`). */
    val userVerificationAvailable: Boolean

    /** The owner's strict user verification setting. */
    val strictUserVerification: Boolean

    /**
     * Passkeys for [rpId] the sharing policy shows a BLE client and that can
     * sign now: one that cannot is left out, never listed. Every candidate
     * the authenticator considers comes from this one list.
     */
    suspend fun credentials(rpId: String): List<FidoCredential>

    /** Prompt the user to approve a ceremony for [rpId]. */
    suspend fun checkUser(rpId: String, registering: Boolean): UserCheck

    /**
     * Ask the owner on the phone which of [candidates] (two or more
     * discoverable passkeys for [rpId], each named by its user name and
     * display name) signs. Returns the one chosen, or null when the owner
     * declines or the phone cannot ask.
     */
    suspend fun chooseCredential(rpId: String, candidates: List<FidoCredential>): FidoCredential?

    /**
     * Advance [credential]'s counter, build authenticator data with it, and
     * sign `authenticatorData || clientDataHash` with the credential's key.
     *
     * @throws FidoRefusedException if the credential is gone or no longer shared.
     */
    suspend fun sign(
        credential: FidoCredential,
        authenticatorData: (signCount: Long) -> ByteArray,
        clientDataHash: ByteArray
    ): SignedAssertion

    /** Create and store an ES256 passkey. */
    suspend fun create(request: CredentialRequest): NewCredential
}

/** Turns one reassembled FIDO BLE MSG into its response. */
interface FidoMessageHandler {
    /**
     * @param request a CTAP2 command byte followed by its CBOR parameters.
     * @param onWaitingForUser called with true when the handler starts waiting
     *   for the user and with false when it goes on without them.
     * @return a CTAP2 status byte followed by the CBOR response, if any.
     */
    suspend fun handle(request: ByteArray, onWaitingForUser: (waiting: Boolean) -> Unit = {}): ByteArray
}

/**
 * A CTAP2 authenticator: authenticatorGetInfo, authenticatorGetAssertion and
 * authenticatorMakeCredential over a [FidoCredentialBackend], as CTAP 2.3
 * defines them (sections 6.1.2, 6.2.2 and 6.4).
 *
 * Every assertion and registration asks the user on the phone first, so user
 * presence is always real. When the prompt passes, the user was verified and
 * the UV flag says so; when it is declined the answer is
 * CTAP2_ERR_OPERATION_DENIED, and when a verification the client required
 * times out CTAP2_ERR_USER_ACTION_TIMEOUT. A client that requires verification
 * of a phone whose getInfo says it has none is refused with
 * CTAP2_ERR_INVALID_OPTION before anything is looked up or prompted for; a
 * phone that cannot prompt for any other reason answers
 * CTAP2_ERR_OPERATION_DENIED, because nothing can establish presence. No
 * refusal signs anything.
 */
class Ctap2Authenticator(
    private val backend: FidoCredentialBackend,
    private val aaguid: ByteArray = ByteArray(16)
) : FidoMessageHandler {

    private class CtapError(val status: Int) : Exception()

    override suspend fun handle(request: ByteArray, onWaitingForUser: (waiting: Boolean) -> Unit): ByteArray {
        if (request.isEmpty()) return status(Ctap2.ERR_INVALID_COMMAND)
        return try {
            when (request[0].toInt() and 0xFF) {
                Ctap2.CMD_GET_INFO -> response(getInfo())
                Ctap2.CMD_GET_ASSERTION ->
                    response(getAssertion(Ctap2Requests.getAssertion(request), onWaitingForUser))
                Ctap2.CMD_MAKE_CREDENTIAL ->
                    response(makeCredential(Ctap2Requests.makeCredential(request), onWaitingForUser))
                else -> status(Ctap2.ERR_INVALID_COMMAND)
            }
        } catch (e: Ctap2RequestException) {
            status(e.status)
        } catch (e: CtapError) {
            status(e.status)
        } catch (e: FidoRefusedException) {
            status(e.status)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            status(Ctap2.ERR_OTHER)
        }
    }

    private fun getInfo(): Map<Any, Any?> = mapOf(
        1 to listOf("FIDO_2_0"),
        3 to aaguid,
        4 to mapOf(
            "rk" to true,
            "up" to true,
            "uv" to backend.userVerificationAvailable,
            "plat" to false
        ),
        5 to FidoBle.MAX_MESSAGE_SIZE,
        9 to listOf("ble"),
        10 to listOf(mapOf("alg" to Ctap2.ALG_ES256, "type" to "public-key"))
    )

    /**
     * [request] passed [Ctap2Requests]: every entity is well formed and up is
     * not false.
     *
     * A client that required verification learns that the phone holds no
     * passkey for it only once the user is verified; one that did not is told
     * at once, without a prompt (CTAP 2.3, section 6.2.2, steps 6 to 8).
     *
     * While the passkey signs, the phone still counts as waiting for the user:
     * its key may ask for a prompt of its own, which the backend does not
     * report.
     */
    private suspend fun getAssertion(
        request: GetAssertionRequest,
        onWaitingForUser: (waiting: Boolean) -> Unit
    ): Map<Any, Any?> {
        val rpId = request.rpId
        val clientDataHash = request.clientDataHash
        val allowList = request.allowList
        val uvRequested = verificationRequested(request.options)
        // rk has no meaning in an assertion, with either value.
        if ("rk" in request.options) throw CtapError(Ctap2.ERR_UNSUPPORTED_OPTION)

        // Listed before any prompt: only a passkey as it was then can sign.
        val available = backend.credentials(rpId)
        val candidates = if (allowList != null) {
            available.filter { cred -> allowList.any { it.contentEquals(cred.id) } }
        } else {
            available.filter { it.discoverable }
        }
        if (candidates.isEmpty() && !uvRequested) throw CtapError(Ctap2.ERR_NO_CREDENTIALS)

        onWaitingForUser(true)
        val verified = approve(rpId, registering = false, uvRequested)
        if (candidates.isEmpty()) throw CtapError(Ctap2.ERR_NO_CREDENTIALS)
        val userSelects = allowList == null && candidates.size > 1
        val credential = if (userSelects) choose(rpId, candidates) else candidates.first()

        val flags = UserVerificationCompliance.flags(userPresent = true, userVerified = verified)
        val rpIdHash = sha256(rpId.toByteArray(Charsets.UTF_8))
        val signed = backend.sign(
            credential,
            { count -> rpIdHash + flags + count.toUInt32() },
            clientDataHash
        )

        val response = mutableMapOf<Any, Any?>(
            1 to mapOf("id" to credential.id, "type" to "public-key"),
            2 to signed.authenticatorData,
            3 to signed.signature
        )
        credential.userHandle?.let { response[4] = mapOf("id" to it) }
        // userSelected: the client need not ask which account was meant.
        if (userSelects) response[6] = true
        return response
    }

    /**
     * [request] passed [Ctap2Requests]: every entity is well formed, a
     * "public-key" ES256 parameter was offered and up is not false.
     * Attestation "none" signs nothing, so the client data hash is unused.
     *
     * An excluded passkey is named only after the user was asked. A client
     * that did not require verification then learns of it whatever the user
     * answered, approval, refusal or no answer (CTAP 2.3, section 6.1.2,
     * step 12); one that did learns of it only once the user is verified.
     */
    private suspend fun makeCredential(
        request: MakeCredentialRequest,
        onWaitingForUser: (waiting: Boolean) -> Unit
    ): Map<Any, Any?> {
        val rpId = request.rpId
        val excludeList = request.excludeList
        val uvRequested = verificationRequested(request.options)
        // No enterprise attestation here, whatever kind is asked for.
        if (request.enterpriseAttestation) throw CtapError(Ctap2.ERR_INVALID_PARAMETER)

        val existing = if (excludeList != null) backend.credentials(rpId) else emptyList()
        val excluded = excludeList?.any { id -> existing.any { it.id.contentEquals(id) } } == true

        onWaitingForUser(true)
        val verified = approve(rpId, registering = true, uvRequested, excluded)
        if (excluded) throw CtapError(Ctap2.ERR_CREDENTIAL_EXCLUDED)
        onWaitingForUser(false)

        val made = backend.create(
            CredentialRequest(
                rpId = rpId,
                rpName = request.rpName,
                userHandle = request.userHandle,
                userName = request.userName,
                userDisplayName = request.userDisplayName,
                discoverable = request.options["rk"] == true
            )
        )
        val flags = UserVerificationCompliance.flags(
            userPresent = true,
            userVerified = verified,
            attestedCredentialData = true
        )
        val authData = sha256(rpId.toByteArray(Charsets.UTF_8)) + flags + 0L.toUInt32() +
            aaguid + byteArrayOf((made.id.size shr 8).toByte(), made.id.size.toByte()) +
            made.id + made.cosePublicKey
        return mapOf(1 to "none", 2 to authData, 3 to emptyMap<Any, Any?>())
    }

    /**
     * Whether the client requires user verification. Refused when getInfo
     * says the phone has none (CTAP 2.3, step 5 of section 6.1.2 and step 4
     * of section 6.2.2).
     */
    private fun verificationRequested(options: Map<String, Boolean>): Boolean {
        val requested = options["uv"] == true
        if (requested && !backend.userVerificationAvailable) throw CtapError(Ctap2.ERR_INVALID_OPTION)
        return requested
    }

    /**
     * The one of several discoverable passkeys an assertion signs with. An
     * allow list names the client's own choice, and a single discoverable
     * passkey needs none; with several the owner picks the account on the
     * phone, and only one of those offered can be picked. A declined choice
     * is CTAP2_ERR_OPERATION_DENIED.
     */
    private suspend fun choose(rpId: String, candidates: List<FidoCredential>): FidoCredential {
        val chosen = backend.chooseCredential(rpId, candidates)
        return candidates.firstOrNull { chosen != null && it.id.contentEquals(chosen.id) }
            ?: throw CtapError(Ctap2.ERR_OPERATION_DENIED)
    }

    /**
     * Ask the user on the phone. Returns whether the user was verified;
     * throws the refusal otherwise. With [excluded] a user who was asked and
     * did not approve is answered like one who did, unless the client
     * required verification.
     */
    private suspend fun approve(
        rpId: String,
        registering: Boolean,
        uvRequested: Boolean,
        excluded: Boolean = false
    ): Boolean {
        val check = backend.checkUser(rpId, registering)
        val asked = check == UserCheck.DECLINED || check == UserCheck.TIMED_OUT
        if (asked && excluded && !uvRequested) throw CtapError(Ctap2.ERR_CREDENTIAL_EXCLUDED)
        return when (check) {
            UserCheck.VERIFIED -> true
            UserCheck.DECLINED -> throw CtapError(Ctap2.ERR_OPERATION_DENIED)
            // Only a verification that was required has a timeout status; an
            // approval that did not come is a refusal (CTAP 2.3, step 11 of
            // section 6.1.2 and step 6 of section 6.2.2).
            UserCheck.TIMED_OUT ->
                throw CtapError(if (uvRequested) Ctap2.ERR_USER_ACTION_TIMEOUT else Ctap2.ERR_OPERATION_DENIED)
            UserCheck.UNAVAILABLE -> {
                try {
                    UserVerificationCompliance.enforce(
                        requirement = if (uvRequested) UvRequirement.REQUIRED else UvRequirement.DISCOURAGED,
                        verificationPerformed = false,
                        strict = backend.strictUserVerification,
                        ceremony = if (registering) "Passkey registration for $rpId" else "Passkey assertion for $rpId"
                    )
                } catch (e: UserVerificationRequiredException) {
                    // No clientPin the client could fall back on, so not
                    // CTAP2_ERR_PUAT_REQUIRED.
                    throw CtapError(Ctap2.ERR_OPERATION_DENIED)
                }
                // Without a prompt nothing shows a person is there.
                throw CtapError(Ctap2.ERR_OPERATION_DENIED)
            }
        }
    }

    private fun response(body: Map<Any, Any?>): ByteArray = byteArrayOf(Ctap2.OK.toByte()) + CborEncoder.encode(body)

    private fun status(code: Int): ByteArray = byteArrayOf(code.toByte())

    private companion object {
        fun Long.toUInt32(): ByteArray = ByteBuffer.allocate(4).putInt(toInt()).array()
    }
}
