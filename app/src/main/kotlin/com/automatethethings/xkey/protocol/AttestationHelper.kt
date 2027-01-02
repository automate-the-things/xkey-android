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

import android.content.Context
import android.util.Log
import androidx.annotation.StringRes
import com.automatethethings.xkey.R
import com.automatethethings.xkey.ble.BleClient
import com.automatethethings.xkey.ble.DesktopQuoteCheck
import com.automatethethings.xkey.ble.EnrollmentRequester
import com.automatethethings.xkey.ble.QuoteCheck
import com.automatethethings.xkey.ca.EnrolledDevice
import com.automatethethings.xkey.ca.EnrolledDeviceRepository
import com.automatethethings.xkey.crypto.TpmPublicArea
import com.automatethethings.xkey.crypto.TpmStructureException
import com.automatethethings.xkey.enterprise.EnterprisePolicyGate
import com.automatethethings.xkey.enterprise.enterprisePolicyFlow
import com.automatethethings.xkey.settings.DeviceLookup
import com.automatethethings.xkey.settings.PairedDeviceData
import com.automatethethings.xkey.settings.PairedDeviceRepository
import com.automatethethings.xkey.settings.TrustedComputingPolicy
import com.automatethethings.xkey.settings.TrustedComputingSettingsRepository
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import org.json.JSONException
import org.json.JSONObject
import java.io.ByteArrayInputStream
import java.security.cert.CertificateException
import java.security.cert.CertificateFactory

/**
 * The later check of an enrolled desktop: the desktop quotes its TPM over a
 * fresh nonce, and the quote must verify under the attestation key this phone
 * proved in the desktop's enrollment ceremony. It is the ceremony's own check
 * ([DesktopQuoteCheck]), and its result is recorded only while the desktop's
 * enrollment is still the one it was asked for: the same key, the same
 * certificate for it, and the same pairing.
 *
 * @param pairedDevices opens the paired-device store
 * @param enrolledDevices opens the store of what each ceremony proved
 * @param serverConfigured whether a server is the certificate authority, also
 *   with trusted computing switched off; the phone then does not check a
 *   desktop itself
 * @param allowedPcrBanks the PCR banks a desktop's quote may use, asked at
 *   each check
 */
class AttestationHelper internal constructor(
    private val pairedDevices: () -> PairedDeviceRepository,
    private val enrolledDevices: () -> EnrolledDeviceRepository,
    private val serverConfigured: suspend () -> Boolean,
    private val allowedPcrBanks: suspend () -> Set<String>
) {
    constructor(context: Context) : this(
        pairedDevices = { PairedDeviceRepository(context) },
        enrolledDevices = { EnrolledDeviceRepository(context) },
        serverConfigured = { TrustedComputingSettingsRepository(context).getSettings().xkmsServerConfigured },
        allowedPcrBanks = { EnterprisePolicyGate(enterprisePolicyFlow(context)).allowedPcrBanks() }
    )

    companion object {
        private const val TAG = "AttestationHelper"

        /** Sends the check's request on [client], a session this phone opened. */
        fun requesterFor(client: BleClient) = EnrollmentRequester { method, params ->
            val request = Request(System.currentTimeMillis(), method, params)
            val reply = String(client.sendRequest(request.toJson()), Charsets.UTF_8)
            val response = try {
                JSONObject(reply)
            } catch (_: JSONException) {
                // An answer with nothing in it: the check says what is missing.
                JSONObject()
            }
            if (response.has("error") && !response.isNull("error")) {
                val error = response.optJSONObject("error")
                val message = error?.optString("message").orEmpty().ifBlank { "Unknown error" }
                throw ProtocolException(
                    "Remote error: $message",
                    errorCode = error?.optInt("code") ?: ErrorCodes.INTERNAL_ERROR
                )
            }
            response.optJSONObject("result") ?: JSONObject()
        }
    }

    /** What the stores hold for a desktop: a key to check it under, or why there is none. */
    private sealed interface Basis {
        class Enrolled(val pairing: Long, val iak: TpmPublicArea, val iakCertificate: ByteArray) : Basis
        class None(@StringRes val reasonRes: Int) : Basis
    }

    /**
     * Checks the desktop paired as [publicKeyHex], which [requester] reaches.
     *
     * A desktop with no completed ceremony in its current pairing is asked
     * nothing; it is complete when both stores hold the certificate it issued.
     * A quote that verifies is recorded as the desktop's check; one that does
     * not is recorded as a rejection, which replaces an earlier check. A
     * desktop whose PCR bank is not allowed is asked nothing and recorded as a
     * rejection too. No answer, and an error answer, change nothing stored.
     * Cancellation is passed on.
     */
    suspend fun checkDesktop(publicKeyHex: String, requester: EnrollmentRequester): AttestationResult {
        val paired: PairedDeviceRepository
        val enrolled: EnrolledDeviceRepository
        val basis = try {
            paired = pairedDevices()
            enrolled = enrolledDevices()
            basisFor(publicKeyHex, paired, enrolled)
        } catch (e: Exception) {
            return storeFailure(e)
        }
        val known = when (basis) {
            is Basis.None -> return AttestationResult.NotVerified(basis.reasonRes)
            is Basis.Enrolled -> basis
        }

        val quote = try {
            DesktopQuoteCheck(requester, allowedPcrBanks).run(known.iak)
        } catch (e: Exception) {
            passCancellationOn(e)
            Log.e(TAG, "The desktop could not be asked for a quote", e)
            return AttestationResult.Failure(e.reason())
        }

        suspend fun rejected(detail: String): AttestationResult {
            Log.w(TAG, "The desktop's quote is rejected: $detail")
            return record(AttestationResult.NotVerified(R.string.desktop_check_quote_rejected, detail)) {
                enrolled.recordCheck(publicKeyHex, known.iak.raw, known.iakCertificate, known.pairing) {
                    paired.clearDeviceAttestation(publicKeyHex, known.pairing, detail)
                }
            }
        }

        return when (quote) {
            // The key itself has no PCR bank, so the desktop was asked nothing.
            is QuoteCheck.NoPcrBank ->
                AttestationResult.NotVerified(R.string.desktop_check_quote_rejected, quote.detail)

            is QuoteCheck.NoAnswer -> {
                currentCoroutineContext().ensureActive()
                Log.w(TAG, "The desktop gave no quote: ${quote.detail}")
                AttestationResult.Failure(quote.detail)
            }

            // The desktop was asked nothing, but what it can offer is refused,
            // so its earlier check goes as with a quote that does not verify.
            is QuoteCheck.BankNotAllowed -> rejected(quote.detail)

            is QuoteCheck.Invalid -> rejected(quote.detail)

            is QuoteCheck.Verified -> record(AttestationResult.Verified(quote.verifiedAt)) {
                enrolled.recordCheck(publicKeyHex, known.iak.raw, known.iakCertificate, known.pairing) {
                    paired.updateDeviceAttestation(publicKeyHex, known.pairing, quote.verifiedAt)
                }
            }
        }
    }

    /**
     * Why this phone does not ask the desktop paired as [publicKeyHex], from
     * its own records; null when it can ask. A screen looks here before it
     * opens a session; [checkDesktop] looks again.
     */
    suspend fun refusalFor(publicKeyHex: String): AttestationResult? = try {
        when (val basis = basisFor(publicKeyHex, pairedDevices(), enrolledDevices())) {
            is Basis.None -> AttestationResult.NotVerified(basis.reasonRes)
            is Basis.Enrolled -> null
        }
    } catch (e: Exception) {
        storeFailure(e)
    }

    /**
     * The pairing number is read before the enrolled record, so a record that
     * names it was made in the pairing the result will be stored for.
     */
    private suspend fun basisFor(
        publicKeyHex: String,
        paired: PairedDeviceRepository,
        enrolled: EnrolledDeviceRepository
    ): Basis {
        val record = when (val found = paired.lookupDevice(publicKeyHex)) {
            is DeviceLookup.Paired -> found.device
            DeviceLookup.NotPaired -> return Basis.None(R.string.desktop_check_not_paired)
            is DeviceLookup.Unreadable -> throw found.cause
        }
        val pairing = paired.pairingGeneration(publicKeyHex)
            ?: return Basis.None(R.string.desktop_check_not_paired)
        if (serverConfigured()) return Basis.None(R.string.desktop_check_server_configured)

        val device = enrolled.getDeviceByPublicKey(publicKeyHex)
            ?: return Basis.None(R.string.desktop_check_not_enrolled)
        val area = device.iakPublicArea ?: return Basis.None(R.string.desktop_check_no_public_area)
        if (device.enrolledInPairing != pairing || !isCompleted(record, device)) {
            return Basis.None(R.string.desktop_check_not_enrolled)
        }
        val iak = try {
            TpmPublicArea.parse(area)
        } catch (_: TpmStructureException) {
            null
        }
        val certificate = device.iakCertificateDER
        if (iak == null || certificate == null || !isCertified(iak, certificate)) {
            return Basis.None(R.string.desktop_check_key_mismatch)
        }
        return Basis.Enrolled(pairing, iak, certificate)
    }

    /**
     * Whether the ceremony that made [device] ran to its end. The certificate
     * reaches the paired record last, so one that is missing there, or another
     * one, is a ceremony that stopped on the way.
     */
    private fun isCompleted(record: PairedDeviceData, device: EnrolledDevice): Boolean =
        TrustedComputingPolicy.isOnboarded(record) &&
            record.idevidCertificateDER.contentEquals(device.idevidCertificateDER)

    /** Whether [iak] is the key in [certificate], the attestation key certificate the ceremony issued. */
    private fun isCertified(iak: TpmPublicArea, certificate: ByteArray): Boolean {
        val certified = try {
            CertificateFactory.getInstance("X.509").generateCertificate(ByteArrayInputStream(certificate))
        } catch (_: CertificateException) {
            return false
        }
        return certified?.publicKey?.encoded?.contentEquals(iak.publicKey.encoded) == true
    }

    /** [outcome] when [write] stored it, else that the enrollment it belongs to is no longer the stored one. */
    private suspend fun record(outcome: AttestationResult, write: () -> Boolean): AttestationResult = try {
        if (write()) outcome else AttestationResult.NotVerified(R.string.desktop_check_enrollment_changed)
    } catch (e: Exception) {
        storeFailure(e)
    }

    /** This phone's own store failed, which says nothing about the desktop. */
    private suspend fun storeFailure(e: Exception): AttestationResult {
        passCancellationOn(e)
        Log.e(TAG, "This phone's records cannot be used", e)
        return AttestationResult.Failure(e.reason(), R.string.desktop_check_store_failed)
    }

    /** A client can wrap a cancelled wait in its own exception. */
    private suspend fun passCancellationOn(e: Exception) {
        currentCoroutineContext().ensureActive()
        if (e is CancellationException) throw e
    }

    private fun Exception.reason(): String = message ?: javaClass.simpleName

    /** What came of checking a desktop. */
    sealed class AttestationResult {
        /** This phone verified the desktop's quote at [verifiedAt], and recorded it. */
        data class Verified(val verifiedAt: Long) : AttestationResult()

        /**
         * This phone could not verify the desktop. [reasonRes] is the text a
         * screen shows for it; it takes [detail] as its argument when there is one.
         */
        data class NotVerified(@StringRes val reasonRes: Int, val detail: String? = null) : AttestationResult()

        /**
         * The check could not be made, so it says nothing about the desktop.
         * [messageRes] is the text a screen shows, with [reason] as its argument.
         */
        data class Failure(
            val reason: String,
            @StringRes val messageRes: Int = R.string.desktop_check_failed
        ) : AttestationResult()
    }
}
