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

package com.automatethethings.xkey.ble

import com.automatethethings.xkey.crypto.TpmAlg
import com.automatethethings.xkey.crypto.TpmPublicArea
import com.automatethethings.xkey.crypto.TpmQuoteException
import com.automatethethings.xkey.crypto.TpmQuoteVerifier
import com.automatethethings.xkey.protocol.MethodNames
import com.automatethethings.xkey.protocol.ProtocolException
import com.automatethethings.xkey.protocol.RemoteGetAttestationQuoteParams
import com.automatethethings.xkey.protocol.RemoteGetAttestationQuoteResult
import kotlinx.coroutines.CancellationException
import org.json.JSONException
import org.json.JSONObject
import java.security.MessageDigest
import java.security.SecureRandom

/** What came of asking a desktop for a quote. Each detail names what went wrong. */
internal sealed interface QuoteCheck {
    /** The quote answers this request's nonce and verified under the key at [verifiedAt]. */
    class Verified(val quote: RemoteGetAttestationQuoteResult, val verifiedAt: Long) : QuoteCheck

    /** The key's PCR bank is refused, so no quote was asked for. */
    sealed interface BankRefused : QuoteCheck

    /** The key names itself with a hash that has no PCR bank. */
    class NoPcrBank(val detail: String) : BankRefused

    /** A quote over the key's PCR bank is not allowed. */
    class BankNotAllowed(val detail: String) : BankRefused

    /** The desktop answered with an error, or did not answer. */
    class NoAnswer(val detail: String) : QuoteCheck

    /** The desktop answered, and its answer is not a valid quote for this request. */
    class Invalid(val detail: String) : QuoteCheck
}

/**
 * Asks the desktop behind [requester] for a TPM quote over a fresh nonce and
 * checks the answer. The enrollment ceremony and every later check of the
 * desktop use this one check.
 *
 * [allowedBanks] answers the PCR banks a quote may use. It is asked at each
 * [refusalBeforeAsking] and each [run], so a changed policy counts from the
 * next of them on, and what it throws is passed on.
 */
internal class DesktopQuoteCheck(
    private val requester: EnrollmentRequester,
    private val allowedBanks: suspend () -> Set<String>
) {

    companion object {
        // A quote nonce has to be unguessable, not merely unique; 32 bytes
        // matches the digest size the desktop's attestation key works in.
        const val NONCE_SIZE = 32

        // PCRs 0-7 are the SRTM measurements: firmware, option ROMs, boot
        // configuration and the boot manager. They are what a baseline is for.
        val PCR_INDICES = listOf(0, 1, 2, 3, 4, 5, 6, 7)

        private val SHA1_BANK = TpmAlg.bankName(TpmAlg.SHA1)

        private val secureRandom = SecureRandom()
    }

    /**
     * Why no quote made with the attestation key [iak] can be accepted now, or
     * null when one can. It asks the desktop nothing. [run] looks here itself,
     * so a caller needs this only to refuse a key before other work.
     */
    suspend fun refusalBeforeAsking(iak: TpmPublicArea): QuoteCheck.BankRefused? {
        // A nameAlg with no PCR bank is a property of the key, not of a quote:
        // none can be asked for, because there is no bank to ask about.
        val pcrBank = TpmAlg.bankName(iak.nameAlg)
            ?: return QuoteCheck.NoPcrBank(
                "IAK names itself with hash 0x%04x, which has no PCR bank".format(iak.nameAlg)
            )
        return bankRefusal(pcrBank)?.let { QuoteCheck.BankNotAllowed(it) }
    }

    /**
     * Asks for a quote made with the attestation key [iak]. A key whose PCR
     * bank is refused ([refusalBeforeAsking]) is asked nothing. Whatever the
     * requester throws besides a [ProtocolException] is passed on.
     */
    suspend fun run(iak: TpmPublicArea): QuoteCheck {
        refusalBeforeAsking(iak)?.let { return it }
        val pcrBank = checkNotNull(TpmAlg.bankName(iak.nameAlg)) { "a key with no PCR bank was not refused" }
        val nonce = ByteArray(NONCE_SIZE).also { secureRandom.nextBytes(it) }
        val quote = requester.ask(
            MethodNames.REMOTE_GET_ATTESTATION_QUOTE,
            RemoteGetAttestationQuoteParams(
                nonce = nonce,
                pcrIndices = PCR_INDICES,
                // The desktop quotes in the attestation key's own bank and
                // rejects any other, because PCR values from a different
                // bank cannot hash to the digest inside the signed quote.
                pcrBank = pcrBank
            ).toJson(),
            parse = RemoteGetAttestationQuoteResult::fromJson,
            onError = { return QuoteCheck.NoAnswer(it) },
            onUnparseable = { return QuoteCheck.Invalid(it) }
        )

        if (!MessageDigest.isEqual(quote.nonce, nonce)) {
            return QuoteCheck.Invalid("quote echoed a nonce this CA did not send")
        }
        if (quote.pcrValues.isEmpty()) {
            return QuoteCheck.Invalid("quote carries no PCR values")
        }
        val missingPcrs = PCR_INDICES.filterNot { quote.pcrValues.containsKey(it) }
        if (missingPcrs.isNotEmpty()) {
            return QuoteCheck.Invalid("quote omits PCRs $missingPcrs")
        }
        try {
            TpmQuoteVerifier.verify(iak, quote.quoted, quote.signature, nonce, pcrBank, quote.pcrValues)
        } catch (e: TpmQuoteException) {
            return QuoteCheck.Invalid("attestation quote failed verification: ${e.message}")
        }
        return QuoteCheck.Verified(quote, verifiedAt = System.currentTimeMillis())
    }

    /** Why a quote over [bank] is refused, or null when it is allowed. SHA-1 is refused under every policy. */
    private suspend fun bankRefusal(bank: String): String? {
        if (bank == SHA1_BANK) return "quote bank $bank is never accepted"
        val allowed = allowedBanks()
        return when {
            bank in allowed -> null
            // A policy always allows at least one bank; only one that cannot be read allows none.
            allowed.isEmpty() -> "quote bank $bank is not allowed: the policy cannot be read, so no bank is"
            else -> "quote bank $bank is not allowed by the policy (allowed: ${allowed.sorted().joinToString()})"
        }
    }
}

/**
 * Sends [method] with [params] and parses the reply with [parse].
 *
 * A desktop error answer or a missing reply ([ProtocolException]) goes to
 * [onError], and a reply [parse] cannot read goes to [onUnparseable]; each
 * gets a detail naming the method and what went wrong, never the reply's
 * bytes. Anything else the requester throws (an unpaired peer, a closed
 * transport, cancellation) escapes.
 */
internal suspend inline fun <T> EnrollmentRequester.ask(
    method: String,
    params: JSONObject,
    parse: (JSONObject) -> T,
    onError: (detail: String) -> T,
    onUnparseable: (detail: String) -> T
): T {
    val reply = try {
        request(method, params)
    } catch (e: ProtocolException) {
        return onError(TcgEnrollmentCeremony.describeFailedRequest(method, e))
    }
    return try {
        parse(reply)
    } catch (e: CancellationException) {
        throw e
    } catch (e: ProtocolException) {
        // The phone's own parsers name the missing field; that text is
        // theirs, not the desktop's.
        onUnparseable("$method: the desktop's reply does not parse: ${e.message}")
    } catch (e: JSONException) {
        // On Android org.json's exception is checked, not a RuntimeException.
        onUnparseable(unparseableReply(method, e))
    } catch (e: RuntimeException) {
        // IllegalArgumentException (base64), IllegalStateException and the like.
        onUnparseable(unparseableReply(method, e))
    }
}

// The exception's message can quote the reply, so only its type is kept.
internal fun unparseableReply(method: String, e: Exception): String =
    "$method: the desktop's reply does not parse (${e.javaClass.simpleName})"
