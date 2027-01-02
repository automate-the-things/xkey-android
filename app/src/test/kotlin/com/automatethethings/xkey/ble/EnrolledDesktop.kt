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
package com.automatethethings.xkey.ble

import com.automatethethings.xkey.ca.EnrolledDevice
import com.automatethethings.xkey.ca.EnrolledDeviceRepository
import com.automatethethings.xkey.crypto.SoftwareTpm
import com.automatethethings.xkey.crypto.TpmAlg
import com.automatethethings.xkey.protocol.RemoteGetAttestationQuoteResult
import com.automatethethings.xkey.settings.InMemorySharedPreferences
import com.automatethethings.xkey.settings.PairedDeviceData
import com.automatethethings.xkey.settings.PairedDeviceRepository
import org.json.JSONArray
import org.json.JSONObject
import java.util.Base64

/**
 * A paired desktop with a [SoftwareTpm] and the two stores of a phone it has
 * enrolled with, for the tests of the later check. The desktop is paired as
 * [peer], and [enroll] writes what a completed ceremony leaves.
 */
class EnrolledDesktop(
    private val peer: String,
    val tpm: SoftwareTpm = sharedTpm,
    val paired: PairedDeviceRepository = PairedDeviceRepository(InMemorySharedPreferences()),
    val enrolled: EnrolledDeviceRepository = EnrolledDeviceRepository(InMemorySharedPreferences())
) {
    init {
        paired.addDevice(publicKeyHex = peer, deviceName = "desk")
    }

    /** The number of the pairing the desktop is in now. */
    val pairing: Long get() = paired.pairingGeneration(peer)!!

    val stored: PairedDeviceData get() = paired.getDevice(peer)!!

    val record: EnrolledDevice get() = enrolled.getDeviceByPublicKey(peer)!!

    /**
     * Stores what a ceremony in the current pairing leaves: its record, after
     * [change], and that record's IDevID certificate with the paired desktop.
     */
    fun enroll(change: (EnrolledDevice) -> EnrolledDevice = { it }) {
        val record = change(
            EnrolledDevice(
                deviceId = peer,
                publicKeyHex = peer,
                iakCertificateDER = tpm.iakCertificate.encoded,
                iakPublicArea = tpm.iakPublicArea,
                enrolledInPairing = pairing,
                idevidCertificateDER = tpm.idevidCertificate.encoded,
                enrolledAt = ENROLLED_AT,
                trustLevel = "full-attestation"
            )
        )
        enrolled.enroll(record)
        record.idevidCertificateDER?.let {
            paired.updateDeviceIDevID(
                publicKeyHex = peer,
                certificateDER = it,
                certificateChain = null,
                trustLevel = record.trustLevel,
                subjectDN = tpm.idevidCertificate.subjectX500Principal.name,
                notAfter = tpm.idevidCertificate.notAfter.time
            )
        }
    }

    /** Records a check made at [at], as an earlier verified quote leaves it. */
    fun recordCheck(at: Long = EARLIER_CHECK) {
        check(paired.updateDeviceAttestation(peer, pairing, at)) { "the earlier check was not stored" }
    }

    /** Unpairs the desktop and pairs it again. */
    fun pairAgain() {
        paired.removeDevice(peer)
        paired.addDevice(publicKeyHex = peer, deviceName = "desk")
    }

    /** The `remote.getAttestationQuote` result [from] sends for a request's [params], after [change]. */
    fun quoteFor(
        params: JSONObject,
        from: SoftwareTpm = tpm,
        change: (RemoteGetAttestationQuoteResult) -> RemoteGetAttestationQuoteResult = { it }
    ): JSONObject {
        val indices = params.getJSONArray("pcrIndices")
        return change(
            from.quote(
                Base64.getDecoder().decode(params.getString("nonce")),
                params.getString("pcrBank"),
                (0 until indices.length()).map(indices::getInt)
            )
        ).toJson()
    }

    companion object {
        const val ENROLLED_AT = 1_700_000_000_000L
        const val EARLIER_CHECK = 1_700_000_100_000L

        /** Generating a TPM's keys takes seconds, and a quote changes nothing in it. */
        val sharedTpm: SoftwareTpm by lazy { SoftwareTpm() }
        val otherTpm: SoftwareTpm by lazy { SoftwareTpm() }

        private val tpmsByBank: Map<String, Lazy<SoftwareTpm>> = mapOf(
            "sha1" to lazy { SoftwareTpm(iakNameAlg = TpmAlg.SHA1) },
            "sha256" to lazy { sharedTpm },
            "sha384" to lazy { SoftwareTpm(iakNameAlg = TpmAlg.SHA384) },
            "sha512" to lazy { SoftwareTpm(iakNameAlg = TpmAlg.SHA512) }
        )

        /** The one TPM of the tests whose attestation key quotes the PCR bank [bank]. */
        fun tpmQuoting(bank: String): SoftwareTpm = tpmsByBank.getValue(bank).value

        /** [bytes] with its last byte changed. */
        fun altered(bytes: ByteArray): ByteArray =
            bytes.copyOf().also { it[it.lastIndex] = (it[it.lastIndex].toInt() xor 1).toByte() }

        /**
         * Answers that are not a valid quote for the request, each with a word
         * the reason must carry.
         */
        val REJECTED: Map<String, Pair<String, EnrolledDesktop.(JSONObject) -> JSONObject>> = mapOf(
            "another echoed nonce" to ("nonce" to { p -> quoteFor(p) { it.copy(nonce = ByteArray(32) { 0x5A }) } }),
            "a quote over another nonce" to ("quote" to { p ->
                val sent = Base64.getDecoder().decode(p.getString("nonce"))
                val stale = JSONObject(p.toString())
                    .put("nonce", Base64.getEncoder().encodeToString(ByteArray(32) { 0x5A }))
                quoteFor(stale) { it.copy(nonce = sent) }
            }),
            "another TPM's key" to ("quote" to { p -> quoteFor(p, from = otherTpm) }),
            "a changed PCR value" to ("quote" to { p ->
                quoteFor(p) { it.copy(pcrValues = it.pcrValues + (3 to altered(it.pcrValues.getValue(3)))) }
            }),
            "a missing PCR" to ("PCRs [4]" to { p -> quoteFor(p) { it.copy(pcrValues = it.pcrValues - 4) } }),
            "no PCR values" to ("PCR" to { p -> quoteFor(p) { it.copy(pcrValues = emptyMap()) } }),
            "a changed signature" to ("quote" to { p -> quoteFor(p) { it.copy(signature = altered(it.signature)) } }),
            "an echoed nonce and nothing else" to ("parse" to { p ->
                JSONObject().put("nonce", p.getString("nonce")).put("format", "tpm2")
                    .put("securityLevel", "tpm").put("bootStateVerified", true)
            }),
            "an empty answer" to ("parse" to { _ -> JSONObject() }),
            "PCR values that are not an object" to ("no PCR values" to{ p -> quoteFor(p).put("pcrValues", JSONArray()) })
        )
    }
}
