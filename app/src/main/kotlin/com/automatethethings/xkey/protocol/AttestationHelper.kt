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
import com.automatethethings.xkey.ble.BleClient
import com.automatethethings.xkey.crypto.TpmAlg
import com.automatethethings.xkey.crypto.TpmAttest
import com.automatethethings.xkey.crypto.TpmQuoteException
import com.automatethethings.xkey.crypto.TpmSignature
import com.automatethethings.xkey.settings.PairedDeviceRepository
import com.automatethethings.xkey.truststore.TrustStoreRepository
import com.automatethethings.xkey.truststore.VerificationResult
import com.automatethethings.xkey.util.getStringOrNull
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import org.json.JSONObject
import java.io.ByteArrayInputStream
import java.security.GeneralSecurityException
import java.security.MessageDigest
import java.security.PublicKey
import java.security.SecureRandom
import java.security.Signature
import java.security.cert.CertificateFactory
import java.security.cert.CertificateParsingException
import java.security.cert.X509Certificate
import java.security.interfaces.ECPublicKey
import java.security.interfaces.RSAPublicKey
import java.util.Date

/**
 * Handles requesting attestation from the paired laptop/desktop.
 *
 * When the user clicks "Re-attest" on a paired device, this class:
 * 1. Generates a challenge nonce
 * 2. Sends `remote.attestDevice` to the laptop
 * 3. Verifies the laptop's TPM quote ([DesktopAttestationVerifier])
 * 4. Returns the outcome: verified, not verified (with why), or failed
 *
 * This is the phone requesting the LAPTOP to prove its identity,
 * NOT the phone attesting itself.
 *
 * @param anchors Decides whether the attestation key's certificate chain ends
 *   at a CA the phone trusts; by default the phone's own trust store.
 * @param clock The time certificates must be valid at.
 */
class AttestationHelper(
    private val context: Context,
    anchors: DesktopAttestationAnchors? = null,
    private val clock: () -> Date = { Date() }
) {

    companion object {
        private const val TAG = "AttestationHelper"
        private const val METHOD_REMOTE_ATTEST_DEVICE = "remote.attestDevice"
        private const val JSONRPC_VERSION = "2.0"
        private const val NONCE_SIZE = 32
        private const val BASE64_FLAGS = Base64.NO_WRAP
    }

    private val secureRandom = SecureRandom()

    private val anchors: DesktopAttestationAnchors by lazy {
        anchors ?: TrustStoreAttestationAnchors(TrustStoreRepository(context))
    }

    /**
     * Requests the laptop to attest itself to the phone.
     *
     * @param client The connected BLE client
     * @return [AttestationResult.Verified] only when every check in
     *   [DesktopAttestationVerifier] held.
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

            // The echoed nonce is unauthenticated; it is checked first only to
            // name a replay plainly. The binding that counts is the quote's
            // signed extraData, which the verifier checks.
            val returnedNonce = Base64.decode(result.getString("nonce"), BASE64_FLAGS)
            if (!returnedNonce.contentEquals(nonce)) {
                Log.e(TAG, "Nonce mismatch - possible replay attack")
                return AttestationResult.Failure("Nonce mismatch - attestation rejected")
            }

            val format = result.getString("format")
            // Mandatory on the wire, but a claim: never stored or shown as verified.
            result.getString("securityLevel")

            val chainArray = result.optJSONArray("certificateChain")
            val chain = (0 until (chainArray?.length() ?: 0)).map { chainArray!!.getString(it) }
            val pcrsObject = result.optJSONObject("platformPcrs")
            val pcrs = pcrsObject?.keys()?.asSequence()?.associateWith { pcrsObject.getString(it) }
                ?: emptyMap()

            val evidence = DesktopAttestationEvidence.decode(
                format = format,
                certificateChain = chain,
                platformPcrs = pcrs,
                quoteData = result.getStringOrNull("quoteData"),
                quoteSignature = result.getStringOrNull("quoteSignature")
            )
            val outcome = DesktopAttestationVerifier.verify(evidence, nonce, anchors, clock())
            when (outcome) {
                is AttestationResult.Verified ->
                    Log.i(TAG, "Laptop attestation verified: TPM quote over PCRs ${outcome.pcrDigestHex.take(16)}...")
                is AttestationResult.NotVerified ->
                    Log.w(TAG, "Laptop attestation not verified: ${outcome.reason}")
                is AttestationResult.Failure ->
                    Log.e(TAG, "Laptop attestation failed: ${outcome.reason}")
            }
            return outcome
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            // The client reports a wait its caller cancelled as its own failure.
            currentCoroutineContext().ensureActive()
            Log.e(TAG, "Laptop attestation request failed", e)
            return AttestationResult.Failure(e.message ?: "Unknown error")
        }
    }

    /**
     * Result of requesting laptop attestation.
     *
     * Nothing here carries the desktop's own `bootStateVerified`,
     * `securityLevel` or `bootHashHex` claims: only what the phone checked.
     */
    sealed class AttestationResult {
        /**
         * The desktop's TPM quote verified: signed by the attestation key over
         * this phone's nonce, the PCR values match it, and the key's
         * certificate chain ends at a CA the phone trusts.
         *
         * @property pcrDigestHex The PCR digest the TPM signed, hex.
         * @property deviceFingerprint SHA-256 of the attestation key's SPKI.
         */
        data class Verified(
            val format: String,
            val pcrDigestHex: String,
            val deviceFingerprint: String
        ) : AttestationResult()

        /**
         * The desktop answered, but nothing it sent could be verified: a
         * software attestation, no quote, or a chain that does not end at a
         * CA the phone trusts. Never to be stored as an attestation.
         */
        data class NotVerified(
            val reason: String,
            val format: String
        ) : AttestationResult()

        /**
         * The attestation was refused: a bad signature, the wrong nonce, a
         * malformed quote or a broken certificate chain, or the exchange
         * itself failed.
         */
        data class Failure(val reason: String) : AttestationResult()
    }
}

/**
 * Attests the paired desktop [publicKeyHex]: runs [exchange], which sends the
 * challenge and verifies the answer, and records what it came to with
 * [recordDesktopAttestation]. The pairing the record is for is read before
 * [exchange] starts, so an answer never reaches a pairing made while the
 * desktop was being asked. When it cannot be read, nothing could be stored, so
 * the desktop is not asked and the result is a failure that says so. Every
 * path that attests a desktop goes through here.
 */
suspend fun attestPairedDesktop(
    repository: PairedDeviceRepository?,
    publicKeyHex: String,
    exchange: suspend () -> AttestationHelper.AttestationResult
): AttestationHelper.AttestationResult {
    val pairing = try {
        repository?.pairingGeneration(publicKeyHex)
    } catch (e: CancellationException) {
        throw e
    } catch (e: Exception) {
        return storeFailure("the pairing records could not be read", e)
    }
    return recordDesktopAttestation(repository, publicKeyHex, pairing, exchange())
}

/**
 * Records [outcome] for the paired desktop [publicKeyHex] when, and only when,
 * it is [AttestationHelper.AttestationResult.Verified], and returns what the
 * attestation came to: [outcome] itself, or a
 * [AttestationHelper.AttestationResult.Failure] when a verified outcome could
 * not be stored because there is no [repository], or because [pairing], the
 * generation read before the desktop was asked, is not its current pairing, or
 * because the store refused the write. A store that throws is a failure here
 * and not an error of the connection the answer came over.
 *
 * Recording refreshes the device's attestation time, which key use can be
 * gated on, so a not-verified answer or a failure records nothing. What is
 * stored is the phone's own finding, never the desktop's claims: the PCR
 * digest the TPM signed, "hardware" because an anchored TPM key signed it,
 * and `bootStateVerified` false, because a quote proves which measurements
 * the TPM holds, not that they are a known-good boot. The device fingerprint
 * is left alone: it binds the phone's own key at pairing.
 */
fun recordDesktopAttestation(
    repository: PairedDeviceRepository?,
    publicKeyHex: String,
    pairing: Long?,
    outcome: AttestationHelper.AttestationResult
): AttestationHelper.AttestationResult {
    if (outcome !is AttestationHelper.AttestationResult.Verified) return outcome
    if (repository == null) {
        return AttestationHelper.AttestationResult.Failure(
            "the attestation could not be stored: the pairing records are not available"
        )
    }
    val stored = try {
        repository.updateDeviceAttestation(
            publicKeyHex = publicKeyHex,
            pairing = pairing,
            bootHashHex = outcome.pcrDigestHex,
            securityLevel = "hardware",
            bootStateVerified = false
        )
    } catch (e: CancellationException) {
        throw e
    } catch (e: Exception) {
        return storeFailure("the pairing records could not be updated", e)
    }
    return if (stored) {
        outcome
    } else {
        AttestationHelper.AttestationResult.Failure(
            "the attestation could not be stored: the desktop was paired again or is no longer paired"
        )
    }
}

/** Logs only what kind of error it was: a store's message can quote what is stored. */
private fun storeFailure(what: String, e: Exception): AttestationHelper.AttestationResult.Failure {
    val kinds = generateSequence<Throwable>(e) { it.cause }.take(4).joinToString(" from ") { it.javaClass.name }
    Log.e("AttestationHelper", "Attestation not stored, $what: $kinds")
    return AttestationHelper.AttestationResult.Failure("the attestation could not be stored: $what")
}

/**
 * What a desktop's `remote.attestDevice` result offers for verification,
 * decoded. Only these fields take part; the result's `bootStateVerified`,
 * `securityLevel` and `bootHashHex` are the desktop's own claims.
 */
class DesktopAttestationEvidence(
    val format: String,
    /** DER certificates: the attestation key's path, leaf first, then at most one endorsement key certificate. */
    val certificateChain: List<ByteArray>,
    /** PCR index to value, as reported beside the quote (unsigned). */
    val platformPcrs: Map<Int, ByteArray>,
    /** The TPMS_ATTEST the TPM signed; empty when absent. */
    val quoteData: ByteArray,
    /** The signature over [quoteData]; empty when absent. */
    val quoteSignature: ByteArray
) {
    companion object {
        /**
         * Decodes the base64 fields of a `remote.attestDevice` result.
         *
         * @throws IllegalArgumentException when a field is not base64 or a PCR
         *   index is not a plain decimal number from 0 to 23.
         */
        fun decode(
            format: String,
            certificateChain: List<String>,
            platformPcrs: Map<String, String>,
            quoteData: String?,
            quoteSignature: String?
        ): DesktopAttestationEvidence {
            val b64 = java.util.Base64.getDecoder()
            return DesktopAttestationEvidence(
                format = format,
                certificateChain = certificateChain.map { b64.decode(it) },
                // One spelling per PCR, so no two keys can name the same one.
                platformPcrs = platformPcrs.entries.associate { (index, value) ->
                    val i = index.toIntOrNull()?.takeIf { it in 0..MAX_PCR_INDEX && it.toString() == index }
                        ?: throw IllegalArgumentException("platformPcrs names PCR '$index'")
                    i to b64.decode(value)
                },
                quoteData = quoteData?.let { b64.decode(it) } ?: ByteArray(0),
                quoteSignature = quoteSignature?.let { b64.decode(it) } ?: ByteArray(0)
            )
        }

        /** A PC Client TPM has PCRs 0 to 23. */
        private const val MAX_PCR_INDEX = 23
    }
}

/** Whether a desktop's attestation chain ends at an anchor the phone trusts. */
sealed class AnchorCheck {
    object Anchored : AnchorCheck()
    data class NotAnchored(val reason: String) : AnchorCheck()
}

/** Decides whether a desktop's attestation certificate chain is anchored. */
fun interface DesktopAttestationAnchors {
    /** [chain] is DER, leaf first; it has already been checked for dates and signatures. */
    suspend fun check(chain: List<ByteArray>): AnchorCheck
}

/**
 * Anchors a desktop's attestation chain in the phone's certificate trust
 * store: the same CAs that decide whether a desktop's TPM endorsement and
 * device identity certificates are trusted. A certificate that reached the
 * store through sync never anchors, so a paired desktop cannot supply its own
 * root. An empty store anchors nothing.
 */
class TrustStoreAttestationAnchors(private val store: TrustStoreRepository) : DesktopAttestationAnchors {
    override suspend fun check(chain: List<ByteArray>): AnchorCheck = try {
        when (val result = store.verifyIDevIDChain(chain)) {
            is VerificationResult.Valid -> AnchorCheck.Anchored
            is VerificationResult.Invalid -> AnchorCheck.NotAnchored(
                "the certificate chain does not end at a CA in the phone's trust store (${result.error})"
            )
            VerificationResult.SelfSigned -> AnchorCheck.NotAnchored(
                "the attestation key's certificate is self-signed"
            )
            VerificationResult.NoTrustAnchors -> AnchorCheck.NotAnchored(
                "the phone's trust store holds no CA to anchor the attestation key"
            )
        }
    } catch (e: CancellationException) {
        throw e
    } catch (e: Exception) {
        AnchorCheck.NotAnchored("the trust store could not check the chain (${e.message})")
    }
}

/**
 * Verifies a desktop's TPM 2.0 attestation. The desktop is verified only when
 * all of these hold:
 *
 * 1. the format is `tpm2`;
 * 2. the quote parses as a TPM-generated quote (TPM_GENERATED_VALUE, type quote);
 * 3. its signed extraData equals the nonce this phone sent;
 * 4. the signature verifies over the quote under the leaf certificate's key;
 * 5. the PCR digest in the quote matches the reported PCR values;
 * 6. every certificate sent is in date, and every one of the attestation key's
 *    path is signed by the next;
 * 7. the path ends at an anchor the phone trusts ([DesktopAttestationAnchors]).
 *
 * The first certificate sent is the attestation key's: it is the one the quote
 * must verify under, and no other takes its place. The CAs above it follow.
 * A desktop also sends its TPM's endorsement key certificate when it can read
 * it. That one issued nothing, so it is no part of the path: one may be sent,
 * as the last certificate, and it takes no part in the verdict beyond being in
 * date. Sent first, it leaves the attestation key without a certificate and
 * nothing is verified; anywhere else, or a second time, it breaks the chain,
 * as does any other certificate that is not the issuer of the one before it.
 *
 * A software attestation, a missing quote or chain, or an unanchored chain is
 * [AttestationHelper.AttestationResult.NotVerified]; a malformed quote, wrong
 * nonce, bad signature, PCR mismatch or broken chain is a
 * [AttestationHelper.AttestationResult.Failure].
 *
 * The quote's qualifiedSigner is not compared: the certificate carries the
 * attestation key, not its TPM Name. The signature check binds the quote to
 * that key instead.
 */
object DesktopAttestationVerifier {

    private const val FORMAT_TPM2 = "tpm2"

    /** tcg-kp-EKCertificate, the extended key usage of a TPM endorsement key certificate. */
    private const val EK_CERTIFICATE_PURPOSE = "2.23.133.8.1"

    /** The hashes a bare quote signature may have been made with. */
    private val BARE_SIGNATURE_DIGESTS = listOf("SHA-256", "SHA-384", "SHA-512")

    private class Refused(message: String) : Exception(message)

    suspend fun verify(
        evidence: DesktopAttestationEvidence,
        nonce: ByteArray,
        anchors: DesktopAttestationAnchors,
        now: Date
    ): AttestationHelper.AttestationResult {
        val format = evidence.format
        fun notVerified(reason: String) = AttestationHelper.AttestationResult.NotVerified(reason, format)

        if (format != FORMAT_TPM2) {
            return notVerified("the desktop sent a '$format' attestation; only a TPM quote can be verified")
        }
        if (evidence.quoteData.isEmpty() || evidence.quoteSignature.isEmpty()) {
            return notVerified("the desktop sent no TPM quote")
        }
        if (evidence.certificateChain.isEmpty()) {
            return notVerified("the desktop sent no attestation key certificate")
        }

        return try {
            val sent = parseChain(evidence.certificateChain)
            if (sent.first().isEndorsementKeyCertificate()) {
                return notVerified(
                    if (sent.size == 1) {
                        "the desktop sent only an endorsement key certificate, none for its attestation key"
                    } else {
                        "the desktop sent an endorsement key certificate first, where its attestation key's belongs"
                    }
                )
            }
            val chain = attestationKeyPath(sent, now)
            val attest = try {
                TpmAttest.parse(evidence.quoteData)
            } catch (e: TpmQuoteException) {
                throw Refused("malformed quote: ${e.message}")
            }
            if (!MessageDigest.isEqual(attest.extraData, nonce)) {
                throw Refused("the quote is not bound to the nonce this phone sent")
            }
            val digestName = verifySignature(chain.first().publicKey, evidence.quoteData, evidence.quoteSignature)
            checkPcrs(attest, evidence.platformPcrs, digestName)
            checkChain(chain, now)

            when (val anchored = anchors.check(chain.map { it.encoded })) {
                AnchorCheck.Anchored -> AttestationHelper.AttestationResult.Verified(
                    format = format,
                    pcrDigestHex = attest.pcrDigest.toHex(),
                    deviceFingerprint = AttestedKeyFingerprint.hexOf(chain.first().encoded)
                )
                is AnchorCheck.NotAnchored -> notVerified(anchored.reason)
            }
        } catch (e: Refused) {
            AttestationHelper.AttestationResult.Failure(e.message ?: "attestation refused")
        }
    }

    private fun parseChain(chain: List<ByteArray>): List<X509Certificate> {
        val factory = CertificateFactory.getInstance("X.509")
        return chain.mapIndexed { i, der ->
            try {
                factory.generateCertificate(ByteArrayInputStream(der)) as X509Certificate
            } catch (e: Exception) {
                throw Refused("certificate $i of the chain is not a certificate")
            }
        }
    }

    /**
     * Whether this is a TPM endorsement key's own certificate: it carries the
     * TCG key purpose for one and is not a CA. The endorsement key issues no
     * certificate, so its certificate is part of no path here.
     */
    private fun X509Certificate.isEndorsementKeyCertificate(): Boolean = basicConstraints == -1 &&
        try {
            extendedKeyUsage?.contains(EK_CERTIFICATE_PURPOSE) == true
        } catch (e: CertificateParsingException) {
            false
        }

    /**
     * The attestation key's own path: what was [sent], without the endorsement
     * key certificate that may end it. The first certificate always stays.
     */
    private fun attestationKeyPath(sent: List<X509Certificate>, now: Date): List<X509Certificate> {
        val i = sent.indexOfFirst { it.isEndorsementKeyCertificate() }
        if (i < 0) return sent
        if (i != sent.lastIndex) {
            throw Refused("certificate $i of the chain is an endorsement key certificate and not the last")
        }
        checkInDate(sent[i], i, now)
        return sent.dropLast(1)
    }

    private fun checkInDate(cert: X509Certificate, index: Int, now: Date) {
        try {
            cert.checkValidity(now)
        } catch (e: Exception) {
            throw Refused("certificate $index of the chain is not valid now")
        }
    }

    /** Each certificate in date and signed by the one after it. */
    private fun checkChain(chain: List<X509Certificate>, now: Date) {
        chain.forEachIndexed { i, cert ->
            checkInDate(cert, i, now)
            val issuer = chain.getOrNull(i + 1) ?: return@forEachIndexed
            if (cert.issuerX500Principal != issuer.subjectX500Principal) {
                throw Refused("certificate $i of the chain was not issued by the next")
            }
            try {
                cert.verify(issuer.publicKey)
            } catch (e: Exception) {
                throw Refused("certificate $i of the chain is not signed by the next")
            }
        }
    }

    /**
     * Verifies [signature] over [quoted] under [key] and returns the digest it
     * signed with. A TPMT_SIGNATURE names its scheme and hash, and only those
     * are tried. A bare signature names neither, and a key's size does not
     * settle the hash, so each hash a TPM quotes with is tried; the one that
     * verifies is the one the quote was signed with.
     */
    private fun verifySignature(key: PublicKey, quoted: ByteArray, signature: ByteArray): String {
        if (key !is RSAPublicKey && key !is ECPublicKey) {
            throw Refused("the attestation key is neither RSA nor EC")
        }
        val declared = TpmSignature.readTpmt(key, signature)
        val digestName = if (declared != null) {
            val named = TpmAlg.digestName(declared.hashAlg)?.takeIf { it != "SHA-1" }
                ?: throw Refused("the quote signature uses an unsupported hash")
            named.takeIf {
                when (declared.sigAlg) {
                    TpmAlg.RSAPSS -> pssVerifies(it, key, quoted, declared.jcaSignature)
                    TpmAlg.RSASSA -> jcaVerifies("${it.jca()}withRSA", key, quoted, declared.jcaSignature)
                    else -> jcaVerifies("${it.jca()}withECDSA", key, quoted, declared.jcaSignature)
                }
            }
        } else {
            BARE_SIGNATURE_DIGESTS.firstOrNull {
                if (key is ECPublicKey) {
                    jcaVerifies("${it.jca()}withECDSA", key, quoted, signature)
                } else {
                    jcaVerifies("${it.jca()}withRSA", key, quoted, signature) ||
                        pssVerifies(it, key, quoted, signature)
                }
            }
        }
        return digestName ?: throw Refused("the quote signature does not verify under the attestation key")
    }

    /** As [TpmSignature.verifiesRsaPss]; a key too short for the digest verifies nothing. */
    private fun pssVerifies(digestName: String, key: PublicKey, signed: ByteArray, signature: ByteArray): Boolean =
        try {
            TpmSignature.verifiesRsaPss(key, digestName, signed, signature)
        } catch (e: GeneralSecurityException) {
            false
        }

    private fun jcaVerifies(algorithm: String, key: PublicKey, signed: ByteArray, signature: ByteArray): Boolean =
        try {
            Signature.getInstance(algorithm).run {
                initVerify(key)
                update(signed)
                verify(signature)
            }
        } catch (e: GeneralSecurityException) {
            false
        }

    /**
     * The reported PCR values are unsigned; only the digest inside the quote
     * is. They count only when they are exactly the PCRs the quote selected,
     * each one digest of the bank long, and hash to that digest.
     */
    private fun checkPcrs(attest: TpmAttest, pcrs: Map<Int, ByteArray>, digestName: String) {
        val selected = attest.pcrSelections.filter { it.indices.isNotEmpty() }
        if (selected.size != 1) {
            throw Refused("malformed quote: it selects PCRs in ${selected.size} banks, expected one")
        }
        val selection = selected.single()
        if (selection.indices != pcrs.keys) {
            throw Refused(
                "the quote covers PCRs ${selection.indices.sorted()} but values were reported " +
                    "for PCRs ${pcrs.keys.sorted()}"
            )
        }
        val bankDigest = TpmAlg.digestName(selection.hashAlg)
            ?: throw Refused("malformed quote: it covers an unsupported PCR bank")
        val bankLength = MessageDigest.getInstance(bankDigest).digestLength
        val ordered = selection.indices.sorted()
        if (ordered.any { pcrs.getValue(it).size != bankLength }) {
            throw Refused("a reported PCR value is not one $bankDigest digest long")
        }
        val digest = MessageDigest.getInstance(digestName)
        ordered.forEach { digest.update(pcrs.getValue(it)) }
        if (!MessageDigest.isEqual(digest.digest(), attest.pcrDigest)) {
            throw Refused("the reported PCR values do not match the digest the quote signed")
        }
    }

    private fun String.jca() = replace("-", "")

    private fun ByteArray.toHex() = joinToString("") { "%02x".format(it) }
}
