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

package com.automatethethings.xkey.ble

import android.util.Log
import com.automatethethings.xkey.audit.AuditLogger
import com.automatethethings.xkey.ca.AndroidCA
import com.automatethethings.xkey.ca.CertificateProfile
import com.automatethethings.xkey.ca.EnrolledDevice
import com.automatethethings.xkey.ca.EnrolledDeviceRepository
import com.automatethethings.xkey.ca.EnrollmentRefusal
import com.automatethethings.xkey.ca.EnrollmentRefusalRecord
import com.automatethethings.xkey.crypto.TcgCsrException
import com.automatethethings.xkey.crypto.TcgCsrIDevID
import com.automatethethings.xkey.crypto.TpmAlg
import com.automatethethings.xkey.crypto.TpmCertifyVerifier
import com.automatethethings.xkey.crypto.TpmMakeCredential
import com.automatethethings.xkey.crypto.TpmQuoteException
import com.automatethethings.xkey.crypto.TpmQuoteVerifier
import com.automatethethings.xkey.crypto.TpmStructureException
import com.automatethethings.xkey.protocol.ErrorCodes
import com.automatethethings.xkey.protocol.MethodNames
import com.automatethethings.xkey.protocol.ProtocolException
import com.automatethethings.xkey.protocol.RemoteActivateCredentialParams
import com.automatethethings.xkey.protocol.RemoteActivateCredentialResult
import com.automatethethings.xkey.protocol.RemoteGetAttestationQuoteParams
import com.automatethethings.xkey.protocol.RemoteGetAttestationQuoteResult
import com.automatethethings.xkey.protocol.RemoteGetTCGCSRIDevIDParams
import com.automatethethings.xkey.protocol.RemoteGetTCGCSRIDevIDResult
import com.automatethethings.xkey.protocol.RemoteStoreEnrollmentCertsParams
import com.automatethethings.xkey.protocol.RemoteStoreEnrollmentCertsResult
import com.automatethethings.xkey.settings.PairedDeviceRepository
import com.automatethethings.xkey.settings.PeerNotPairedException
import com.automatethethings.xkey.settings.TrustedComputingPolicy
import com.automatethethings.xkey.truststore.IDevIDVerificationResult
import com.automatethethings.xkey.truststore.IDevIDVerifier
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x500.X500NameBuilder
import org.bouncycastle.asn1.x500.style.BCStyle
import kotlinx.coroutines.CancellationException
import org.json.JSONException
import org.json.JSONObject
import java.security.MessageDigest
import java.security.interfaces.ECPublicKey
import java.security.interfaces.RSAPublicKey

/**
 * Sends one enrollment request to the desktop being enrolled and returns the
 * result object of its reply. A remote error or a missing reply throws
 * [ProtocolException], which the ceremony records as a refusal.
 */
fun interface EnrollmentRequester {
    suspend fun request(method: String, params: JSONObject): JSONObject
}

/**
 * The TCG IAK and IDevID enrollment of a freshly paired desktop, run by this
 * phone as its certificate authority (steps 1 to 7 of the ceremony
 * [GattServer] starts after pairing).
 *
 * Every request goes through [requester], so the ceremony runs the same over
 * the paired session as against a test double. [isCurrent] answers whether the
 * session the desktop was paired on is still live and its peer still paired;
 * nothing is issued or recorded once it answers false.
 *
 * [onboardingRequired] is set when trusted computing requires a trusted IDevID
 * or full attestation: the desktop is then trusted only once the ceremony has
 * completed, so any failure of it refuses the desktop. Its paired record (and
 * an enrolled record, if one was written) is removed, and a failure that is
 * not already a refusal is audited and recorded as one.
 */
class TcgEnrollmentCeremony(
    private val requester: EnrollmentRequester,
    private val ca: AndroidCA,
    private val enrolledRepo: EnrolledDeviceRepository,
    private val pairedRepo: PairedDeviceRepository?,
    private val idevidVerifier: IDevIDVerifier?,
    private val isCurrent: () -> Boolean,
    private val onboardingRequired: Boolean = false
) {
    private fun ByteArray.toHexString(): String = joinToString("") { "%02x".format(it) }

    internal companion object {
        // The ceremony logs under the server's tag, where it ran before it had
        // a class of its own.
        private const val TAG = "XKeyGattServer"

        // A quote nonce has to be unguessable, not merely unique; 32 bytes
        // matches the digest size the desktop's attestation key works in.
        private const val ENROLLMENT_NONCE_SIZE = 32

        // PCRs 0-7 are the SRTM measurements: firmware, option ROMs, boot
        // configuration and the boot manager. They are what a baseline is for.
        internal val ENROLLMENT_PCR_INDICES = listOf(0, 1, 2, 3, 4, 5, 6, 7)

        // Recorded only after credential activation and a verified quote have
        // both passed, which is what separates it from a bare CA signature.
        // Trusted computing's policy treats a desktop as onboarded by it.
        internal const val TRUST_LEVEL_FULL_ATTESTATION = TrustedComputingPolicy.ONBOARDED_TRUST_LEVEL

        // The desktop's error message is its own text, shown on the device
        // screen and written to the audit log, so only this much of it is kept.
        internal const val DESKTOP_MESSAGE_LIMIT = 200

        // GattServer prefixes a desktop's error reply with this.
        private const val REMOTE_ERROR_PREFIX = "Remote error: "

        internal fun describeFailedRequest(method: String, e: ProtocolException): String {
            val message = e.message.orEmpty()
            return if (message.startsWith(REMOTE_ERROR_PREFIX)) {
                // -32010 is how the desktop says its TPM cannot be attested
                // (no TPM, or no EK certificate): the device screen says so
                // whatever the desktop's own message is.
                val code = if (e.errorCode == ErrorCodes.ATTESTATION_UNSUPPORTED) {
                    "${e.errorCode} (attestation unsupported)"
                } else {
                    "${e.errorCode}"
                }
                "$method: desktop answered $code: " +
                    message.removePrefix(REMOTE_ERROR_PREFIX).take(DESKTOP_MESSAGE_LIMIT)
            } else {
                "$method: no answer from the desktop (${e.errorCode}): " +
                    message.take(DESKTOP_MESSAGE_LIMIT)
            }
        }

        /**
         * Ends enrollment with [refusal]. Returns [Nothing] so it can stand in an
         * expression position and the compiler knows nothing after it runs.
         *
         * The refusal is written twice: to the audit log, which is the durable
         * security record, and beside the enrollment list, which is where the
         * device's own screen reads it from. The second write is what lets a user
         * see why a laptop has no certificate without reading logcat, and it
         * replaces any earlier refusal for the same device. When that write
         * fails, enrollment still ends with [refusal], which is audited.
         */
        internal fun refuseEnrollment(
            enrolledRepo: EnrolledDeviceRepository?,
            deviceId: String,
            deviceName: String,
            refusal: EnrollmentRefusal
        ): Nothing {
            recordRefusal(enrolledRepo, deviceId, deviceName, refusal)
            throw EnrollmentRefusedException(refusal)
        }

        /**
         * The two writes of [refuseEnrollment], without ending anything. The
         * audit entry comes first, and a store that fails after it is logged.
         */
        private fun recordRefusal(
            enrolledRepo: EnrolledDeviceRepository?,
            deviceId: String,
            deviceName: String,
            refusal: EnrollmentRefusal
        ) {
            AuditLogger.logDeviceEnrollmentRefused(
                deviceId = deviceId,
                deviceName = deviceName,
                refusalCase = refusal.auditName,
                detail = refusal.detail
            )
            try {
                enrolledRepo?.recordRefusal(
                    EnrollmentRefusalRecord(
                        deviceId = deviceId,
                        deviceName = deviceName,
                        refusal = refusal,
                        refusedAt = System.currentTimeMillis()
                    )
                )
            } catch (storeFailure: Exception) {
                Log.e(TAG, "The refusal of $deviceName could not be stored", storeFailure)
            }
        }
    }

    /**
     * Runs the ceremony against the desktop [publicKeyHex] named [deviceName].
     *
     * @throws EnrollmentRefusedException when a verification step refuses
     * @throws PeerNotPairedException when the desktop is unpaired before issue
     */
    suspend fun run(publicKeyHex: String, deviceName: String) {
        var enrolled = false
        try {
            // Step 1: the enrollment package. Both public keys and the EK
            // certificate arrive here, which is why the ceremony needs no
            // separate key-fetch round trips.
            // A desktop that cannot answer (no TPM, no EK certificate, no
            // reply) was never challenged: that is an interoperability
            // problem, recorded so the device screen says why.
            val packageResult = ask(
                MethodNames.REMOTE_GET_TCG_CSR_IDEVID,
                RemoteGetTCGCSRIDevIDParams().toJson(),
                parse = RemoteGetTCGCSRIDevIDResult::fromJson,
                onError = {
                    refuseEnrollment(publicKeyHex, deviceName, EnrollmentRefusal.ActivationUnsupported(it))
                },
                onUnparseable = {
                    refuseEnrollment(publicKeyHex, deviceName, EnrollmentRefusal.MalformedPackage(it))
                }
            )
            Log.d(
                TAG,
                "Received TCG-CSR-IDEVID: ${packageResult.csr.size} bytes from " +
                    "${packageResult.platformManufacturer} ${packageResult.platformModel}"
            )

            // Step 2: verify the package before anything else is asked of it.
            val csr = try {
                TcgCsrIDevID.parse(packageResult.csr)
            } catch (e: TcgCsrException) {
                refuseEnrollment(
                    publicKeyHex, deviceName,
                    EnrollmentRefusal.MalformedPackage("TCG-CSR-IDEVID does not parse: ${e.message}")
                )
            }

            // The result's copies of the public areas are convenience fields. If
            // they disagree with the signed CSR, the package has been tampered
            // with in transit or assembled from two different devices.
            if (!MessageDigest.isEqual(csr.attestPub, packageResult.iakPublicKey)) {
                refuseEnrollment(
                    publicKeyHex, deviceName,
                    EnrollmentRefusal.MalformedPackage(
                        "IAK public area does not match the one inside the CSR"
                    )
                )
            }
            if (!MessageDigest.isEqual(csr.signingPub, packageResult.idevidPublicKey)) {
                refuseEnrollment(
                    publicKeyHex, deviceName,
                    EnrollmentRefusal.MalformedPackage(
                        "IDevID public area does not match the one inside the CSR"
                    )
                )
            }

            try {
                csr.verifySelfSignature()
            } catch (e: TcgCsrException) {
                // The self-signature covers the CSR's own body: when it does not
                // verify, the package disagrees with itself. Nothing has been
                // asked of the device yet, so this says nothing about what it
                // holds.
                refuseEnrollment(
                    publicKeyHex, deviceName,
                    EnrollmentRefusal.MalformedPackage("CSR verification failed: ${e.message}")
                )
            }

            val ekCertificate = verifyEndorsementKey(csr, packageResult, publicKeyHex, deviceName)
            val ekFingerprint = MessageDigest.getInstance("SHA-256")
                .digest(ekCertificate.encoded).toHexString()

            // Verification above parsed both public areas and refused the CSR
            // if either was unreadable, so these are resolved and sound.
            val iak = csr.iak
            val idevid = csr.idevid

            // Step 3: credential activation. Only a TPM holding both this
            // endorsement key and this attestation key can recover the secret.
            // The secret is wrapped by RSA-OAEP to an RSA EK and by ECDH with
            // KDFe to an ECC EK, under the name algorithm and symmetric key
            // size of the EK's TCG template (TpmMakeCredential.ekProfile). An
            // EK this side cannot wrap a secret to (an algorithm, key size or
            // curve outside those templates) is an interoperability problem,
            // not a device that failed to prove anything: no challenge was
            // ever put to it.
            val challenge = try {
                when (val ekPublicKey = ekCertificate.publicKey) {
                    is RSAPublicKey -> TpmMakeCredential.make(ekPublicKey, iak.name())
                    is ECPublicKey -> TpmMakeCredential.make(ekPublicKey, iak.name())
                    else -> throw TpmStructureException(
                        "EK certificate carries a ${ekPublicKey.algorithm} key; " +
                            "credential activation needs an RSA or ECC endorsement key"
                    )
                }
            } catch (e: Exception) {
                refuseEnrollment(
                    publicKeyHex, deviceName,
                    EnrollmentRefusal.ActivationUnsupported(
                        "could not build a credential challenge: ${e.message}"
                    )
                )
            }

            val activated = ask(
                MethodNames.REMOTE_ACTIVATE_CREDENTIAL,
                RemoteActivateCredentialParams(
                    credentialBlob = challenge.credentialBlob,
                    encryptedSecret = challenge.encryptedSecret
                ).toJson(),
                parse = RemoteActivateCredentialResult::fromJson,
                onError = {
                    refuseEnrollment(publicKeyHex, deviceName, EnrollmentRefusal.ActivationUnsupported(it))
                },
                onUnparseable = {
                    refuseEnrollment(publicKeyHex, deviceName, EnrollmentRefusal.ActivationUnsupported(it))
                }
            )
            // The device answered, and answered wrongly. This is the one
            // refusal that means the device does not hold what it claims.
            if (!MessageDigest.isEqual(activated.decryptedSecret, challenge.secret)) {
                refuseEnrollment(
                    publicKeyHex, deviceName,
                    EnrollmentRefusal.ActivationMismatch(
                        "credential activation returned a different secret; the device does not " +
                            "hold the private endorsement key for the certificate it presented"
                    )
                )
            }
            Log.i(TAG, "Credential activation proved TPM possession for $deviceName")

            // Step 4: a fresh quote, bound to a nonce this phone chose.
            val nonce = ByteArray(ENROLLMENT_NONCE_SIZE)
                .also { java.security.SecureRandom().nextBytes(it) }
            // A nameAlg with no PCR bank is a property of the package's IAK, not
            // of a quote: no quote has been asked for and none can be, because
            // there is no bank to ask about.
            val pcrBank = TpmAlg.bankName(iak.nameAlg)
                ?: refuseEnrollment(
                    publicKeyHex, deviceName,
                    EnrollmentRefusal.MalformedPackage(
                        "IAK names itself with hash 0x%04x, which has no PCR bank".format(iak.nameAlg)
                    )
                )
            val quote = ask(
                MethodNames.REMOTE_GET_ATTESTATION_QUOTE,
                RemoteGetAttestationQuoteParams(
                    nonce = nonce,
                    pcrIndices = ENROLLMENT_PCR_INDICES,
                    // The desktop quotes in the attestation key's own bank and
                    // rejects any other, because PCR values from a different
                    // bank cannot hash to the digest inside the signed quote.
                    pcrBank = pcrBank
                ).toJson(),
                parse = RemoteGetAttestationQuoteResult::fromJson,
                onError = {
                    refuseEnrollment(publicKeyHex, deviceName, EnrollmentRefusal.ActivationUnsupported(it))
                },
                onUnparseable = {
                    refuseEnrollment(publicKeyHex, deviceName, EnrollmentRefusal.QuoteInvalid(it))
                }
            )

            if (!MessageDigest.isEqual(quote.nonce, nonce)) {
                refuseEnrollment(
                    publicKeyHex, deviceName,
                    EnrollmentRefusal.QuoteInvalid("quote echoed a nonce this CA did not send")
                )
            }
            if (quote.pcrValues.isEmpty()) {
                refuseEnrollment(
                    publicKeyHex, deviceName,
                    EnrollmentRefusal.QuoteInvalid("quote carries no PCR values")
                )
            }
            val missingPcrs = ENROLLMENT_PCR_INDICES.filterNot { quote.pcrValues.containsKey(it) }
            if (missingPcrs.isNotEmpty()) {
                refuseEnrollment(
                    publicKeyHex, deviceName,
                    EnrollmentRefusal.QuoteInvalid("quote omits PCRs $missingPcrs")
                )
            }
            try {
                TpmQuoteVerifier.verify(
                    iak, quote.quoted, quote.signature, nonce, pcrBank, quote.pcrValues
                )
            } catch (e: TpmQuoteException) {
                refuseEnrollment(
                    publicKeyHex, deviceName,
                    EnrollmentRefusal.QuoteInvalid(
                        "attestation quote failed verification: ${e.message}"
                    )
                )
            }
            // Recorded with the certificate, and only when the ceremony completes.
            val quoteVerifiedAt = System.currentTimeMillis()
            Log.i(
                TAG,
                "Attestation quote verified for $deviceName: ${quote.pcrValues.size} PCRs " +
                    "in the ${quote.pcrBank} bank"
            )

            // Step 5: the signing key must be certified by the attestation key.
            //
            // Everything up to here is about the IAK: activation proved it sits
            // in the TPM holding the endorsement key, and the quote proved it
            // signs that TPM's current state. None of it says anything about the
            // IDevID. The CSR's self-signature proves only possession of the
            // IDevID private key, which is equally true of a key generated in
            // software -- so without this a device with a genuine TPM could be
            // issued a device identity certificate over a software key.
            //
            // The nonce is not checked here: this certification is produced when
            // the IDevID is created, long before this CA chose a challenge.
            // Freshness for the ceremony comes from activation and the quote,
            // both of which are bound to values this CA picked in this session.
            try {
                TpmCertifyVerifier.verify(
                    attester = iak,
                    subject = idevid,
                    certifyInfo = csr.sgnCertifyInfo,
                    signature = csr.sgnCertifyInfoSig
                )
            } catch (e: TpmQuoteException) {
                refuseEnrollment(
                    publicKeyHex, deviceName,
                    EnrollmentRefusal.SigningKeyNotCertified(
                        "the IDevID is not certified by the IAK: ${e.message}"
                    )
                )
            }
            Log.i(TAG, "IDevID certification binds the signing key to the IAK for $deviceName")

            // Step 6: issue. Everything above has passed, so this device has
            // proved it is the TPM its certificate names. A desktop unpaired
            // during the ceremony is issued nothing.
            if (!isCurrent()) throw PeerNotPairedException(publicKeyHex)
            val iakCertificate = ca.issueForPublicKey(
                publicKey = iak.publicKey,
                subject = enrollmentSubject(deviceName, publicKeyHex, "IAK"),
                profile = CertificateProfile.IDevID()
            )
            val idevidCertificate = ca.issueForPublicKey(
                publicKey = idevid.publicKey,
                subject = enrollmentSubject(deviceName, publicKeyHex, "IDevID"),
                profile = CertificateProfile.IDevID()
            )
            Log.i(TAG, "Issued IAK and IDevID certificates for $deviceName")

            // Step 7: hand both back, then record what was verified.
            // An error answer, or a reply that does not parse, says nothing
            // about whether the desktop stored the certificates: it is
            // refused and recorded like a fault at steps 1, 3 and 4, and
            // nothing is enrolled. A well-formed reply carrying stored = false
            // is refused the same way: a desktop that has not provisioned its
            // certificates is not enrolled.
            val stored = ask(
                MethodNames.REMOTE_STORE_ENROLLMENT_CERTS,
                RemoteStoreEnrollmentCertsParams(
                    iakCert = iakCertificate.certificate,
                    idevidCert = idevidCertificate.certificate,
                    chain = ca.getCABundle()
                ).toJson(),
                parse = {
                    // fromJson reads a missing or non-boolean stored as false;
                    // that is not a well-formed answer.
                    require(it.opt("stored") is Boolean) { "stored is not a boolean" }
                    RemoteStoreEnrollmentCertsResult.fromJson(it).stored
                },
                onError = {
                    refuseEnrollment(publicKeyHex, deviceName, EnrollmentRefusal.ActivationUnsupported(it))
                },
                onUnparseable = {
                    refuseEnrollment(publicKeyHex, deviceName, EnrollmentRefusal.ActivationUnsupported(it))
                }
            )
            if (!stored) {
                // The certificates are signed but the desktop has not
                // provisioned them, so it holds no IDevID: nothing is enrolled.
                refuseEnrollment(
                    publicKeyHex, deviceName,
                    EnrollmentRefusal.ActivationUnsupported(
                        "${MethodNames.REMOTE_STORE_ENROLLMENT_CERTS}: the desktop did not store the certificates"
                    )
                )
            }

            val enrolledDevice = EnrolledDevice(
                deviceId = publicKeyHex,
                publicKeyHex = publicKeyHex,
                ekCertificateFingerprint = ekFingerprint,
                ekCertificateDER = ekCertificate.encoded,
                ekVerifiedAt = System.currentTimeMillis(),
                iakCertificateDER = iakCertificate.certificate,
                idevidCertificateDER = idevidCertificate.certificate,
                idevidCertificateChain = idevidCertificate.chain,
                initialQuote = quote.quoted,
                initialQuoteSignature = quote.signature,
                initialPCRs = serializePCRValues(quote.pcrValues),
                initialEventLog = null,
                enrolledAt = System.currentTimeMillis(),
                trustLevel = TRUST_LEVEL_FULL_ATTESTATION
            )
            if (!isCurrent()) throw PeerNotPairedException(publicKeyHex)
            enrolledRepo.enroll(enrolledDevice)
            enrolled = true

            pairedRepo?.updateDeviceIDevID(
                publicKeyHex = publicKeyHex,
                certificateDER = idevidCertificate.certificate,
                certificateChain = idevidCertificate.chain,
                trustLevel = TRUST_LEVEL_FULL_ATTESTATION,
                subjectDN = idevidCertificate.subjectDN,
                notAfter = idevidCertificate.notAfter,
                quoteVerifiedAt = quoteVerifiedAt
            )

            AuditLogger.logDeviceAttested(deviceId = publicKeyHex, deviceName = deviceName)
            Log.i(TAG, "Enrollment completed for $deviceName")
        } catch (e: EnrollmentRefusedException) {
            Log.e(TAG, "Enrollment refused for $deviceName: ${e.message}")
            // Every refusal precedes the enrolled write, and is already
            // audited, and recorded unless the store failed.
            if (onboardingRequired) unpairRefused(publicKeyHex, deviceName, e)
            throw e
        } catch (e: Exception) {
            // Cancellation included: a ceremony that never completes refuses
            // the desktop all the same. The original exception is rethrown.
            Log.e(TAG, "Enrollment failed for $deviceName", e)
            if (onboardingRequired) {
                // Removing the enrolled record clears the device's refusal, so
                // it goes first; the unpairing goes last, so a screen that
                // follows the paired devices finds the reason. Each step fails
                // on its own: neither a lost refusal nor a desktop left paired
                // may follow from another step's failure.
                try {
                    if (enrolled) enrolledRepo.removeDevice(publicKeyHex)
                } catch (storeFailure: Exception) {
                    Log.e(TAG, "The enrolled record of $deviceName could not be removed", storeFailure)
                }
                try {
                    recordRefusal(
                        enrolledRepo, publicKeyHex, deviceName,
                        EnrollmentRefusal.ActivationUnsupported(
                            "the enrollment ceremony did not complete: " +
                                (e.message ?: e.javaClass.simpleName).take(DESKTOP_MESSAGE_LIMIT)
                        )
                    )
                } catch (auditFailure: Exception) {
                    Log.e(TAG, "The refusal of $deviceName could not be audited", auditFailure)
                } finally {
                    unpairRefused(publicKeyHex, deviceName, e)
                }
            }
            throw e
        }
    }

    /**
     * Removes the paired record of a desktop that trusted computing refuses
     * because its ceremony did not complete, which also ends its live session.
     * A failure is logged and attached to [cause], which the caller rethrows.
     */
    private fun unpairRefused(publicKeyHex: String, deviceName: String, cause: Exception) {
        Log.w(TAG, "Trusted computing requires a completed enrollment; unpairing $deviceName")
        try {
            pairedRepo?.removeDevice(publicKeyHex)
        } catch (unpairFailure: Exception) {
            Log.e(TAG, "$deviceName could not be unpaired", unpairFailure)
            // An exception cannot suppress itself.
            if (unpairFailure !== cause) cause.addSuppressed(unpairFailure)
        }
    }

    /** Ends enrollment with [refusal], recorded beside this ceremony's enrollment list. */
    internal fun refuseEnrollment(
        deviceId: String,
        deviceName: String,
        refusal: EnrollmentRefusal
    ): Nothing = refuseEnrollment(enrolledRepo, deviceId, deviceName, refusal)

    /**
     * Sends [method] with [params] and parses the reply with [parse]. Every
     * request of the ceremony goes through here.
     *
     * A desktop error answer or a missing reply ([ProtocolException]) goes to
     * [onError], and a reply [parse] cannot read goes to [onUnparseable]; each
     * gets a detail naming the method and what went wrong, never the reply's
     * bytes. Anything else the requester throws (an unpaired peer, a closed
     * transport, cancellation) escapes unrecorded, as before.
     */
    private suspend fun <T> ask(
        method: String,
        params: JSONObject,
        parse: (JSONObject) -> T,
        onError: (detail: String) -> T,
        onUnparseable: (detail: String) -> T
    ): T {
        val reply = try {
            requester.request(method, params)
        } catch (e: ProtocolException) {
            return onError(describeFailedRequest(method, e))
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
            onUnparseable(unparseable(method, e))
        } catch (e: RuntimeException) {
            // IllegalArgumentException (base64), IllegalStateException and the like.
            onUnparseable(unparseable(method, e))
        }
    }

    // The exception's message can quote the reply, so only its type is kept.
    private fun unparseable(method: String, e: Exception): String =
        "$method: the desktop's reply does not parse (${e.javaClass.simpleName})"

    /**
     * Resolves and checks the endorsement key certificate for [csr].
     *
     * The certificate may arrive twice, once beside the CSR and once inside it.
     * When both are present they have to agree: the copy inside is covered by
     * the CSR signature and the copy outside is not, so a mismatch means the
     * unsigned one was substituted.
     *
     * The certificate is then checked by [IDevIDVerifier] against the trust
     * store's TPM vendor roots. Only [IDevIDVerificationResult.Trusted] lets
     * enrollment continue; every other result, a store with no anchors among
     * them, and a ceremony with no verifier end enrollment (#280).
     */
    internal suspend fun verifyEndorsementKey(
        csr: TcgCsrIDevID,
        packageResult: RemoteGetTCGCSRIDevIDResult,
        publicKeyHex: String,
        deviceName: String
    ): java.security.cert.X509Certificate {
        val embedded = csr.ekCert.takeIf { it.isNotEmpty() }
        val alongside = packageResult.ekCert?.takeIf { it.isNotEmpty() }

        val ekBytes = embedded ?: alongside
            ?: refuseEnrollment(
                publicKeyHex, deviceName,
                EnrollmentRefusal.UntrustedEndorsement(
                    "enrollment package carries no EK certificate"
                )
            )

        if (embedded != null && alongside != null) {
            val embeddedCert = try {
                TcgCsrIDevID.parseCertificate(embedded)
            } catch (e: TcgCsrException) {
                refuseEnrollment(
                    publicKeyHex, deviceName,
                    EnrollmentRefusal.MalformedPackage(
                        "EK certificate inside the CSR does not parse: ${e.message}"
                    )
                )
            }
            val alongsideCert = try {
                TcgCsrIDevID.parseCertificate(alongside)
            } catch (e: TcgCsrException) {
                refuseEnrollment(
                    publicKeyHex, deviceName,
                    EnrollmentRefusal.MalformedPackage(
                        "EK certificate beside the CSR does not parse: ${e.message}"
                    )
                )
            }
            if (!MessageDigest.isEqual(embeddedCert.encoded, alongsideCert.encoded)) {
                refuseEnrollment(
                    publicKeyHex, deviceName,
                    EnrollmentRefusal.MalformedPackage(
                        "the two copies of the EK certificate disagree"
                    )
                )
            }
        }

        val ekCertificate = try {
            TcgCsrIDevID.parseCertificate(ekBytes)
        } catch (e: TcgCsrException) {
            refuseEnrollment(
                publicKeyHex, deviceName,
                EnrollmentRefusal.MalformedPackage("EK certificate does not parse: ${e.message}")
            )
        }

        try {
            ekCertificate.checkValidity()
        } catch (e: Exception) {
            refuseEnrollment(
                publicKeyHex, deviceName,
                EnrollmentRefusal.UntrustedEndorsement(
                    "EK certificate is not currently valid: ${e.message}"
                )
            )
        }

        val verifier = idevidVerifier
            ?: refuseEnrollment(
                publicKeyHex, deviceName,
                EnrollmentRefusal.UntrustedEndorsement(
                    "no IDevID verifier is configured, so the EK certificate cannot be checked"
                )
            )

        // The reasons below never carry certificate bytes.
        when (val result = verifier.verify(listOf(ekCertificate.encoded))) {
            is IDevIDVerificationResult.Trusted ->
                Log.i(TAG, "EK certificate chains to a trusted root (${result.trustLevel})")

            is IDevIDVerificationResult.SelfSigned ->
                refuseEnrollment(
                    publicKeyHex, deviceName,
                    EnrollmentRefusal.UntrustedEndorsement("EK certificate is self-signed")
                )

            is IDevIDVerificationResult.Untrusted ->
                refuseEnrollment(
                    publicKeyHex, deviceName,
                    EnrollmentRefusal.UntrustedEndorsement(
                        "EK certificate does not chain to a trusted TPM vendor root: ${result.reason}"
                    )
                )

            is IDevIDVerificationResult.NoCertificate ->
                refuseEnrollment(
                    publicKeyHex, deviceName,
                    EnrollmentRefusal.UntrustedEndorsement("no EK certificate to verify")
                )

            is IDevIDVerificationResult.Error ->
                refuseEnrollment(
                    publicKeyHex, deviceName,
                    EnrollmentRefusal.UntrustedEndorsement(
                        "EK certificate could not be verified: ${result.message}"
                    )
                )
        }
        return ekCertificate
    }

    /**
     * The subject name for an enrollment certificate. The Noise public key is
     * the serial: it is what the rest of the app keys a paired device on, so a
     * certificate that names it can be tied back to a session.
     */
    internal fun enrollmentSubject(
        deviceName: String,
        publicKeyHex: String,
        organizationalUnit: String
    ): X500Name = X500NameBuilder(BCStyle.INSTANCE).apply {
        addRDN(BCStyle.O, "xKey")
        addRDN(BCStyle.OU, organizationalUnit)
        addRDN(BCStyle.SERIALNUMBER, publicKeyHex)
        addRDN(BCStyle.CN, deviceName.ifBlank { publicKeyHex })
    }.build()

    /**
     * Serialize PCR values map to a ByteArray for storage.
     * Format: [count:4][index0:4][len0:4][value0:len0][index1:4][len1:4][value1:len1]...
     */
    internal fun serializePCRValues(pcrValues: Map<Int, ByteArray>): ByteArray {
        val buffer = java.io.ByteArrayOutputStream()
        val dataOut = java.io.DataOutputStream(buffer)

        dataOut.writeInt(pcrValues.size)
        for ((index, value) in pcrValues) {
            dataOut.writeInt(index)
            dataOut.writeInt(value.size)
            dataOut.write(value)
        }

        return buffer.toByteArray()
    }
}

/**
 * Raised when a verification step fails. Distinct from a transport or
 * protocol failure: this one means the desktop answered, and the answer was
 * not good enough to certify.
 */
internal class EnrollmentRefusedException(val refusal: EnrollmentRefusal) :
    Exception("${refusal.auditName}: ${refusal.detail}")
