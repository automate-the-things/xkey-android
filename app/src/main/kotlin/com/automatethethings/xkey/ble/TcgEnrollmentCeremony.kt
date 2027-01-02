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

package com.automatethethings.xkey.ble

import android.util.Log
import com.automatethethings.xkey.audit.AuditLogger
import com.automatethethings.xkey.ca.AndroidCA
import com.automatethethings.xkey.ca.CertificateProfile
import com.automatethethings.xkey.ca.EnrolledDevice
import com.automatethethings.xkey.ca.EnrolledDeviceRepository
import com.automatethethings.xkey.ca.EnrollmentRefusal
import com.automatethethings.xkey.ca.EnrollmentRefusalRecord
import com.automatethethings.xkey.ca.TcgDeviceIdentityName
import com.automatethethings.xkey.ca.TcgDeviceIdentityNameException
import com.automatethethings.xkey.crypto.TcgCsrException
import com.automatethethings.xkey.crypto.TcgCsrIDevID
import com.automatethethings.xkey.crypto.TpmCertifyVerifier
import com.automatethethings.xkey.crypto.TpmMakeCredential
import com.automatethethings.xkey.crypto.TpmQuoteException
import com.automatethethings.xkey.crypto.TpmStructureException
import com.automatethethings.xkey.protocol.ErrorCodes
import com.automatethethings.xkey.protocol.MethodNames
import com.automatethethings.xkey.protocol.ProtocolException
import com.automatethethings.xkey.protocol.RemoteActivateCredentialParams
import com.automatethethings.xkey.protocol.RemoteActivateCredentialResult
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
import org.json.JSONObject
import java.security.MessageDigest
import java.security.interfaces.ECPublicKey
import java.security.interfaces.RSAPublicKey
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Sends one enrollment request to the desktop being enrolled and returns the
 * result object of its reply. A remote error or a missing reply throws
 * [ProtocolException], which the ceremony records as a refusal.
 */
fun interface EnrollmentRequester {
    suspend fun request(method: String, params: JSONObject): JSONObject
}

/**
 * Ends a ceremony because an xkms server is configured as the certificate
 * authority: this phone issues a desktop nothing and records nothing for it.
 */
class XkmsServerConfiguredException : IllegalStateException(
    "an xkms server is configured as the certificate authority, so this phone cannot enroll the desktop"
)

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
 * [daysToIssueFor] answers how many days the certificates are valid, or null
 * when an xkms server is configured as the certificate authority and this phone
 * may not issue them. It is asked once, directly before the first of them is
 * issued, and must take both answers from one reading of the settings: a
 * change between two readings would otherwise go unnoticed, and the two
 * certificates of one enrollment are issued for the same number of days.
 *
 * [xkmsServerConfigured] answers whether an xkms server is configured as the
 * certificate authority. It is asked before the certificates are sent and again
 * before anything is recorded. Once it answers true, or [daysToIssueFor] null,
 * the ceremony ends with [XkmsServerConfiguredException]. A settings read that
 * fails ends the ceremony with its own cause.
 *
 * [allowedPcrBanks] answers the PCR banks the desktop's quote may use. It is
 * asked when the enrollment package is verified, before the credential
 * activation, and again directly before the quote is asked for, so that a
 * policy changed in between counts.
 *
 * [onboardingRequired] is set when trusted computing requires a trusted IDevID
 * or full attestation: the desktop is then trusted only once the ceremony has
 * completed, so any failure of it refuses the desktop. Its paired record (and
 * an enrolled record, if one was written) is removed, and a failure that is
 * not already a refusal is audited and recorded as one.
 *
 * A failure acts only on the pairing the ceremony ran in: when the desktop was
 * unpaired and paired again meanwhile, a refusal is audited but not recorded,
 * and the later pairing and an enrolled record of it stay; the record this
 * ceremony wrote is removed all the same. A ceremony runs once.
 */
class TcgEnrollmentCeremony(
    private val requester: EnrollmentRequester,
    private val ca: AndroidCA,
    private val enrolledRepo: EnrolledDeviceRepository,
    private val pairedRepo: PairedDeviceRepository?,
    private val idevidVerifier: IDevIDVerifier?,
    private val isCurrent: () -> Boolean,
    private val xkmsServerConfigured: suspend () -> Boolean,
    private val daysToIssueFor: suspend () -> Int?,
    private val allowedPcrBanks: suspend () -> Set<String>,
    private val onboardingRequired: Boolean = false
) {
    /** The pairing [run] started in, or null while it is not known. */
    private var pairingAtStart: Long? = null

    /** Set by the first [run]: [pairingAtStart] is that run's and no other's. */
    private val started = AtomicBoolean(false)

    private fun ByteArray.toHexString(): String = joinToString("") { "%02x".format(it) }

    internal companion object {
        // The ceremony logs under the server's tag, where it ran before it had
        // a class of its own.
        private const val TAG = "XKeyGattServer"

        internal val ENROLLMENT_PCR_INDICES = DesktopQuoteCheck.PCR_INDICES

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
     * @throws XkmsServerConfiguredException when an xkms server is configured
     *   before the certificates are issued, before they are sent or before they
     *   are recorded
     * @throws IllegalStateException when this ceremony has been run before
     */
    suspend fun run(publicKeyHex: String, deviceName: String) {
        // Outside the try: a second call is a caller's error, not a failed
        // ceremony, so it refuses and removes nothing.
        check(started.compareAndSet(false, true)) { "an enrollment ceremony runs only once" }
        var enrolled = false
        try {
            // The pairing this ceremony runs in, read before anything is asked:
            // what it proves belongs to this pairing and to no later one.
            val pairing = pairedRepo?.pairingGeneration(publicKeyHex)
            pairingAtStart = pairing

            // Step 1: the enrollment package. Both public keys and the EK
            // certificate arrive here, which is why the ceremony needs no
            // separate key-fetch round trips.
            // A desktop that cannot answer (no TPM, no EK certificate, no
            // reply) was never challenged: that is an interoperability
            // problem, recorded so the device screen says why.
            val packageResult = requester.ask(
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
            // The name both certificates carry. It comes from the certificate
            // just verified; what the desktop calls itself has no part in it.
            val tpmName = try {
                TcgDeviceIdentityName(ekCertificate)
            } catch (e: TcgDeviceIdentityNameException) {
                refuseEnrollment(
                    publicKeyHex, deviceName,
                    EnrollmentRefusal.UntrustedEndorsement(
                        "the EK certificate does not name its TPM: ${e.message}"
                    )
                )
            }
            val ekFingerprint = MessageDigest.getInstance("SHA-256")
                .digest(ekCertificate.encoded).toHexString()

            // Verification above parsed both public areas and refused the CSR
            // if either was unreadable, so these are resolved and sound.
            val iak = csr.iak
            val idevid = csr.idevid

            // The quote of step 4 is made in the PCR bank of this IAK. When
            // that bank is refused the activation could lead to nothing, so
            // the desktop's TPM is not asked for it.
            val quoteCheck = DesktopQuoteCheck(requester, allowedPcrBanks)
            quoteCheck.refusalBeforeAsking(iak)?.let {
                refuseEnrollment(publicKeyHex, deviceName, refusalOf(it))
            }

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

            val activated = requester.ask(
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

            // Step 4: a fresh quote, bound to a nonce this phone chose. The
            // check looks at the PCR bank again before it asks: the policy can
            // have changed during the activation.
            val checked = when (val result = quoteCheck.run(iak)) {
                is QuoteCheck.Verified -> result
                is QuoteCheck.BankRefused -> refuseEnrollment(publicKeyHex, deviceName, refusalOf(result))
                is QuoteCheck.NoAnswer -> refuseEnrollment(
                    publicKeyHex, deviceName, EnrollmentRefusal.ActivationUnsupported(result.detail)
                )
                is QuoteCheck.Invalid -> refuseEnrollment(
                    publicKeyHex, deviceName, EnrollmentRefusal.QuoteInvalid(result.detail)
                )
            }
            val quote = checked.quote
            // Recorded with the certificate, and only when the ceremony completes.
            val quoteVerifiedAt = checked.verifiedAt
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
            // during the ceremony is issued nothing. With an xkms server
            // configured this phone issues no desktop anything. One reading of
            // the settings gives both answers; nothing reads them after it.
            val validityDays = daysToIssueFor() ?: throw XkmsServerConfiguredException()
            if (!isCurrent()) throw PeerNotPairedException(publicKeyHex)
            val iakCertificate = ca.issueForPublicKey(
                publicKey = iak.publicKey,
                subject = enrollmentSubject(deviceName, publicKeyHex, "IAK"),
                profile = CertificateProfile.TcgIAK(tpmName, validityDays)
            )
            val idevidCertificate = ca.issueForPublicKey(
                publicKey = idevid.publicKey,
                subject = enrollmentSubject(deviceName, publicKeyHex, "IDevID"),
                profile = CertificateProfile.TcgIDevID(tpmName, validityDays)
            )
            Log.i(TAG, "Issued IAK and IDevID certificates for $deviceName")

            // Step 7: hand both back, then record what was verified.
            // An error answer, or a reply that does not parse, says nothing
            // about whether the desktop stored the certificates: it is
            // refused and recorded like a fault at steps 1, 3 and 4, and
            // nothing is enrolled. A well-formed reply carrying stored = false
            // is refused the same way: a desktop that has not provisioned its
            // certificates is not enrolled. With an xkms server configured by
            // now the desktop is sent nothing.
            if (xkmsServerConfigured()) throw XkmsServerConfiguredException()
            val stored = requester.ask(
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
                iakPublicArea = iak.raw,
                enrolledInPairing = pairing,
                idevidCertificateDER = idevidCertificate.certificate,
                idevidCertificateChain = idevidCertificate.chain,
                initialQuote = quote.quoted,
                initialQuoteSignature = quote.signature,
                initialPCRs = serializePCRValues(quote.pcrValues),
                initialEventLog = null,
                enrolledAt = System.currentTimeMillis(),
                trustLevel = TRUST_LEVEL_FULL_ATTESTATION
            )
            if (xkmsServerConfigured()) throw XkmsServerConfiguredException()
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
            // audited, and recorded unless the store failed or the desktop is
            // in a later pairing.
            if (onboardingRequired) unpairRefused(publicKeyHex, deviceName, e)
            throw e
        } catch (e: Exception) {
            // Cancellation included: a ceremony that never completes refuses
            // the desktop all the same. The original exception is rethrown.
            Log.e(TAG, "Enrollment failed for $deviceName", e)
            if (onboardingRequired) {
                // The enrolled record goes first, so a refusal is never stored
                // beside the enrollment it ends; the unpairing goes last, so a
                // screen that follows the paired devices finds the reason. Each
                // step fails on its own: neither a lost refusal nor a desktop
                // left paired may follow from another step's failure.
                //
                // The record this ceremony wrote names the pairing it ran in
                // and goes in every case. One of a later pairing names that
                // pairing, so the store keeps it, and no refusal is stored.
                val pairedAgain = isPairedAgain(publicKeyHex)
                try {
                    if (enrolled) enrolledRepo.removeRecordOfPairing(publicKeyHex, pairingAtStart)
                } catch (storeFailure: Exception) {
                    Log.e(TAG, "The enrolled record of $deviceName could not be removed", storeFailure)
                }
                try {
                    recordRefusal(
                        enrolledRepo.takeUnless { pairedAgain }, publicKeyHex, deviceName,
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
     * Whether the desktop is paired under another number now than when [run]
     * started. False when either number is not known: a failure is then handled
     * as one of the current pairing, so it never leaves a desktop paired.
     */
    private fun isPairedAgain(publicKeyHex: String): Boolean {
        val start = pairingAtStart ?: return false
        val current = try {
            pairedRepo?.pairingGeneration(publicKeyHex)
        } catch (e: Exception) {
            Log.e(TAG, "The current pairing could not be read", e)
            null
        }
        return current != null && current != start
    }

    /**
     * Removes the paired record of a desktop that trusted computing refuses
     * because its ceremony did not complete, which also ends its live session.
     * A later pairing of the desktop stays; the store decides that in the same
     * step as the removal. A pairing not known at the start is removed by key.
     * A failure is logged and attached to [cause], which the caller rethrows.
     */
    private fun unpairRefused(publicKeyHex: String, deviceName: String, cause: Exception) {
        Log.w(TAG, "Trusted computing requires a completed enrollment; unpairing $deviceName")
        try {
            val pairing = pairingAtStart
            if (pairing == null) {
                pairedRepo?.removeDevice(publicKeyHex)
            } else if (pairedRepo?.removeDevice(publicKeyHex, pairing) == false) {
                Log.w(TAG, "$deviceName was paired again during its enrollment; the later pairing stays")
            }
        } catch (unpairFailure: Exception) {
            Log.e(TAG, "$deviceName could not be unpaired", unpairFailure)
            // An exception cannot suppress itself.
            if (unpairFailure !== cause) cause.addSuppressed(unpairFailure)
        }
    }

    /**
     * Ends enrollment with [refusal], recorded beside this ceremony's
     * enrollment list, or only audited when the desktop is in a later pairing.
     */
    internal fun refuseEnrollment(
        deviceId: String,
        deviceName: String,
        refusal: EnrollmentRefusal
    ): Nothing = refuseEnrollment(
        enrolledRepo.takeUnless { isPairedAgain(deviceId) }, deviceId, deviceName, refusal
    )

    /** The refusal a refused PCR bank ends enrollment with, the same wherever the bank is checked. */
    private fun refusalOf(refused: QuoteCheck.BankRefused): EnrollmentRefusal = when (refused) {
        is QuoteCheck.NoPcrBank -> EnrollmentRefusal.MalformedPackage(refused.detail)
        is QuoteCheck.BankNotAllowed -> EnrollmentRefusal.QuoteInvalid(refused.detail)
    }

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
