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
package com.automatethethings.xkey.password

import java.io.ByteArrayInputStream
import java.security.MessageDigest
import java.security.cert.CertPathValidator
import java.security.cert.CertPathValidatorException
import java.security.cert.CertificateExpiredException
import java.security.cert.CertificateFactory
import java.security.cert.CertificateNotYetValidException
import java.security.cert.PKIXCertPathValidatorResult
import java.security.cert.PKIXParameters
import java.security.cert.TrustAnchor
import java.security.cert.X509Certificate
import java.util.Date
import org.bouncycastle.asn1.ASN1OctetString
import org.bouncycastle.util.encoders.Hex

/**
 * Decides from evidence made by a card or an authenticator whether a vault
 * factor's key is used only with its PIN.
 *
 * The evidence comes from the paired desktop and is not trusted: it counts only
 * when its certificates lead to one of the roots the caller gives. The phone's
 * own trust store is not asked, since it holds the authorities that vouch for
 * devices and not the makers of keys. With no root nothing verifies. Makers'
 * certificates are not checked for revocation: the phone may be offline.
 *
 * It reads no settings and no network, and it writes no log. No evidence makes
 * it throw.
 */
object KeyUseEvidence {

    /** A PIV slot's attestation certificate ([PivKeyEvidence]). */
    const val FORMAT_PIV = "piv"

    /** A passkey's registration ([WebAuthnKeyEvidence]). */
    const val FORMAT_WEBAUTHN = "webauthn"

    private const val KEY_CERT_SIGN = 5

    /**
     * Evidence as it was received. [chain] holds the certificates above the
     * statement, the statement's issuer first, each one DER certificate. A
     * registration carries its certificates itself, so its [chain] is empty.
     */
    class Evidence(val format: String, val statement: ByteArray, val chain: List<ByteArray>)

    /** What [check] found. */
    sealed interface Answer

    /**
     * The evidence is genuine and names the enrolled key. It speaks for the use
     * of a PIN only when [needsPin] is true. For [FORMAT_WEBAUTHN] that means the
     * user was verified when the passkey was made, not that each later use asks
     * for it. [rootSha256] is the hex SHA-256 of the root's DER.
     */
    data class Verified(val format: String, val needsPin: Boolean, val rootSha256: String) : Answer

    /** The evidence says nothing about the enrolled key. */
    data class NotVerified(val reason: Reason) : Answer

    enum class Reason {
        /** The format is none that this class reads. */
        UNKNOWN_FORMAT,

        /** The evidence is not in the form its format has. */
        MALFORMED,

        /** The evidence can be read, and a check of it failed. */
        NOT_VERIFIED
    }

    /** Checks [evidence] for the key factor [key] against the makers' [roots]. */
    fun check(evidence: Evidence, key: VaultKeySeal.FactorKey, roots: Collection<X509Certificate>): Answer =
        check(evidence, key, null, roots)

    /**
     * Checks [evidence] for [passkey] against the makers' [roots]. Without the
     * passkey's relying party, which only an enrollment has, nothing verifies.
     */
    fun check(
        evidence: Evidence,
        passkey: PasswordVaultCredential.Passkey,
        roots: Collection<X509Certificate>
    ): Answer = check(evidence, null, passkey, roots)

    private fun check(
        evidence: Evidence,
        key: VaultKeySeal.FactorKey?,
        passkey: PasswordVaultCredential.Passkey?,
        roots: Collection<X509Certificate>
    ): Answer = try {
        when (evidence.format) {
            FORMAT_PIV -> key?.let { piv(evidence, it, roots) }
            FORMAT_WEBAUTHN -> passkey?.let { webAuthn(evidence, it, roots) }
            else -> NotVerified(Reason.UNKNOWN_FORMAT)
        } ?: NotVerified(Reason.NOT_VERIFIED)
    } catch (_: Exception) {
        // The certificate, ASN.1, CBOR and JSON readers report malformed input by many types.
        NotVerified(Reason.MALFORMED)
    }

    // The chain is checked first: nothing else reads a certificate that no listed maker stands for.

    private fun piv(evidence: Evidence, key: VaultKeySeal.FactorKey, roots: Collection<X509Certificate>): Answer? {
        val slot = certificate(evidence.statement)
        val root = rootOf(listOf(slot) + evidence.chain.map(::certificate), roots) ?: return null
        if (!PivKeyEvidence.attests(slot, key)) return null
        return Verified(FORMAT_PIV, PivKeyEvidence.needsPin(slot), sha256Hex(root))
    }

    private fun webAuthn(
        evidence: Evidence,
        passkey: PasswordVaultCredential.Passkey,
        roots: Collection<X509Certificate>
    ): Answer? {
        val registration = WebAuthnKeyEvidence.read(evidence.statement)
        // The registration carries its own chain, and what a second one would mean is not defined.
        if (evidence.chain.isNotEmpty() || !registration.registers(passkey)) return null
        val certificates = registration.certificates.map(::certificate)
        val root = rootOf(certificates, roots) ?: return null
        if (!registration.isSignedBy(certificates.first())) return null
        return Verified(FORMAT_WEBAUTHN, registration.userVerified, sha256Hex(root))
    }

    /**
     * Reads one DER certificate. The platform's factory also takes PEM and
     * ignores what follows the certificate, so the bytes are compared.
     */
    private fun certificate(der: ByteArray): X509Certificate {
        val certificate = CertificateFactory.getInstance("X.509")
            .generateCertificate(ByteArrayInputStream(der)) as X509Certificate
        require(certificate.encoded.contentEquals(der)) { "not one DER certificate" }
        return certificate
    }

    /**
     * The root of [roots] that [chain], leaf first, leads to, or null. The path
     * ends below the first certificate that is itself listed, so a leaf that is
     * a listed root has no path.
     */
    private fun rootOf(chain: List<X509Certificate>, roots: Collection<X509Certificate>): X509Certificate? {
        val now = Date()
        val anchors = roots.filter { isAuthority(it, now) }.mapTo(HashSet()) { TrustAnchor(it, null) }
        val path = chain.takeWhile { it !in roots }
        if (anchors.isEmpty() || path.isEmpty()) return null
        val params = PKIXParameters(anchors).apply {
            isRevocationEnabled = false
            date = now
        }
        val result = try {
            CertPathValidator.getInstance("PKIX")
                .validate(CertificateFactory.getInstance("X.509").generateCertPath(path), params)
        } catch (_: CertPathValidatorException) {
            return null
        }
        val root = (result as PKIXCertPathValidatorResult).trustAnchor.trustedCert
        // PKIX does not apply the anchor's own path length.
        return root.takeIf { path.size - 1 <= it.basicConstraints }
    }

    /** What PKIX takes as given of an anchor: that it is an authority, may sign certificates and is valid [now]. */
    private fun isAuthority(root: X509Certificate, now: Date): Boolean {
        val usage = root.keyUsage
        if (root.basicConstraints < 0 || (usage != null && !usage[KEY_CERT_SIGN])) return false
        return try {
            root.checkValidity(now)
            true
        } catch (_: CertificateExpiredException) {
            false
        } catch (_: CertificateNotYetValidException) {
            false
        }
    }

    private fun sha256Hex(certificate: X509Certificate): String =
        Hex.toHexString(MessageDigest.getInstance("SHA-256").digest(certificate.encoded))
}

/** The value of the extension [oid] without the OCTET STRING every extension is wrapped in, or null for none. */
internal fun X509Certificate.extensionOctets(oid: String): ByteArray? =
    getExtensionValue(oid)?.let { ASN1OctetString.getInstance(it).octets }
