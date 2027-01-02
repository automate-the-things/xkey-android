// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Copyright (c) 2027 Jeremy Hahn
 * Copyright (c) 2027 Automate The Things, LLC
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
package com.automatethethings.xkey.ca

import org.bouncycastle.asn1.ASN1Encodable
import org.bouncycastle.asn1.ASN1ObjectIdentifier
import org.bouncycastle.asn1.ASN1OctetString
import org.bouncycastle.asn1.ASN1Primitive
import org.bouncycastle.asn1.ASN1Sequence
import org.bouncycastle.asn1.ASN1TaggedObject
import org.bouncycastle.asn1.ASN1UTF8String
import java.security.cert.CertPathValidator
import java.security.cert.CertPathValidatorException
import java.security.cert.CertificateFactory
import java.security.cert.PKIXParameters
import java.security.cert.TrustAnchor
import java.security.cert.X509Certificate
import java.util.Date

/** Two certificates are not the IDevID and the IAK of one TPM; the message says why. */
internal class NotOneTpmException(message: String) : Exception(message)

/**
 * A verifier's check that two certificates are the IDevID and the IAK of one
 * TPM, written from TCG "TPM 2.0 Keys for Device Identity and Attestation",
 * Version 1.1, section 8. It reads the certificates' own bytes and shares
 * nothing with the code that issues them, so the two can disagree.
 */
internal object TcgIdentityPair {

    private const val SUBJECT_ALT_NAME = "2.5.29.17"
    private const val CERTIFICATE_POLICIES = "2.5.29.32"
    private const val HARDWARE_MODULE_NAME = "1.3.6.1.5.5.7.8.4"
    private const val PERMANENT_IDENTIFIER = "1.3.6.1.5.5.7.8.3"
    private const val TPM_2_0 = "2.23.133.1.2"
    private const val EK_CERTIFICATE_SHA256 = "2.23.133.12.1"
    private const val VERIFIED_TPM_RESIDENCY = "2.23.133.11.1.1"
    private const val IDEVID = "2.23.133.11.1.2"
    private const val IAK = "2.23.133.11.1.3"

    /** One TPM as a certificate names it. */
    private data class Name(val hwSerialNum: List<Byte>, val permanentIdentifier: String)

    /**
     * Returns when [idevid] and [iak] are one TPM's pair, both issued under
     * [intermediate] and [root] and valid at [at], or now without it.
     *
     * @throws NotOneTpmException when they are not
     */
    fun check(
        idevid: X509Certificate, iak: X509Certificate, intermediate: X509Certificate, root: X509Certificate,
        at: Date? = null
    ) {
        listOf("IDevID" to idevid, "IAK" to iak).forEach { (role, certificate) ->
            demand(certificate.basicConstraints == -1) { "the $role certificate is a CA's" }
            demand(certificate.keyUsage?.get(0) == true) { "the $role certificate is not for signatures" }
            checkChain(role, certificate, intermediate, root, at)
        }
        checkPolicies("IDevID", idevid, own = IDEVID, other = IAK)
        checkPolicies("IAK", iak, own = IAK, other = IDEVID)
        demand(nameIn("IDevID", idevid) == nameIn("IAK", iak)) { "the two certificates name different TPMs" }
    }

    private fun checkChain(
        role: String, certificate: X509Certificate, intermediate: X509Certificate, root: X509Certificate, at: Date?
    ) {
        val path = CertificateFactory.getInstance("X.509").generateCertPath(listOf(certificate, intermediate))
        val parameters = PKIXParameters(setOf(TrustAnchor(root, null))).apply {
            isRevocationEnabled = false
            date = at
        }
        try {
            CertPathValidator.getInstance("PKIX").validate(path, parameters)
        } catch (e: CertPathValidatorException) {
            throw NotOneTpmException("the $role certificate does not chain to the issuing CA: ${e.message}")
        }
    }

    private fun checkPolicies(role: String, certificate: X509Certificate, own: String, other: String) {
        val policies = ASN1Sequence.getInstance(extension(role, certificate, CERTIFICATE_POLICIES))
            .map { oid(ASN1Sequence.getInstance(it).getObjectAt(0)) }
        demand(VERIFIED_TPM_RESIDENCY in policies) { "the $role certificate does not say its key is in a TPM" }
        demand(own in policies) { "the $role certificate lacks the $role policy" }
        demand(other !in policies) { "the $role certificate has the policy of the other key" }
    }

    private fun nameIn(role: String, certificate: X509Certificate): Name {
        val otherNames = ASN1Sequence.getInstance(extension(role, certificate, SUBJECT_ALT_NAME))
            .map { ASN1TaggedObject.getInstance(it) }
            .filter { it.tagNo == 0 }
            .map { ASN1Sequence.getInstance(it, false) }

        /** The value of the one otherName of [type]: a sequence of two. */
        fun only(type: String): ASN1Sequence {
            val found = otherNames.filter { oid(it.getObjectAt(0)) == type }
            demand(found.size == 1) { "the $role certificate has ${found.size} names of type $type" }
            return ASN1Sequence.getInstance(ASN1TaggedObject.getInstance(found[0].getObjectAt(1)), true)
        }

        val module = only(HARDWARE_MODULE_NAME)
        demand(oid(module.getObjectAt(0)) == TPM_2_0) { "the $role certificate's module is not a TPM 2.0" }
        val serial = ASN1OctetString.getInstance(module.getObjectAt(1)).octets
        demand(serial.isNotEmpty()) { "the $role certificate's module has no serial" }

        val identifier = only(PERMANENT_IDENTIFIER)
        demand(identifier.size() == 2 && oid(identifier.getObjectAt(1)) == EK_CERTIFICATE_SHA256) {
            "the $role certificate's identifier is not the digest of an EK certificate"
        }
        val value = ASN1UTF8String.getInstance(identifier.getObjectAt(0)).string
        demand(value.isNotEmpty()) { "the $role certificate's identifier is empty" }
        return Name(serial.toList(), value)
    }

    private fun extension(role: String, certificate: X509Certificate, oid: String): ASN1Primitive {
        val value = certificate.getExtensionValue(oid)
            ?: throw NotOneTpmException("the $role certificate has no extension $oid")
        return ASN1Primitive.fromByteArray(ASN1OctetString.getInstance(value).octets)
    }

    private fun oid(value: ASN1Encodable): String = ASN1ObjectIdentifier.getInstance(value).id

    private inline fun demand(holds: Boolean, reason: () -> String) {
        if (!holds) throw NotOneTpmException(reason())
    }
}
