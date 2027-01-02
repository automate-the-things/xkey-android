// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Copyright (c) 2027 Jeremy Hahn
 * Copyright (c) 2027 Automate The Things, LLC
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

package com.automatethethings.xkey.ca

import com.automatethethings.xkey.util.sha256
import com.automatethethings.xkey.util.toLowerHex
import com.automatethethings.xkey.util.toUpperHex
import org.bouncycastle.asn1.ASN1Encodable
import org.bouncycastle.asn1.ASN1ObjectIdentifier
import org.bouncycastle.asn1.ASN1String
import org.bouncycastle.asn1.DEROctetString
import org.bouncycastle.asn1.DERSequence
import org.bouncycastle.asn1.DERTaggedObject
import org.bouncycastle.asn1.DERUTF8String
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.Attribute
import org.bouncycastle.asn1.x509.AuthorityKeyIdentifier
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.GeneralName
import org.bouncycastle.asn1.x509.GeneralNames
import org.bouncycastle.asn1.x509.SubjectDirectoryAttributes
import org.bouncycastle.cert.jcajce.JcaX509CertificateHolder
import java.math.BigInteger
import java.security.cert.X509Certificate

/** An EK certificate lacks something the name of its TPM is made of; the message says what. */
class TcgDeviceIdentityNameException(message: String, cause: Throwable? = null) : Exception(message, cause)

/**
 * The name of one TPM as the certificates of its keys carry it (TCG "TPM 2.0
 * Keys for Device Identity and Attestation", Version 1.1, section 8): a
 * hardwareModuleName (RFC 4108) and a permanentIdentifier (RFC 4043).
 *
 * Every value comes from the endorsement key certificate given here and from
 * nothing else, so the caller passes only one it has verified.
 *
 * @throws TcgDeviceIdentityNameException when the certificate has no TPM
 *   manufacturer of the form this name needs, no authority key identifier or
 *   no positive serial number
 */
class TcgDeviceIdentityName(ekCertificate: X509Certificate) {

    /** The TPM's serial text: manufacturer, EK issuer key identifier and EK serial number. */
    val hwSerialNum: String

    /** The SHA-256 digest of the EK certificate, in lower-case hexadecimal. */
    val permanentIdentifier: String

    init {
        val holder = reading("encoding") { JcaX509CertificateHolder(ekCertificate) }
        hwSerialNum = listOf(
            serialTextManufacturer(reading("TPM manufacturer") { manufacturerOf(holder) }),
            reading("authority key identifier") { issuerKeyIdentifierOf(holder) }.toUpperHex(),
            magnitudeOf(ekCertificate.serialNumber).toUpperHex()
        ).joinToString(":")
        permanentIdentifier = sha256(ekCertificate.encoded).toLowerHex()
    }

    /** The two otherName entries of the subjectAltName, the hardwareModuleName first. */
    fun toGeneralNames(): List<GeneralName> = listOf(
        otherName(
            HARDWARE_MODULE_NAME,
            DERSequence(arrayOf(HW_TYPE_TPM_2_0, DEROctetString(hwSerialNum.toByteArray(Charsets.US_ASCII))))
        ),
        otherName(
            PERMANENT_IDENTIFIER,
            DERSequence(arrayOf(DERUTF8String(permanentIdentifier), ASSIGNER_EK_CERTIFICATE_SHA256))
        )
    )

    override fun equals(other: Any?): Boolean =
        other is TcgDeviceIdentityName &&
            hwSerialNum == other.hwSerialNum && permanentIdentifier == other.permanentIdentifier

    override fun hashCode(): Int = 31 * hwSerialNum.hashCode() + permanentIdentifier.hashCode()

    private companion object {
        /** id-on-hardwareModuleName (RFC 4108). */
        val HARDWARE_MODULE_NAME = ASN1ObjectIdentifier("1.3.6.1.5.5.7.8.4")

        /** id-on-permanentIdentifier (RFC 4043). */
        val PERMANENT_IDENTIFIER = ASN1ObjectIdentifier("1.3.6.1.5.5.7.8.3")

        /** The hwType of a TPM 2.0. */
        val HW_TYPE_TPM_2_0 = ASN1ObjectIdentifier("2.23.133.1.2")

        /** The assigner of an identifier that is the SHA-256 digest of an EK certificate. */
        val ASSIGNER_EK_CERTIFICATE_SHA256 = ASN1ObjectIdentifier("2.23.133.12.1")

        /** tcg-at-tpmManufacturer. */
        val TPM_MANUFACTURER = ASN1ObjectIdentifier("2.23.133.2.1")

        val MANUFACTURER_FORM = Regex("id:[0-9A-Fa-f]{8}")
        const val MANUFACTURER_PREFIX = "id:"

        /** OtherName ::= SEQUENCE { type-id, value [0] EXPLICIT }. */
        fun otherName(type: ASN1ObjectIdentifier, value: ASN1Encodable) = GeneralName(
            GeneralName.otherName,
            DERSequence(arrayOf(type, DERTaggedObject(true, 0, value)))
        )

        /**
         * The manufacturer as [hwSerialNum] begins with it. The certificate's
         * form is `id:` and the vendor's four bytes in hexadecimal. The prefix
         * stays as the certificate records it and the digits are upper-case
         * like the rest of the serial text (`id:49465800`), because a verifier
         * compares that text byte for byte. Any other form is refused.
         */
        fun serialTextManufacturer(recorded: String): String {
            if (!MANUFACTURER_FORM.matches(recorded)) {
                throw TcgDeviceIdentityNameException(
                    "its TPM manufacturer is not \"id:\" and eight hexadecimal digits"
                )
            }
            return MANUFACTURER_PREFIX + recorded.removePrefix(MANUFACTURER_PREFIX).uppercase()
        }

        /**
         * The value of tcg-at-tpmManufacturer: from the subject, else from the
         * subjectDirectoryAttributes, else from a directoryName in the
         * subjectAltName, where TPM vendors usually put it.
         */
        fun manufacturerOf(holder: JcaX509CertificateHolder): String {
            val value = manufacturerIn(holder.subject)
                ?: holder.getExtension(Extension.subjectDirectoryAttributes)
                    ?.let { manufacturerIn(SubjectDirectoryAttributes.getInstance(it.parsedValue)) }
                ?: GeneralNames.fromExtensions(holder.extensions, Extension.subjectAlternativeName)
                    ?.names.orEmpty()
                    .filter { it.tagNo == GeneralName.directoryName }
                    .firstNotNullOfOrNull { manufacturerIn(X500Name.getInstance(it.name)) }
                ?: throw TcgDeviceIdentityNameException("it names no TPM manufacturer")
            return (value as? ASN1String)?.string
                ?: throw TcgDeviceIdentityNameException("its TPM manufacturer is not a text")
        }

        fun manufacturerIn(name: X500Name): ASN1Encodable? = name.rdNs
            .flatMap { it.typesAndValues.asList() }
            .firstOrNull { it.type == TPM_MANUFACTURER }
            ?.value

        fun manufacturerIn(attributes: SubjectDirectoryAttributes): ASN1Encodable? = attributes.attributes
            .map { Attribute.getInstance(it) }
            .filter { it.attrType == TPM_MANUFACTURER }
            .firstNotNullOfOrNull { it.attributeValues.firstOrNull() }

        /** The keyIdentifier of the key that signed the EK certificate. */
        fun issuerKeyIdentifierOf(holder: JcaX509CertificateHolder): ByteArray =
            AuthorityKeyIdentifier.fromExtensions(holder.extensions)
                ?.keyIdentifierOctets
                ?.takeIf { it.isNotEmpty() }
                ?: throw TcgDeviceIdentityNameException("it has no authority key identifier")

        /** [serialNumber] as its big-endian magnitude without leading zero bytes. */
        fun magnitudeOf(serialNumber: BigInteger): ByteArray {
            if (serialNumber.signum() <= 0) {
                throw TcgDeviceIdentityNameException("it has no positive serial number")
            }
            return serialNumber.toByteArray().dropWhile { it == 0.toByte() }.toByteArray()
        }

        /**
         * Runs [read]. The decoder refuses a wrong structure with exceptions of
         * several types, most of them unchecked; the certificate then has no
         * readable [what].
         */
        fun <T> reading(what: String, read: () -> T): T = try {
            read()
        } catch (e: TcgDeviceIdentityNameException) {
            throw e
        } catch (e: Exception) {
            throw TcgDeviceIdentityNameException("its $what cannot be read", e)
        }
    }
}
