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

import org.bouncycastle.asn1.ASN1Encodable
import org.bouncycastle.asn1.ASN1Integer
import org.bouncycastle.asn1.ASN1ObjectIdentifier
import org.bouncycastle.asn1.DEROctetString
import org.bouncycastle.asn1.DERSequence
import org.bouncycastle.asn1.DERSet
import org.bouncycastle.asn1.DERUTF8String
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x500.X500NameBuilder
import org.bouncycastle.asn1.x500.style.BCStyle
import org.bouncycastle.asn1.x509.AuthorityKeyIdentifier
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.GeneralName
import org.bouncycastle.asn1.x509.GeneralNames
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.math.BigInteger
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec
import java.util.Date

/** [TcgDeviceIdentityName], built from real EK certificates of every form it has to read or refuse. */
class TcgDeviceIdentityNameTest {

    private companion object {
        val MANUFACTURER = ASN1ObjectIdentifier("2.23.133.2.1")
        val MODEL = ASN1ObjectIdentifier("2.23.133.2.2")
        val KEY_IDENTIFIER = byteArrayOf(0x0a, 0x1b, 0xcd.toByte(), 0x00, 0xef.toByte())
        val SUBJECT = X500Name("CN=TPM EK")
        val EMPTY_SUBJECT: X500Name = X500NameBuilder(BCStyle.INSTANCE).build()
    }

    private val keys = KeyPairGenerator.getInstance("EC")
        .apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()

    /** An extension of an EK certificate: its OID and its value. */
    private class Ext(val oid: ASN1ObjectIdentifier, val value: ASN1Encodable)

    private fun ekCertificate(
        subject: X500Name = SUBJECT,
        serial: BigInteger = BigInteger.valueOf(0x1234),
        keyIdentifier: ByteArray? = KEY_IDENTIFIER,
        extensions: List<Ext> = listOf(alternativeName(vendorName("id:49465800")))
    ): X509Certificate {
        val now = System.currentTimeMillis()
        val builder = JcaX509v3CertificateBuilder(
            X500Name("CN=TPM vendor"), serial, Date(now - 60_000), Date(now + 86_400_000), subject, keys.public
        )
        keyIdentifier?.let { builder.addExtension(Extension.authorityKeyIdentifier, false, AuthorityKeyIdentifier(it)) }
        extensions.forEach {
            // RFC 5280: critical when the alternative name is the only name.
            val onlyName = it.oid == Extension.subjectAlternativeName && subject == EMPTY_SUBJECT
            builder.addExtension(it.oid, onlyName, it.value)
        }
        return JcaX509CertificateConverter()
            .getCertificate(builder.build(JcaContentSignerBuilder("SHA256withECDSA").build(keys.private)))
    }

    /** The vendor beside the model in one RDN, as TPM vendors write it. */
    private fun vendorName(vendor: String): X500Name = X500NameBuilder(BCStyle.INSTANCE)
        .addMultiValuedRDN(
            arrayOf(MODEL, MANUFACTURER), arrayOf<ASN1Encodable>(DERUTF8String("SLB9670"), DERUTF8String(vendor))
        )
        .build()

    private fun alternativeName(vararg names: X500Name) = Ext(
        Extension.subjectAlternativeName,
        GeneralNames(
            (listOf(GeneralName(GeneralName.dNSName, "tpm.example.com")) + names.map { GeneralName(it) })
                .toTypedArray()
        )
    )

    private fun attribute(type: ASN1ObjectIdentifier, value: ASN1Encodable) =
        DERSequence(arrayOf(type, DERSet(value)))

    /** The directory attributes of an EK certificate: the TPM specification, then the vendor. */
    private fun directoryAttributes(vendor: String) = Ext(
        Extension.subjectDirectoryAttributes,
        DERSequence(
            arrayOf(
                attribute(
                    ASN1ObjectIdentifier("2.23.133.2.16"),
                    DERSequence(arrayOf(DERUTF8String("2.0"), ASN1Integer(0), ASN1Integer(159)))
                ),
                attribute(MANUFACTURER, DERUTF8String(vendor))
            )
        )
    )

    private fun assertRefused(lacking: String, certificate: X509Certificate) {
        val e = assertThrows(TcgDeviceIdentityNameException::class.java) { TcgDeviceIdentityName(certificate) }
        assertTrue("the reason was: ${e.message}", e.message!!.contains(lacking))
    }

    @Test
    fun `the serial text is the vendor, the key identifier and the serial number in upper case`() {
        val certificate = ekCertificate(
            serial = BigInteger("0abcdef012", 16),
            extensions = listOf(alternativeName(vendorName("id:4e54c300")))
        )

        assertEquals("id:4E54C300:0A1BCD00EF:0ABCDEF012", TcgDeviceIdentityName(certificate).hwSerialNum)
    }

    @Test
    fun `the vendor is read from the subject, the directory attributes and the alternative name`() {
        val subject = vendorName("id:00000001")
        val attributes = directoryAttributes("id:00000002")
        // The vendor sits in the second directory name.
        val alternative = alternativeName(X500Name("CN=first"), vendorName("id:00000003"))

        fun vendorOf(certificate: X509Certificate) =
            TcgDeviceIdentityName(certificate).hwSerialNum.removeSuffix(":0A1BCD00EF:1234")

        assertEquals("id:00000001", vendorOf(ekCertificate(subject, extensions = emptyList())))
        assertEquals("id:00000002", vendorOf(ekCertificate(extensions = listOf(attributes))))
        assertEquals("id:00000003", vendorOf(ekCertificate(extensions = listOf(alternative))))
        assertEquals("id:00000003", vendorOf(ekCertificate(EMPTY_SUBJECT, extensions = listOf(alternative))))
        // In this order when a certificate names it in several places.
        assertEquals("id:00000001", vendorOf(ekCertificate(subject, extensions = listOf(attributes, alternative))))
        assertEquals("id:00000002", vendorOf(ekCertificate(extensions = listOf(alternative, attributes))))
    }

    @Test
    fun `a vendor value of another form is refused`() {
        val others = listOf(
            "", "id:", "49465800", "id:4946580", "id:494658000", "id:4946580G", "ID:49465800",
            " id:49465800", "id:49465800\n", "IFX", "id:\u0661\u0661\u0661\u0661\u0661\u0661\u0661\u0661"
        )
        for (vendor in others) {
            assertRefused("TPM manufacturer", ekCertificate(extensions = listOf(alternativeName(vendorName(vendor)))))
        }
        // Not passed over for a well-formed one in a later place.
        assertRefused("TPM manufacturer", ekCertificate(subject = vendorName("IFX")))
        // Not a text at all.
        val number = DERSequence(attribute(MANUFACTURER, ASN1Integer(0x49465800)))
        assertRefused("TPM manufacturer", ekCertificate(extensions = listOf(Ext(Extension.subjectDirectoryAttributes, number))))
    }

    @Test
    fun `a certificate without a vendor is refused`() {
        assertRefused("TPM manufacturer", ekCertificate(extensions = emptyList()))
        assertRefused("TPM manufacturer", ekCertificate(extensions = listOf(alternativeName(X500Name("CN=tpm")))))
        // An extension that is not what its OID says names no vendor either.
        val unreadable = Ext(Extension.subjectDirectoryAttributes, DEROctetString(byteArrayOf(1)))
        assertRefused("TPM manufacturer", ekCertificate(extensions = listOf(unreadable)))
    }

    @Test
    fun `a certificate without an authority key identifier is refused`() {
        assertRefused("authority key identifier", ekCertificate(keyIdentifier = null))
        assertRefused("authority key identifier", ekCertificate(keyIdentifier = ByteArray(0)))
        // The extension is there and identifies the issuer by name only.
        val byIssuer = Ext(
            Extension.authorityKeyIdentifier,
            AuthorityKeyIdentifier(GeneralNames(GeneralName(X500Name("CN=root"))), BigInteger.ONE)
        )
        assertRefused(
            "authority key identifier",
            ekCertificate(
                keyIdentifier = null, extensions = listOf(alternativeName(vendorName("id:49465800")), byIssuer)
            )
        )
    }

    @Test
    fun `a serial number that is not positive is refused`() {
        assertRefused("serial number", ekCertificate(serial = BigInteger.ZERO))
        assertRefused("serial number", ekCertificate(serial = BigInteger.valueOf(-0x1234)))
    }

    @Test
    fun `a serial number with a high first bit has no leading zero byte`() {
        val name = TcgDeviceIdentityName(ekCertificate(serial = BigInteger("ff01", 16)))

        assertEquals("id:49465800:0A1BCD00EF:FF01", name.hwSerialNum)
    }

    @Test
    fun `the permanent identifier is the digest of the certificate`() {
        val certificate = ekCertificate()
        val digest = MessageDigest.getInstance("SHA-256").digest(certificate.encoded)

        val name = TcgDeviceIdentityName(certificate)

        assertEquals(64, name.permanentIdentifier.length)
        assertEquals(digest.joinToString("") { "%02x".format(it) }, name.permanentIdentifier)
    }

    @Test
    fun `two names are equal when they come from the same certificate`() {
        val certificate = ekCertificate()

        assertEquals(TcgDeviceIdentityName(certificate), TcgDeviceIdentityName(certificate))
        assertEquals(TcgDeviceIdentityName(certificate).hashCode(), TcgDeviceIdentityName(certificate).hashCode())
        assertNotEquals(
            TcgDeviceIdentityName(certificate),
            TcgDeviceIdentityName(ekCertificate(serial = BigInteger.valueOf(0x1235)))
        )
    }
}
