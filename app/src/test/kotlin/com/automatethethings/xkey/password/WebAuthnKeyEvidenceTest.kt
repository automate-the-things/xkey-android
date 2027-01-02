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

import com.automatethethings.xkey.crypto.CborEncoder
import com.automatethethings.xkey.password.KeyUseEvidence.Answer
import com.automatethethings.xkey.password.KeyUseEvidence.Evidence
import com.automatethethings.xkey.password.KeyUseEvidence.NotVerified
import com.automatethethings.xkey.password.KeyUseEvidence.Reason
import com.automatethethings.xkey.password.KeyUseEvidence.Verified
import com.automatethethings.xkey.password.MadeRegistration.Companion.AAGUID
import com.automatethethings.xkey.password.MadeRegistration.Companion.COSE_KEY
import com.automatethethings.xkey.password.MadeRegistration.Companion.CREDENTIAL_DATA
import com.automatethethings.xkey.password.MadeRegistration.Companion.CREDENTIAL_ID
import com.automatethethings.xkey.password.MadeRegistration.Companion.EXTENSION_DATA
import com.automatethethings.xkey.password.MadeRegistration.Companion.RP_ID
import com.automatethethings.xkey.password.MadeRegistration.Companion.USER_PRESENT
import com.automatethethings.xkey.password.MadeRegistration.Companion.USER_VERIFIED
import com.automatethethings.xkey.password.MakerCertificates.Issued
import java.math.BigInteger
import org.bouncycastle.asn1.DEROctetString
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.BasicConstraints
import org.bouncycastle.cert.jcajce.JcaX509v1CertificateBuilder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import org.junit.Assert.assertEquals
import org.junit.Test

/**
 * Unit tests for [WebAuthnKeyEvidence], through [KeyUseEvidence]. Every refused
 * registration differs from a good one in the part the test names and is signed
 * correctly otherwise.
 */
class WebAuthnKeyEvidenceTest {

    private val root = MakerCertificates.authority()
    private val authenticator = MakerCertificates.authenticator(root)
    private val passkey = passkey()
    private val good = MadeRegistration(authenticator)

    private fun passkey(credentialId: ByteArray = CREDENTIAL_ID, rpId: String? = RP_ID) =
        PasswordVaultCredential.Passkey(credentialId, ByteArray(32), ByteArray(32), rpId)

    private fun document(registration: MadeRegistration) =
        MadeRegistration.document(registration.attestation(), registration.clientData)

    private fun check(
        document: String,
        passkey: PasswordVaultCredential.Passkey = this.passkey,
        chain: List<ByteArray> = emptyList()
    ): Answer = KeyUseEvidence.check(
        Evidence(KeyUseEvidence.FORMAT_WEBAUTHN, document.toByteArray(), chain), passkey, listOf(root.certificate)
    )

    private fun check(registration: MadeRegistration) = check(document(registration))

    private fun assertRefused(message: String, answer: Answer, reason: Reason = Reason.NOT_VERIFIED) =
        assertEquals(message, NotVerified(reason), answer)

    private fun assertMalformed(message: String, answer: Answer) = assertRefused(message, answer, Reason.MALFORMED)

    private fun assertVerified(message: String, answer: Answer, needsPin: Boolean = true) =
        assertEquals(message, needsPin, (answer as? Verified)?.needsPin)

    @Test
    fun `a maker's registration with user verification passes and one without it does not`() {
        val digest = org.bouncycastle.util.encoders.Hex.toHexString(MadeRegistration.sha256(root.der))
        assertEquals(Verified(KeyUseEvidence.FORMAT_WEBAUTHN, true, digest), check(good))
        val unverified = MadeRegistration(authenticator, flags = USER_PRESENT or CREDENTIAL_DATA)
        assertEquals(Verified(KeyUseEvidence.FORMAT_WEBAUTHN, false, digest), check(unverified))
    }

    @Test
    fun `an RSA certificate and one below an intermediate pass`() {
        val rsa = MakerCertificates.authenticator(root, pair = MakerCertificates.rsaKeyPair())
        assertVerified(
            "RS256",
            check(MadeRegistration(rsa, algorithm = MadeRegistration.RS256, signatureName = "SHA256withRSA"))
        )
        val batch = MakerCertificates.authority("CN=Example Batch", issuer = root)
        val below = MakerCertificates.authenticator(batch)
        assertVerified("x5c of two", check(MadeRegistration(below, certificates = listOf(below.der, batch.der))))
        assertRefused("the intermediate missing", check(MadeRegistration(below)))
    }

    @Test
    fun `self-attestation and none do not pass`() {
        assertRefused("self-attestation", check(MadeRegistration(authenticator, certificates = null)))
        assertRefused("no certificate in x5c", check(MadeRegistration(authenticator, certificates = emptyList())))
        assertRefused("none", check(MadeRegistration(authenticator, format = "none")))
        assertRefused("another form", check(MadeRegistration(authenticator, format = "fido-u2f")))
        assertRefused("another case", check(MadeRegistration(authenticator, format = "Packed")))
    }

    @Test
    fun `another credential or relying party does not pass`() {
        val other = ByteArray(32) { 9 }
        assertRefused("signed for another id", check(MadeRegistration(authenticator, credentialId = other)))
        assertRefused("signed for a longer id", check(MadeRegistration(authenticator, credentialId = CREDENTIAL_ID + 0)))
        assertRefused("signed for another party", check(MadeRegistration(authenticator, rpId = "example.org")))
        assertRefused("another passkey", check(document(good), passkey(credentialId = other)))
        assertRefused("another passkey's party", check(document(good), passkey(rpId = "example.org")))
        assertRefused("a passkey without a party", check(document(good), passkey(rpId = null)))
    }

    @Test
    fun `a changed registration does not pass`() {
        val flags = good.authenticatorData.clone().also { it[32] = (it[32].toInt() xor 0x08).toByte() }
        val counter = good.authenticatorData.clone().also { it[36] = 1 }
        val signature = good.signature.clone().also { it[it.size - 1] = (it[it.size - 1].toInt() xor 1).toByte() }
        val other = ByteArray(32) { 9 }
        fun changed(attestation: ByteArray) = check(MadeRegistration.document(attestation))

        assertRefused("flags", changed(good.attestation(authenticatorData = flags)))
        assertRefused("counter", changed(good.attestation(authenticatorData = counter)))
        assertRefused("signature", changed(good.attestation(signature = signature)))
        assertRefused("no signature", changed(good.attestation(signature = ByteArray(0))))
        val space = (MadeRegistration.clientData() + " ").toByteArray()
        assertRefused("client data", check(MadeRegistration.document(good.attestation(), space)))
        assertRefused("id", check(MadeRegistration.document(good.attestation(), id = other, rawId = CREDENTIAL_ID)))
        assertRefused("rawId", check(MadeRegistration.document(good.attestation(), rawId = other)))
        assertRefused(
            "signed by another key", check(MadeRegistration(authenticator, signer = MakerCertificates.ecKeyPair()))
        )
        val get = MadeRegistration.clientData(type = "webauthn.get")
        assertRefused("client data of a login", check(MadeRegistration(authenticator, clientData = get)))
    }

    @Test
    fun `the user's presence is needed`() {
        assertRefused("UP unset", check(MadeRegistration(authenticator, flags = USER_VERIFIED or CREDENTIAL_DATA)))
    }

    @Test
    fun `the authenticator data ends with what its flags say`() {
        val all = USER_PRESENT or USER_VERIFIED or CREDENTIAL_DATA
        val map = CborEncoder.encode(mapOf("credProtect" to 2))
        fun with(flags: Int, vararg after: ByteArray) = check(
            MadeRegistration(authenticator, flags = flags, afterCredentialId = after.fold(ByteArray(0), ByteArray::plus))
        )

        assertVerified("extensions", with(all or EXTENSION_DATA, COSE_KEY, map))
        assertMalformed("extensions without the flag", with(all, COSE_KEY, map))
        assertMalformed("the flag without extensions", with(all or EXTENSION_DATA, COSE_KEY))
        assertMalformed("two maps of extensions", with(all or EXTENSION_DATA, COSE_KEY, map, map))
        assertMalformed("extensions that are no map", with(all or EXTENSION_DATA, COSE_KEY, byteArrayOf(1)))
        assertMalformed("a byte after the key", with(all, COSE_KEY, byteArrayOf(0)))
        assertMalformed("no key", with(all))
        assertMalformed("a key that is no map", with(all, byteArrayOf(1)))
        assertMalformed("no credential flag", with(USER_PRESENT or USER_VERIFIED, COSE_KEY))
    }

    @Test
    fun `authenticator data cut anywhere is malformed`() {
        for (size in good.authenticatorData.indices) {
            val cut = good.attestation(authenticatorData = good.authenticatorData.copyOf(size))
            assertMalformed("$size bytes", check(MadeRegistration.document(cut)))
        }
    }

    @Test
    fun `a certificate that is not an authenticator's does not pass`() {
        fun signedWith(certificate: Issued) = check(MadeRegistration(certificate))
        fun subject(subject: String) = signedWith(MakerCertificates.authenticator(root, subject))
        val unit = "OU=Authenticator Attestation"

        assertVerified("small letters of a country", subject("C=se,O=Example,$unit,CN=Example"))
        assertRefused("no country", subject("O=Example,$unit,CN=Example"))
        // The DER of the PrintableString "SWE", since the name builder refuses the text.
        assertRefused("a country of three letters", subject("C=#1303535745,O=Example,$unit,CN=Example"))
        assertRefused("a country of digits", subject("C=12,O=Example,$unit,CN=Example"))
        assertRefused("no organization", subject("C=SE,$unit,CN=Example"))
        assertRefused("an empty organization", subject("C=SE,O=,$unit,CN=Example"))
        assertRefused("no unit", subject("C=SE,O=Example,CN=Example"))
        assertRefused("another unit", subject("C=SE,O=Example,OU=authenticator attestation,CN=Example"))
        assertRefused("a second unit", subject("C=SE,O=Example,$unit,OU=Other,CN=Example"))
        assertRefused("no name", subject("C=SE,O=Example,$unit"))
        assertRefused("an empty name", subject("C=SE,O=Example,$unit,CN="))
        assertRefused("no constraints", signedWith(MakerCertificates.authenticator(root, constraints = null)))
        assertRefused(
            "an authority", signedWith(MakerCertificates.authenticator(root, constraints = BasicConstraints(true)))
        )
        assertRefused("version 1", signedWith(versionOne()))
    }

    private fun versionOne(): Issued {
        val pair = MakerCertificates.ecKeyPair()
        val subject = X500Name("C=SE,O=Example,OU=Authenticator Attestation,CN=Example")
        val der = JcaX509v1CertificateBuilder(
            root.name, BigInteger.TEN, MakerCertificates.inDays(-1), MakerCertificates.inDays(1), subject, pair.public
        ).build(JcaContentSignerBuilder("SHA256withECDSA").build(root.pair.private)).encoded
        return Issued(MakerCertificates.read(der), pair)
    }

    @Test
    fun `a certificate that names another model does not pass`() {
        fun model(value: ByteArray, critical: Boolean = false): Answer {
            val extension = MakerCertificates.extension(WebAuthnKeyEvidence.AAGUID_EXTENSION, value, critical)
            return check(MadeRegistration(MakerCertificates.authenticator(root, extensions = listOf(extension))))
        }

        assertVerified("the model", model(DEROctetString(AAGUID).encoded))
        assertRefused("another model", model(DEROctetString(ByteArray(16)).encoded))
        assertRefused("a short model", model(DEROctetString(AAGUID.copyOf(15)).encoded))
        assertRefused("critical", model(DEROctetString(AAGUID).encoded, critical = true))
        assertMalformed("not wrapped", model(AAGUID))
    }

    @Test
    fun `an algorithm that is not listed or not the key's does not pass`() {
        fun algorithm(value: Any?) = check(MadeRegistration(authenticator, algorithm = value))
        assertRefused("ES384", algorithm(-35))
        assertRefused("RS1", algorithm(-65535))
        assertRefused("RS256 with an EC key", algorithm(MadeRegistration.RS256))
        assertMalformed("a name", algorithm("ES256"))
        assertMalformed("none", algorithm(null))
        val sha384 = MadeRegistration(authenticator, algorithm = -35, signatureName = "SHA384withECDSA")
        assertRefused("ES384, signed so", check(sha384))
    }

    @Test
    fun `evidence with a chain of its own does not pass`() {
        assertRefused("a chain", check(document(good), chain = listOf(root.der)))
    }

    @Test
    fun `a document or client data in another form is malformed`() {
        val json = document(good)
        fun edited(old: String, new: String): Answer {
            check(old in json) { "$old is not in the document" }
            return check(json.replace(old, new))
        }

        assertVerified("spaces and other members", edited("{\"id\"", " { \"other\": [1], \"id\""))
        assertMalformed("a repeated name", edited("\"type\"", "\"type\":\"other\",\"type\""))
        assertMalformed("another type", edited("public-key", "password"))
        assertMalformed("no rawId", edited("\"rawId\"", "\"rawID\""))
        assertMalformed("a number", edited("\"id\":\"${MadeRegistration.base64Url(CREDENTIAL_ID)}\"", "\"id\":1"))
        assertMalformed("no response", edited("\"response\"", "\"answer\""))
        val id = MadeRegistration.base64Url(CREDENTIAL_ID)
        assertMalformed("padding", edited(id, "$id="))
        // The last character of 32 bytes carries two unused bits.
        assertMalformed("another encoding of the id", edited(id, id.dropLast(1) + (id.last() + 1)))
        assertMalformed("text after it", check("$json x"))
        assertMalformed("a comment", check("$json // x"))
        assertMalformed("an array", check("[$json]"))
        assertMalformed("not UTF-8", checkBytes(json.toByteArray() + 0xFF.toByte()))

        val clientData = MadeRegistration.clientData()
        fun signed(clientData: String) = check(MadeRegistration(authenticator, clientData = clientData))
        assertMalformed("a repeated name, signed", signed(clientData.replace("{", "{\"type\":\"webauthn.create\",")))
        assertMalformed("no JSON, signed", signed("webauthn.create"))
        assertRefused("no type, signed", signed("{}"))
    }

    private fun checkBytes(document: ByteArray) = KeyUseEvidence.check(
        Evidence(KeyUseEvidence.FORMAT_WEBAUTHN, document, emptyList()), passkey, listOf(root.certificate)
    )
}
