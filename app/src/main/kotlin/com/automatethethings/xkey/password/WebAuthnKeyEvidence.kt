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

import com.automatethethings.xkey.crypto.CborDecoder
import com.automatethethings.xkey.protocol.StrictJsonScan
import java.nio.ByteBuffer
import java.nio.charset.CodingErrorAction
import java.security.GeneralSecurityException
import java.security.MessageDigest
import java.security.Signature
import java.security.cert.X509Certificate
import java.util.Base64
import org.bouncycastle.asn1.ASN1ObjectIdentifier
import org.bouncycastle.asn1.ASN1OctetString
import org.bouncycastle.asn1.ASN1Primitive
import org.bouncycastle.asn1.ASN1String
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x500.style.BCStyle
import org.json.JSONObject
import org.json.JSONTokener

/**
 * A WebAuthn registration as evidence of how a passkey is used (W3C Web
 * Authentication Level 3). The document is the registration response in JSON:
 * `id`, `rawId`, `type` and `response` with `attestationObject` and
 * `clientDataJSON`, the binary members in base64url without padding.
 *
 * Only the attestation statement format `packed` with a certificate is read
 * (section 8.2). Self-attestation is signed with the passkey itself and `none`
 * is not signed, so neither says who made the authenticator.
 *
 * The registration shows what the key is, not that it is fresh: the challenge
 * and the origin are signed too, but the phone took no part in the registration
 * and has nothing to compare them with.
 *
 * [KeyUseEvidence] checks the chain of [certificates] to a maker's root.
 */
internal class WebAuthnKeyEvidence private constructor(
    private val id: ByteArray,
    private val rawId: ByteArray,
    private val clientData: ByteArray,
    private val authenticatorDataBytes: ByteArray,
    private val packed: PackedStatement?
) {
    private val authenticatorData = AuthenticatorData.read(authenticatorDataBytes)
    private val clientDataType = jsonObject(clientData).opt("type")

    /** The `x5c` certificates as they were received, the authenticator's first; none unless the form is read here. */
    val certificates: List<ByteArray> get() = packed?.certificates.orEmpty()

    /** Whether the authenticator verified its user, by a PIN or a biometric that stands for it (section 6.1, UV). */
    val userVerified: Boolean get() = authenticatorData.has(FLAG_USER_VERIFIED)

    /** Whether this is a registration of [passkey]: its relying party and its credential id, in the signed data too. */
    fun registers(passkey: PasswordVaultCredential.Passkey): Boolean {
        val rpId = passkey.rpId ?: return false
        return clientDataType == CLIENT_DATA_CREATE &&
            authenticatorData.has(FLAG_USER_PRESENT) &&
            authenticatorData.rpIdHash.contentEquals(sha256(rpId.toByteArray(Charsets.UTF_8))) &&
            listOf(authenticatorData.credentialId, rawId, id).all { it.contentEquals(passkey.credentialId) }
    }

    /** Whether [certificate] is an authenticator's (section 8.2.1) and its key signed this registration (8.2). */
    fun isSignedBy(certificate: X509Certificate): Boolean {
        val statement = packed ?: return false
        val algorithm = SIGNATURE_ALGORITHMS[statement.algorithm] ?: return false
        val signed = try {
            Signature.getInstance(algorithm).run {
                initVerify(certificate.publicKey)
                update(authenticatorDataBytes)
                update(sha256(clientData))
                verify(statement.signature)
            }
        } catch (_: GeneralSecurityException) {
            false // a key of another type, or bytes that are no signature
        }
        return signed && isAuthenticatorCertificate(certificate)
    }

    private fun isAuthenticatorCertificate(certificate: X509Certificate): Boolean {
        val subject = X500Name.getInstance(certificate.subjectX500Principal.encoded)
        return certificate.version == X509_VERSION_3 &&
            subject.each(BCStyle.C) { COUNTRY.matches(it) } &&
            subject.each(BCStyle.O) { it.isNotEmpty() } &&
            subject.each(BCStyle.OU) { it == AUTHENTICATOR_UNIT } &&
            subject.each(BCStyle.CN) { it.isNotEmpty() } &&
            // The platform answers -1 for "no authority" and for "no such extension".
            certificate.extensionOctets(BASIC_CONSTRAINTS) != null && certificate.basicConstraints == -1 &&
            namesModel(certificate)
    }

    /** Whether the subject has the attribute [type] and [accept] holds for each of its values. */
    private fun X500Name.each(type: ASN1ObjectIdentifier, accept: (String) -> Boolean): Boolean {
        val values = rdNs.flatMap { it.typesAndValues.asList() }.filter { it.type == type }
        return values.isNotEmpty() && values.all { value -> (value.value as? ASN1String)?.let { accept(it.string) } == true }
    }

    /** Whether the certificate names no model, or the one in the signed data. */
    private fun namesModel(certificate: X509Certificate): Boolean {
        val value = certificate.extensionOctets(AAGUID_EXTENSION) ?: return true
        val aaguid = ASN1OctetString.getInstance(ASN1Primitive.fromByteArray(value)).octets
        return AAGUID_EXTENSION !in certificate.criticalExtensionOIDs.orEmpty() &&
            aaguid.contentEquals(authenticatorData.aaguid)
    }

    /** The `packed` statement with certificates. */
    private class PackedStatement(val algorithm: Long, val signature: ByteArray, val certificates: List<ByteArray>)

    /** The authenticator data of a registration (section 6.1). */
    private class AuthenticatorData(
        val rpIdHash: ByteArray,
        private val flags: Int,
        val aaguid: ByteArray,
        val credentialId: ByteArray
    ) {
        fun has(flag: Int): Boolean = flags and flag != 0

        companion object {
            private const val FLAG_CREDENTIAL_DATA = 0x40
            private const val FLAG_EXTENSIONS = 0x80
            private const val RP_ID_HASH_BYTES = 32
            private const val COUNTER_BYTES = 4
            private const val AAGUID_BYTES = 16

            fun read(bytes: ByteArray): AuthenticatorData {
                val buffer = ByteBuffer.wrap(bytes)
                fun take(size: Int): ByteArray {
                    require(size <= buffer.remaining()) { "authenticator data ends early" }
                    return ByteArray(size).also { buffer.get(it) }
                }

                val rpIdHash = take(RP_ID_HASH_BYTES)
                val flags = take(1)[0].toInt() and 0xFF
                take(COUNTER_BYTES)
                require(flags and FLAG_CREDENTIAL_DATA != 0) { "no credential in the authenticator data" }
                val aaguid = take(AAGUID_BYTES)
                val length = take(Short.SIZE_BYTES)
                val credentialId = take(((length[0].toInt() and 0xFF) shl 8) or (length[1].toInt() and 0xFF))
                var end = mapEnd(bytes, buffer.position())
                if (flags and FLAG_EXTENSIONS != 0) end = mapEnd(bytes, end)
                require(end == bytes.size) { "bytes after the authenticator data" }
                return AuthenticatorData(rpIdHash, flags, aaguid, credentialId)
            }

            /** The end of the CBOR map at [offset]. */
            private fun mapEnd(bytes: ByteArray, offset: Int): Int {
                val item = CborDecoder.decodeAt(bytes, offset)
                require(item.value is Map<*, *>) { "no map in the authenticator data" }
                return item.end
            }
        }
    }

    companion object {
        private const val CREDENTIAL_TYPE = "public-key"
        private const val CLIENT_DATA_CREATE = "webauthn.create"
        private const val PACKED = "packed"

        private const val FLAG_USER_PRESENT = 0x01
        private const val FLAG_USER_VERIFIED = 0x04

        /** COSE's ES256 and RS256. */
        private val SIGNATURE_ALGORITHMS = mapOf(-7L to "SHA256withECDSA", -257L to "SHA256withRSA")

        private const val X509_VERSION_3 = 3
        private const val BASIC_CONSTRAINTS = "2.5.29.19"
        private const val AUTHENTICATOR_UNIT = "Authenticator Attestation"
        private val COUNTRY = Regex("[A-Za-z]{2}")

        /** FIDO's certificate extension for the authenticator's model, the AAGUID. */
        const val AAGUID_EXTENSION = "1.3.6.1.4.1.45724.1.1.4"

        /**
         * Reads the registration [document].
         *
         * @throws Exception of the reader that refused it, if it is malformed.
         */
        fun read(document: ByteArray): WebAuthnKeyEvidence {
            val registration = jsonObject(document)
            require(registration.opt("type") == CREDENTIAL_TYPE) { "not a public-key credential" }
            val response = requireNotNull(registration.opt("response") as? JSONObject) { "no response" }
            val attestation = CborDecoder.decode(binary(response, "attestationObject")) as Map<*, *>
            val statement = attestation["attStmt"] as Map<*, *>
            return WebAuthnKeyEvidence(
                id = binary(registration, "id"),
                rawId = binary(registration, "rawId"),
                clientData = binary(response, "clientDataJSON"),
                authenticatorDataBytes = attestation["authData"] as ByteArray,
                packed = if (attestation["fmt"] as String == PACKED) packedStatement(statement) else null
            )
        }

        /** The statement, or null for self-attestation, which has no certificate. */
        private fun packedStatement(statement: Map<*, *>): PackedStatement? {
            val algorithm = statement["alg"] as Long
            val signature = statement["sig"] as ByteArray
            if ("x5c" !in statement) return null
            return PackedStatement(algorithm, signature, (statement["x5c"] as List<*>).map { it as ByteArray })
        }

        /**
         * One strict JSON object. The scan comes first: Android's parser takes
         * lenient forms, keeps the last of a repeated name and nests without a bound.
         */
        private fun jsonObject(bytes: ByteArray): JSONObject {
            val text = Charsets.UTF_8.newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT)
                .decode(ByteBuffer.wrap(bytes))
                .toString()
            require(StrictJsonScan.scan(text) == StrictJsonScan.Result.OK) { "not strict JSON" }
            return JSONTokener(text).nextValue() as JSONObject
        }

        /** The bytes of a base64url member, which must be their one unpadded encoding. */
        private fun binary(from: JSONObject, name: String): ByteArray {
            val text = requireNotNull(from.opt(name) as? String) { "$name is not a string" }
            val bytes = Base64.getUrlDecoder().decode(text)
            require(Base64.getUrlEncoder().withoutPadding().encodeToString(bytes) == text) { "$name is not base64url" }
            return bytes
        }

        private fun sha256(bytes: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(bytes)
    }
}
