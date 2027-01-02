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

package com.automatethethings.xkey.protocol

import android.app.Application
import com.automatethethings.xkey.ble.TcgEnrollmentCeremony
import com.automatethethings.xkey.crypto.TcgCsrException
import com.automatethethings.xkey.crypto.TcgCsrIDevID
import com.automatethethings.xkey.crypto.TpmAlg
import java.security.cert.CertificateExpiredException
import java.security.cert.CertificateNotYetValidException
import java.time.Instant
import java.util.Date
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/**
 * The four TCG enrollment messages the phone sends, and the four results it
 * reads, against the JSON the desktop (go-xkey `pkg/pairing`,
 * `v0.67.1-alpha`) writes and reads.
 *
 * The JSON lives in fixture files under `app/src/test/resources/tcg-enrollment/`,
 * one file per message; the README there names the desktop release they are
 * pinned to, and [DESKTOP_RELEASE] must name the same one. This test
 * holds the phone to the files. The desktop's own tests at that release drive
 * its enrollment handlers with a copy of them against a software TPM; that copy
 * does not have the `attestation-unsupported` error file yet, and still has
 * placeholder bytes in `remote.getTCGCSRIDevID.result.json`, which here is a
 * message the desktop's code made with a software TPM.
 *
 * Go's encoding/json writes every `[]byte` as standard base64 with padding,
 * a `map[int][]byte` as an object with decimal string keys, and leaves an
 * `omitempty` field out when it is empty. The desktop's JSON is written in
 * that form, not produced by the phone's own encoder, so a drift on either
 * side shows here. Robolectric runs Android's own `Base64` and `org.json`, the
 * ones the phone ships with.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36], application = Application::class)
class TcgEnrollmentWireContractTest {

    private companion object {
        /** The go-xkey release the fixtures are pinned to; the fixtures' README names it too. */
        const val DESKTOP_RELEASE = "v0.67.1-alpha"
        const val FIXTURES = "tcg-enrollment"

        // Bytes whose standard base64 needs both '+' and '/' and padding, so a
        // URL-safe or unpadded encoder would not produce the same text.
        val PLUS_SLASH = byteArrayOf(0xfb.toByte(), 0xff.toByte())
        val FOUR = byteArrayOf(1, 2, 3, 4)
        val FIVE_SIX = byteArrayOf(5, 6)
        val SEVEN_EIGHT = byteArrayOf(7, 8)

        /**
         * Where the first field of a packed TCG-CSR-IDEVID starts: after the
         * three uint32 headers and the sixteen uint32 of the contents block.
         */
        const val CSR_FIRST_FIELD = (3 + 16) * 4

        /** What Go's base64.StdEncoding writes for [bytes]. */
        fun goBase64(bytes: ByteArray): String = java.util.Base64.getEncoder().encodeToString(bytes)
    }

    private fun JSONObject.keySet(): Set<String> = keys().asSequence().toSet()

    /** The text of the fixture file [name] under `tcg-enrollment/`. */
    private fun fixtureText(name: String): String {
        val stream = javaClass.classLoader!!.getResourceAsStream("$FIXTURES/$name")
        requireNotNull(stream) { "missing fixture $FIXTURES/$name" }
        return stream.use { it.readBytes().toString(Charsets.UTF_8) }
    }

    private fun fixture(name: String): JSONObject = JSONObject(fixtureText(name))

    /**
     * The phone's request [actual] is exactly the fixture [name]: the same
     * keys, and each value the same JSON text.
     */
    private fun assertMatchesFixture(name: String, actual: JSONObject) {
        val expected = fixture(name)
        assertEquals(name, expected.keySet(), actual.keySet())
        expected.keySet().forEach { key ->
            assertEquals("$name $key", expected.get(key).toString(), actual.get(key).toString())
        }
    }

    /**
     * [field] is a string Go's base64.StdEncoding would decode to [expected]:
     * padded, standard alphabet, no line breaks.
     */
    private fun assertGoBytes(field: String, expected: ByteArray, actual: Any?) {
        assertTrue("$field is a string, got $actual", actual is String)
        assertEquals(field, goBase64(expected), actual)
        assertArrayEquals(field, expected, java.util.Base64.getDecoder().decode(actual as String))
    }

    /**
     * [actual] is what the standard padded base64 text of [field] in [json]
     * decodes to, and encodes to that same text again.
     */
    private fun assertGoText(field: String, json: JSONObject, actual: ByteArray?) {
        val text = json.getString(field)
        assertTrue("$field is not empty", text.isNotEmpty())
        assertArrayEquals(field, java.util.Base64.getDecoder().decode(text), actual)
        assertEquals(field, text, goBase64(requireNotNull(actual)))
    }

    /** The enrollment package the desktop's code made with a software TPM, as the phone reads it. */
    private fun realPackage(): RemoteGetTCGCSRIDevIDResult =
        RemoteGetTCGCSRIDevIDResult.fromJson(fixture("remote.getTCGCSRIDevID.result.json"))

    // ---------------------------------------------------------------
    // The pinned desktop release
    // ---------------------------------------------------------------

    @Test
    fun `the fixtures are pinned to the desktop release this test names`() {
        val pinned = Regex("^Pinned desktop release: go-xkey `([^`]+)`\$", RegexOption.MULTILINE)
            .find(fixtureText("README.md"))
        assertTrue("the fixtures' README.md names no pinned desktop release", pinned != null)
        assertEquals(DESKTOP_RELEASE, pinned!!.groupValues[1])
    }

    // ---------------------------------------------------------------
    // Desktop results, parsed by the phone
    // ---------------------------------------------------------------

    @Test
    fun `the desktop's enrollment package parses`() {
        val json = fixture("remote.getTCGCSRIDevID.result.json")
        assertEquals(
            setOf(
                "csr", "ekCert", "iakPublicKey", "idevidPublicKey",
                "platformManufacturer", "platformModel", "platformSerial"
            ),
            json.keySet()
        )
        // The request's text needs '+', '/' and padding, so a URL-safe or
        // unpadded decoder would not read it.
        val csrText = json.getString("csr")
        assertTrue("csr holds '+', '/' and padding", '+' in csrText && '/' in csrText && csrText.endsWith("="))

        val result = RemoteGetTCGCSRIDevIDResult.fromJson(json)
        assertGoText("csr", json, result.csr)
        assertGoText("ekCert", json, result.ekCert)
        assertGoText("iakPublicKey", json, result.iakPublicKey)
        assertGoText("idevidPublicKey", json, result.idevidPublicKey)
        assertEquals("Microsoft", result.platformManufacturer)
        assertEquals("xkey-test-laptop", result.platformModel)
        assertEquals("SN-ENROLL-0001", result.platformSerial)
    }

    @Test
    fun `the real request is read and its self-signature holds`() {
        val result = realPackage()
        val csr = TcgCsrIDevID.parse(result.csr)
        assertEquals(0x01000100, csr.structVer)
        assertEquals(0x00000100, csr.contentsVersion)
        assertArrayEquals("attestPub", result.iakPublicKey, csr.attestPub)
        assertArrayEquals("signingPub", result.idevidPublicKey, csr.signingPub)
        assertArrayEquals("ekCert", result.ekCert, csr.ekCert)
        csr.verifySelfSignature()
    }

    @Test
    fun `the real request is refused when one byte of its contents is changed`() {
        val packed = realPackage().csr
        val original = TcgCsrIDevID.parse(packed)
        // The last byte of the serial number: a value the parser does not
        // interpret, so only the signature can tell that it changed.
        assertTrue("the request names a serial number", original.prodSerial.isNotEmpty())
        val offset = CSR_FIRST_FIELD + original.prodModel.size + original.prodSerial.size - 1
        packed[offset] = (packed[offset].toInt() xor 1).toByte()

        val changed = TcgCsrIDevID.parse(packed)
        assertEquals(
            "one byte of the contents differs",
            1,
            original.contents.indices.count { original.contents[it] != changed.contents[it] }
        )
        assertArrayEquals("signature", original.signature, changed.signature)
        val refusal = assertThrows(TcgCsrException::class.java) { changed.verifySelfSignature() }
        assertEquals("CSR signature does not verify under the IDevID public key", refusal.message)
    }

    @Test
    fun `the real request of another version is refused and the version is named`() {
        val packed = realPackage().csr
        packed[0] = 0x02
        val refusal = assertThrows(TcgCsrException::class.java) { TcgCsrIDevID.parse(packed) }
        assertEquals("CSR structure version is 0x02000100, expected 0x01000100", refusal.message)
    }

    @Test
    fun `the real endorsement certificate is valid at the time it was made`() {
        // Fixed instants, never the machine's clock: the certificate is valid
        // for two hours only.
        val certificate = TcgCsrIDevID.parse(realPackage().csr).ekCertificate()
        certificate.checkValidity(Date.from(Instant.parse("2027-01-01T03:46:40Z")))
        assertThrows(CertificateNotYetValidException::class.java) {
            certificate.checkValidity(Date.from(Instant.parse("2027-01-01T02:46:39Z")))
        }
        assertThrows(CertificateExpiredException::class.java) {
            certificate.checkValidity(Date.from(Instant.parse("2027-01-01T04:46:41Z")))
        }
    }

    @Test
    fun `an enrollment package without an EK certificate parses`() {
        // ekCert is omitempty on the desktop. The desktop never sends this
        // success for a TPM with no EK certificate (it answers -32010, below);
        // the phone still parses it, and the ceremony then refuses it
        // (TcgEnrollmentCeremonyTest: a package without an EK certificate is
        // refused before any challenge).
        val json = fixture("remote.getTCGCSRIDevID.result.without-ekCert.json")
        assertTrue(json.toString(), !json.has("ekCert"))
        val result = RemoteGetTCGCSRIDevIDResult.fromJson(json)
        assertNull(result.ekCert)
        assertArrayEquals(FOUR, result.csr)
    }

    @Test
    fun `a TPM without an EK certificate is answered attestation unsupported`() {
        // The desktop's answer to remote.getTCGCSRIDevID for a TPM with no EK
        // certificate: JSON-RPC error -32010, never a success without ekCert.
        // The error reply echoes the request's generation.
        val text = fixtureText("remote.getTCGCSRIDevID.error.attestation-unsupported.json")
        val json = JSONObject(text)
        assertEquals(setOf("jsonrpc", "id", "error", "generation"), json.keySet())
        assertEquals(setOf("code", "message"), json.getJSONObject("error").keySet())

        val response = Response.fromJson(text)
        assertNull(response.result)
        assertEquals(1UL, response.generation)
        val error = requireNotNull(response.error)
        assertEquals(ErrorCodes.ATTESTATION_UNSUPPORTED, error.code)
        assertEquals("the TPM has no endorsement key certificate", error.message)

        // What the phone's request path throws for that reply, and the detail
        // the refusal records and the device screen shows.
        val thrown = ProtocolException("Remote error: ${error.message}", errorCode = error.code)
        assertEquals(
            "remote.getTCGCSRIDevID: desktop answered -32010 (attestation unsupported): " +
                "the TPM has no endorsement key certificate",
            TcgEnrollmentCeremony.describeFailedRequest(MethodNames.REMOTE_GET_TCG_CSR_IDEVID, thrown)
        )
    }

    @Test
    fun `the desktop's activation result parses`() {
        val result = RemoteActivateCredentialResult.fromJson(fixture("remote.activateCredential.result.json"))
        assertArrayEquals(PLUS_SLASH, result.decryptedSecret)
    }

    @Test
    fun `the desktop's quote result parses`() {
        val pcrs = (0..7).associateWith { index -> ByteArray(32) { (index * 16 + it).toByte() } }
        val json = fixture("remote.getAttestationQuote.result.json")
        val pcrValues = json.getJSONObject("pcrValues")
        assertEquals(pcrs.keys.map { it.toString() }.toSet(), pcrValues.keySet())
        pcrs.forEach { (index, value) -> assertGoBytes("pcrValues.$index", value, pcrValues.get(index.toString())) }
        val result = RemoteGetAttestationQuoteResult.fromJson(json)
        assertArrayEquals(FOUR, result.quoted)
        assertArrayEquals(PLUS_SLASH, result.signature)
        assertArrayEquals(SEVEN_EIGHT, result.nonce)
        assertEquals("sha256", result.pcrBank)
        assertEquals(pcrs.keys, result.pcrValues.keys)
        pcrs.forEach { (index, value) -> assertArrayEquals("PCR $index", value, result.pcrValues[index]) }
    }

    @Test
    fun `the desktop's store result parses`() {
        val iakFingerprint = "ab".repeat(32)
        val idevidFingerprint = "cd".repeat(32)
        val result = RemoteStoreEnrollmentCertsResult.fromJson(fixture("remote.storeEnrollmentCerts.result.json"))
        assertTrue(result.stored)
        assertEquals(iakFingerprint, result.iakCertFingerprint)
        assertEquals(idevidFingerprint, result.idevidCertFingerprint)
    }

    @Test
    fun `a store result without fingerprints parses`() {
        // Both fingerprints are omitempty on the desktop.
        val json = fixture("remote.storeEnrollmentCerts.result.not-stored.json")
        assertEquals(setOf("stored"), json.keySet())
        val result = RemoteStoreEnrollmentCertsResult.fromJson(json)
        assertEquals(false, result.stored)
        assertNull(result.iakCertFingerprint)
        assertNull(result.idevidCertFingerprint)
    }

    // ---------------------------------------------------------------
    // Phone requests, as the ceremony builds them
    // ---------------------------------------------------------------

    @Test
    fun `the package request carries no parameter`() {
        // The desktop's only field is backend (omitempty, default tpm2).
        val json = RemoteGetTCGCSRIDevIDParams().toJson()
        assertEquals(emptySet<String>(), json.keySet())
        assertMatchesFixture("remote.getTCGCSRIDevID.request.json", json)
    }

    @Test
    fun `the activation request carries the desktop's two byte fields`() {
        val json = RemoteActivateCredentialParams(
            credentialBlob = PLUS_SLASH,
            encryptedSecret = FOUR
        ).toJson()
        assertEquals(setOf("credentialBlob", "encryptedSecret"), json.keySet())
        assertGoBytes("credentialBlob", PLUS_SLASH, json.get("credentialBlob"))
        assertGoBytes("encryptedSecret", FOUR, json.get("encryptedSecret"))
        assertMatchesFixture("remote.activateCredential.request.json", json)
    }

    @Test
    fun `the quote request carries a nonce, integer indices and a lower-case bank`() {
        val nonce = ByteArray(32) { (0xf0 + it).toByte() }
        val json = RemoteGetAttestationQuoteParams(
            nonce = nonce,
            pcrIndices = TcgEnrollmentCeremony.ENROLLMENT_PCR_INDICES,
            pcrBank = TpmAlg.bankName(TpmAlg.SHA256)
        ).toJson()
        assertEquals(setOf("nonce", "pcrIndices", "pcrBank"), json.keySet())
        assertGoBytes("nonce", nonce, json.get("nonce"))

        val indices = json.get("pcrIndices")
        assertTrue("pcrIndices is a JSON array, got $indices", indices is JSONArray)
        indices as JSONArray
        val values = (0 until indices.length()).map { indices.get(it) }
        assertTrue("pcrIndices holds integers, got $values", values.all { it is Int })
        assertEquals(listOf(0, 1, 2, 3, 4, 5, 6, 7), values)
        assertTrue(values.all { it as Int in 0..23 })

        assertEquals("sha256", json.getString("pcrBank"))
        // The JSON text itself is what the desktop reads: an array of numbers.
        assertTrue(json.toString(), json.toString().contains("\"pcrIndices\":[0,1,2,3,4,5,6,7]"))
        assertMatchesFixture("remote.getAttestationQuote.request.json", json)
    }

    @Test
    fun `the store request carries both certificates and the chain`() {
        val json = RemoteStoreEnrollmentCertsParams(
            iakCert = FOUR,
            idevidCert = PLUS_SLASH,
            chain = listOf(FIVE_SIX)
        ).toJson()
        assertEquals(setOf("iakCert", "idevidCert", "chain"), json.keySet())
        assertGoBytes("iakCert", FOUR, json.get("iakCert"))
        assertGoBytes("idevidCert", PLUS_SLASH, json.get("idevidCert"))
        val chain = json.get("chain")
        assertTrue("chain is a JSON array, got $chain", chain is JSONArray)
        chain as JSONArray
        assertEquals(1, chain.length())
        assertGoBytes("chain[0]", FIVE_SIX, chain.get(0))
        assertMatchesFixture("remote.storeEnrollmentCerts.request.json", json)
    }

    // ---------------------------------------------------------------
    // Error codes
    // ---------------------------------------------------------------

    @Test
    fun `the enrollment error codes match the desktop's`() {
        assertEquals(-32010, ErrorCodes.ATTESTATION_UNSUPPORTED)
        assertEquals(-32009, ErrorCodes.ATTESTATION_FAILED)
        assertEquals(-32008, ErrorCodes.BACKEND_DENIED)
        assertEquals(-32004, ErrorCodes.INVALID_ALGORITHM)
        assertEquals(-32602, ErrorCodes.INVALID_PARAMS)

        val codes = fixture("error-codes.json")
        val phone = mapOf(
            "ATTESTATION_UNSUPPORTED" to ErrorCodes.ATTESTATION_UNSUPPORTED,
            "ATTESTATION_FAILED" to ErrorCodes.ATTESTATION_FAILED,
            "BACKEND_DENIED" to ErrorCodes.BACKEND_DENIED,
            "INVALID_ALGORITHM" to ErrorCodes.INVALID_ALGORITHM,
            "INVALID_PARAMS" to ErrorCodes.INVALID_PARAMS
        )
        assertEquals(phone.keys, codes.keySet())
        phone.forEach { (name, code) -> assertEquals(name, code, codes.getInt(name)) }
    }
}
