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

import org.json.JSONObject
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.Base64

/**
 * Unit tests for [PasswordVaultCredential.fromJson]: the exact wire names of
 * go-xkms `transport.PasswordVaultCredential` for each factor's unlock and
 * enroll body, and the refusal of malformed bodies, including the retired
 * `{user_pin}` body. No refusal message carries a value.
 */
class PasswordVaultCredentialTest {

    private fun b64(bytes: ByteArray): String = Base64.getEncoder().encodeToString(bytes)

    private val secret32 = ByteArray(32) { (it + 1).toByte() }
    private val salt32 = ByteArray(32) { (it + 64).toByte() }
    private val der = byteArrayOf(0x30, 0x59, 0x30, 0x13)

    private fun unlock(json: String) = PasswordVaultCredential.fromJson(JSONObject(json), enrolling = false)

    private fun enroll(json: String) = PasswordVaultCredential.fromJson(JSONObject(json), enrolling = true)

    private fun invalid(json: String?, enrolling: Boolean = false): VaultCredentialInvalidException {
        val params = json?.let { JSONObject(it) }
        return try {
            PasswordVaultCredential.fromJson(params, enrolling)
            throw AssertionError("expected VaultCredentialInvalidException")
        } catch (e: VaultCredentialInvalidException) {
            e
        }
    }

    /** The refusal's message carries none of [values]. */
    private fun assertNoValue(e: VaultCredentialInvalidException, vararg values: String) {
        for (value in values) {
            assertFalse("a value must not be echoed", e.message!!.contains(value))
        }
    }

    // Unlock bodies

    @Test
    fun `a passphrase credential parses factor and passphrase`() {
        val phrase = fixtureSecret(1)
        val credential = unlock("""{"factor":"passphrase","passphrase":"$phrase"}""")

        assertTrue(credential is PasswordVaultCredential.Passphrase)
        assertEquals("passphrase", credential.factor)
        credential as PasswordVaultCredential.Passphrase
        assertEquals(phrase, credential.passphrase)
        assertArrayEquals(phrase.toByteArray(Charsets.UTF_8), credential.passphraseBytes)
        assertNull(credential.label)
    }

    @Test
    fun `a passkey credential decodes credential_id and the 32-byte secret`() {
        val id = byteArrayOf(1, 2, 3, 4)

        val credential = unlock(
            """{"factor":"passkey","credential_id":"${b64(id)}","secret":"${b64(secret32)}"}"""
        ) as PasswordVaultCredential.Passkey

        assertEquals("passkey", credential.factor)
        assertArrayEquals(id, credential.credentialId)
        assertArrayEquals(secret32, credential.secret)
        assertNull(credential.prfSalt)
        assertNull(credential.rpId)
    }

    @Test
    fun `each key factor parses key_fingerprint and the 32-byte secret`() {
        for (factor in listOf("piv", "certificate", "tpm")) {
            val credential = unlock(
                """{"factor":"$factor","key_fingerprint":"SHA256:abc","secret":"${b64(secret32)}"}"""
            ) as PasswordVaultCredential.Key

            assertEquals(factor, credential.factor)
            assertEquals("SHA256:abc", credential.keyFingerprint)
            assertArrayEquals(secret32, credential.secret)
            assertNull(credential.publicKey)
            assertNull(credential.certificate)
        }
    }

    @Test
    fun `an unlock body does not read the enroll fields`() {
        val credential = unlock(
            """{"factor":"passphrase","passphrase":"${fixtureSecret(1)}","label":"laptop"}"""
        )

        assertNull(credential.label)
    }

    @Test
    fun `a short passphrase still parses for unlock`() {
        val credential = unlock("""{"factor":"passphrase","passphrase":"short"}""")

        assertEquals("passphrase", credential.factor)
    }

    // Enroll bodies

    @Test
    fun `a passphrase enroll body parses passphrase and label`() {
        val phrase = fixtureSecret(1)
        val credential = enroll(
            """{"factor":"passphrase","passphrase":"$phrase","label":"desk"}"""
        ) as PasswordVaultCredential.Passphrase

        assertEquals(phrase, credential.passphrase)
        assertEquals("desk", credential.label)
    }

    @Test
    fun `a passkey enroll body parses rp_id, prf_salt and label`() {
        val id = byteArrayOf(7, 7)
        val credential = enroll(
            """{"factor":"passkey","credential_id":"${b64(id)}","secret":"${b64(secret32)}",""" +
                """"prf_salt":"${b64(salt32)}","rp_id":"example.com","label":"key"}"""
        ) as PasswordVaultCredential.Passkey

        assertArrayEquals(id, credential.credentialId)
        assertArrayEquals(secret32, credential.secret)
        assertArrayEquals(salt32, credential.prfSalt)
        assertEquals("example.com", credential.rpId)
        assertEquals("key", credential.label)
    }

    @Test
    fun `piv and tpm enroll with public_key and key_ref`() {
        for (factor in listOf("piv", "tpm")) {
            val credential = enroll(
                """{"factor":"$factor","public_key":"${b64(der)}",""" +
                    """"key_ref":{"backend":"tpm2","key_id":"0x81000001","tpm_policy":"pcr"},"label":"card"}"""
            ) as PasswordVaultCredential.Key

            assertEquals(factor, credential.factor)
            assertArrayEquals(der, credential.publicKey)
            assertNull(credential.certificate)
            assertEquals(VaultKeyRef("tpm2", "0x81000001", "pcr"), credential.keyRef)
            assertEquals("card", credential.label)
            assertNull(credential.keyFingerprint)
            assertNull(credential.secret)
        }
    }

    @Test
    fun `each key factor enrolls with a certificate`() {
        for (factor in listOf("piv", "certificate", "tpm")) {
            val credential = enroll(
                """{"factor":"$factor","certificate":"${b64(der)}"}"""
            ) as PasswordVaultCredential.Key

            assertEquals(factor, credential.factor)
            assertArrayEquals(der, credential.certificate)
            assertNull(credential.publicKey)
            assertNull(credential.keyRef)
            assertNull(credential.label)
        }
    }

    @Test
    fun `the certificate factor enrolls with key_ref and label`() {
        val credential = enroll(
            """{"factor":"certificate","certificate":"${b64(der)}",""" +
                """"key_ref":{"backend":"tpm2","key_id":"0x81000001","tpm_policy":"pcr"},"label":"card"}"""
        ) as PasswordVaultCredential.Key

        assertEquals(VaultKeyRef("tpm2", "0x81000001", "pcr"), credential.keyRef)
        assertEquals("card", credential.label)
        assertNull(credential.keyFingerprint)
        assertNull(credential.secret)
    }

    @Test
    fun `the certificate factor without a certificate is invalid`() {
        for (key in listOf("", ""","public_key":"${b64(der)}"""", ""","certificate":""""")) {
            val e = invalid("""{"factor":"certificate","key_ref":{"key_id":"9a"}$key}""", enrolling = true)

            assertEquals(key, "certificate is required", e.message)
        }
    }

    @Test
    fun `the desktop's enroll key factor request parses`() {
        val vectors = JSONObject(
            checkNotNull(javaClass.getResourceAsStream("/usb-vault/usb_vault_vectors.json"))
                .use { it.readBytes() }.toString(Charsets.UTF_8)
        )
        val requests = vectors.getJSONArray("requests")
        val request = (0 until requests.length()).map { requests.getJSONObject(it) }
            .single { it.getString("name") == "enroll key factor" }
        val params = JSONObject(request.getString("json")).getJSONObject("params")

        val credential = PasswordVaultCredential.fromJson(params, enrolling = true) as PasswordVaultCredential.Key

        assertEquals("piv", credential.factor)
        assertEquals("piv 9d", credential.label)
        assertEquals(VaultKeyRef("piv", "9d", null), credential.keyRef)
        assertEquals(params.getString("public_key"), b64(credential.publicKey!!))
        assertEquals(params.getJSONObject("key_ref").toString(), credential.keyRef!!.toJson().toString())
    }

    @Test
    fun `a key_ref that is absent, null or empty is null`() {
        for (ref in listOf("null", "{}", """{"backend":"","key_id":null}""")) {
            val credential = enroll("""{"factor":"piv","public_key":"${b64(der)}","key_ref":$ref}""")

            assertNull(ref, (credential as PasswordVaultCredential.Key).keyRef)
        }
    }

    @Test
    fun `a key_ref that is not an object of strings is invalid`() {
        fun refusal(ref: String) =
            invalid("""{"factor":"piv","public_key":"${b64(der)}","key_ref":$ref}""", enrolling = true)

        for (ref in listOf(""""slot-9a"""", """""""", "[]", "7")) {
            val e = refusal(ref)
            assertEquals("key_ref must be an object", e.message)
            assertNoValue(e, "slot-9a")
        }
        for (field in listOf("backend", "key_id", "tpm_policy")) {
            assertEquals("key_ref.$field must be a string", refusal("""{"$field":42}""").message)
            assertEquals("key_ref.$field must be a string", refusal("""{"$field":{}}""").message)
        }
    }

    // Refusals

    @Test
    fun `an enrolled passphrase under 8 UTF-8 bytes is invalid`() {
        val e = invalid("""{"factor":"passphrase","passphrase":"seven77"}""", enrolling = true)

        assertEquals("passphrase must be at least 8 UTF-8 bytes", e.message)
        assertNoValue(e, "seven77")
    }

    @Test
    fun `an enrolled passphrase counts UTF-8 bytes, not characters`() {
        // Four characters, eight UTF-8 bytes.
        val credential = enroll("""{"factor":"passphrase","passphrase":"éééé"}""")

        assertEquals("passphrase", credential.factor)
    }

    @Test
    fun `a passkey without credential_id is invalid`() {
        for (enrolling in listOf(false, true)) {
            val e = invalid("""{"factor":"passkey","secret":"${b64(secret32)}"}""", enrolling)

            assertEquals("credential_id is required", e.message)
        }
    }

    @Test
    fun `a passkey secret that is not 32 bytes is invalid`() {
        for (enrolling in listOf(false, true)) {
            val e = invalid(
                """{"factor":"passkey","credential_id":"${b64(byteArrayOf(1))}","secret":"${b64(ByteArray(16))}"}""",
                enrolling
            )

            assertEquals("secret must be the 32-byte hmac-secret output", e.message)
        }
    }

    @Test
    fun `an enrolled passkey with a prf_salt that is not 32 bytes is invalid`() {
        val shortSalt = b64(ByteArray(16))
        for (salt in listOf("", ""","prf_salt":"$shortSalt"""")) {
            val e = invalid(
                """{"factor":"passkey","credential_id":"${b64(byteArrayOf(1))}","secret":"${b64(secret32)}",""" +
                    """"rp_id":"example.com"$salt}""",
                enrolling = true
            )

            assertEquals("prf_salt must be 32 bytes", e.message)
            assertNoValue(e, shortSalt, b64(secret32))
        }
    }

    @Test
    fun `an enrolled passkey without rp_id is invalid`() {
        val e = invalid(
            """{"factor":"passkey","credential_id":"${b64(byteArrayOf(1))}","secret":"${b64(secret32)}",""" +
                """"prf_salt":"${b64(salt32)}"}""",
            enrolling = true
        )

        assertEquals("rp_id is required", e.message)
    }

    @Test
    fun `piv and tpm enrolled with neither public_key nor certificate are invalid`() {
        for (factor in listOf("piv", "tpm")) {
            val e = invalid("""{"factor":"$factor","key_ref":{"key_id":"9a"}}""", enrolling = true)

            assertEquals("public_key or certificate is required", e.message)
        }
    }

    @Test
    fun `a key factor enrolled with both public_key and certificate is invalid`() {
        val e = invalid(
            """{"factor":"piv","public_key":"${b64(der)}","certificate":"${b64(der)}"}""",
            enrolling = true
        )

        assertEquals("send one of public_key and certificate, not both", e.message)
        assertNoValue(e, b64(der))
    }

    @Test
    fun `a key factor without key_fingerprint is invalid`() {
        val e = invalid("""{"factor":"tpm","secret":"${b64(secret32)}"}""")

        assertEquals("key_fingerprint is required", e.message)
    }

    @Test
    fun `a key factor unlock secret that is not 32 bytes is invalid`() {
        val shortSecret = b64(byteArrayOf(9, 9))
        for (body in listOf(
            """{"factor":"piv","key_fingerprint":"fp","secret":"$shortSecret"}""",
            """{"factor":"piv","key_fingerprint":"fp"}"""
        )) {
            val e = invalid(body)

            assertEquals("secret must be 32 bytes", e.message)
            assertNoValue(e, shortSecret)
        }
    }

    @Test
    fun `the recovery factor offered as an enroll body is invalid`() {
        val e = invalid("""{"factor":"recovery","recovery_code":"ABCD-EFGH"}""", enrolling = true)

        assertEquals("factor recovery is never enrolled: it comes from recovery only", e.message)
        assertNoValue(e, "ABCD-EFGH")
    }

    @Test
    fun `the recovery factor offered as an unlock body is unknown`() {
        assertEquals("unknown factor", invalid("""{"factor":"recovery"}""").message)
    }

    @Test
    fun `the retired user_pin body is invalid`() {
        val e = invalid("""{"user_pin":"123456"}""")

        assertTrue(e.message!!.contains("user_pin"))
        assertNoValue(e, "123456")
    }

    @Test
    fun `a missing body is invalid`() {
        assertEquals("missing credential", invalid(null).message)
        assertEquals("missing credential", invalid(null, enrolling = true).message)
    }

    @Test
    fun `a body without a factor is invalid`() {
        assertEquals("factor is required", invalid("""{"passphrase":"${fixtureSecret(1).take(1)}"}""").message)
    }

    @Test
    fun `an unknown factor is invalid`() {
        for (enrolling in listOf(false, true)) {
            val e = invalid("""{"factor":"fido"}""", enrolling)

            assertEquals("unknown factor", e.message)
            assertNoValue(e, "fido")
        }
    }

    @Test
    fun `an empty passphrase is invalid`() {
        assertEquals("passphrase is required", invalid("""{"factor":"passphrase","passphrase":"${fixtureSecret(1).take(0)}"}""").message)
    }

    @Test
    fun `a secret that is not base64 is invalid`() {
        val e = invalid("""{"factor":"piv","key_fingerprint":"fp","secret":"${fixtureSecret(1)}!"}""")

        assertEquals("secret must be base64", e.message)
        assertNoValue(e, fixtureSecret(1))
    }

    @Test
    fun `a non-string field is invalid`() {
        assertEquals("passphrase must be a string", invalid("""{"factor":"passphrase","passphrase":42}""").message)
        assertEquals(
            "label must be a string",
            invalid("""{"factor":"passphrase","passphrase":"${fixtureSecret(1)}","label":1}""", enrolling = true).message
        )
    }

    @Test
    fun `zero overwrites every secret`() {
        val passkey = unlock(
            """{"factor":"passkey","credential_id":"${b64(byteArrayOf(1))}","secret":"${b64(secret32)}"}"""
        ) as PasswordVaultCredential.Passkey
        val key = unlock(
            """{"factor":"tpm","key_fingerprint":"fp","secret":"${b64(secret32)}"}"""
        ) as PasswordVaultCredential.Key
        val phraseBody = """{"factor":"passphrase","passphrase":"${fixtureSecret(1)}"}"""
        val phrase = unlock(phraseBody) as PasswordVaultCredential.Passphrase

        passkey.zero()
        key.zero()
        phrase.zero()

        assertArrayEquals(ByteArray(32), passkey.secret)
        assertArrayEquals(ByteArray(32), key.secret)
        assertTrue(phrase.passphraseBytes.all { it == 0.toByte() })
    }
}
