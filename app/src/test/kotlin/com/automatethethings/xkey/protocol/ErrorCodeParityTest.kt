// SPDX-License-Identifier: AGPL-3.0-only
package com.automatethethings.xkey.protocol

import java.lang.reflect.Modifier
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/** Pins every ErrorCodes number to the go-xkms pkg/pairingproto registry (protocol.go, verify_user.go). */
class ErrorCodeParityTest {

    private fun allCodes(): Map<String, Int> =
        ErrorCodes::class.java.declaredFields
            .filter { Modifier.isStatic(it.modifiers) && it.type == Int::class.javaPrimitiveType }
            .associate { it.name to it.getInt(null) }

    @Test
    fun jsonRpcStandardCodes() {
        assertEquals("ErrorCodeParseError", -32700, ErrorCodes.PARSE_ERROR)
        assertEquals("ErrorCodeInvalidRequest", -32600, ErrorCodes.INVALID_REQUEST)
        assertEquals("ErrorCodeMethodNotFound", -32601, ErrorCodes.METHOD_NOT_FOUND)
        assertEquals("ErrorCodeInvalidParams", -32602, ErrorCodes.INVALID_PARAMS)
        assertEquals("ErrorCodeInternalError", -32603, ErrorCodes.INTERNAL_ERROR)
    }

    @Test
    fun codesSharedWithDesktop() {
        assertEquals("ErrorCodeKeyNotFound", -32000, ErrorCodes.KEY_NOT_FOUND)
        assertEquals("ErrorCodeUserCancelled", -32001, ErrorCodes.USER_CANCELLED)
        assertEquals("ErrorCodeBiometricFailed", -32002, ErrorCodes.BIOMETRIC_FAILED)
        assertEquals("ErrorCodeKeyExists", -32003, ErrorCodes.KEY_EXISTS)
        assertEquals("ErrorCodeUnsupportedAlg", -32004, ErrorCodes.INVALID_ALGORITHM)
        assertEquals("ErrorCodeStorageFull", -32006, ErrorCodes.STORAGE_FULL)
        assertEquals("ErrorCodeBackendDenied", -32008, ErrorCodes.BACKEND_DENIED)
        assertEquals("ErrorCodeAttestFailed", -32009, ErrorCodes.ATTESTATION_FAILED)
        assertEquals("ErrorCodeAttestUnsupported", -32010, ErrorCodes.ATTESTATION_UNSUPPORTED)
        assertEquals("ErrorCodeOperationDenied", -32011, ErrorCodes.OPERATION_DENIED)
        assertEquals("ErrorCodeDecryptFailed", -32013, ErrorCodes.DECRYPTION_FAILED)
        assertEquals("ErrorCodeHMACFailed", -32014, ErrorCodes.HMAC_FAILED)
        assertEquals("ErrorCodeECDHFailed", -32015, ErrorCodes.ECDH_FAILED)
        assertEquals("ErrorCodeInvalidFormat", -32016, ErrorCodes.UNSUPPORTED_FORMAT)
        assertEquals("ErrorCodePairingRejected", -32017, ErrorCodes.PAIRING_REJECTED)
        assertEquals("ErrorCodePIVSlotNotFound", -32026, ErrorCodes.PIV_SLOT_NOT_FOUND)
        assertEquals("ErrorCodePIVSlotOccupied", -32027, ErrorCodes.PIV_SLOT_OCCUPIED)
        assertEquals("ErrorCodePIVSignFailed", -32028, ErrorCodes.PIV_SIGN_FAILED)
        assertEquals("ErrorCodePIVInvalidSlot", -32029, ErrorCodes.PIV_INVALID_SLOT)
        assertEquals("ErrorCodeFeatureUnavailable", -32035, ErrorCodes.FEATURE_UNAVAILABLE)
        assertEquals("ErrorCodeNotApplicable", -32036, ErrorCodes.NOT_APPLICABLE)
        assertEquals("ErrorCodeAttestProtocolDowngrade", -32037, ErrorCodes.ATTEST_PROTOCOL_DOWNGRADE)
        assertEquals("ErrorCodeVerifyUserNotEnrolled", -32041, ErrorCodes.BIOMETRIC_NOT_ENROLLED)
        assertEquals("ErrorCodeVerifyUserLockout", -32042, ErrorCodes.BIOMETRIC_LOCKOUT)
        assertEquals("ErrorCodeNotPaired", -32043, ErrorCodes.PAIRING_REQUIRED)
        assertEquals("ErrorCodeVaultNotInitialized", -32044, ErrorCodes.VAULT_NOT_INITIALIZED)
        assertEquals("ErrorCodeVaultCredentialRejected", -32045, ErrorCodes.VAULT_CREDENTIAL_REJECTED)
        assertEquals("ErrorCodeVaultInvalidCredential", -32046, ErrorCodes.VAULT_INVALID_CREDENTIAL)
        assertEquals("ErrorCodeVaultFactorNotFound", -32047, ErrorCodes.VAULT_FACTOR_NOT_FOUND)
        assertEquals("ErrorCodeVaultLastFactor", -32048, ErrorCodes.VAULT_LAST_FACTOR)
        assertEquals("ErrorCodeVaultRecoveryFactor", -32049, ErrorCodes.VAULT_RECOVERY_FACTOR)
        assertEquals("ErrorCodeVaultPasskeyExists", -32050, ErrorCodes.VAULT_PASSKEY_EXISTS)
        assertEquals("ErrorCodeVaultKeyExists", -32051, ErrorCodes.VAULT_KEY_EXISTS)
        assertEquals("ErrorCodeVaultRelyingPartyMismatch", -32052, ErrorCodes.VAULT_RELYING_PARTY_MISMATCH)
        assertEquals("ErrorCodeVaultPasskeyUnavailable", -32053, ErrorCodes.VAULT_PASSKEY_UNAVAILABLE)
        assertEquals("ErrorCodeVaultLocked", -32054, ErrorCodes.PASSWORD_STORE_LOCKED)
    }

    @Test
    fun phoneRefusalCodesTakeTheDesktopNumbers() {
        assertEquals("ErrorCodeKeyGenerationFailed", -32055, ErrorCodes.KEY_GENERATION_FAILED)
        assertEquals("ErrorCodeSigningFailed", -32056, ErrorCodes.SIGNING_FAILED)
        assertEquals("ErrorCodeEncryptionFailed", -32057, ErrorCodes.ENCRYPTION_FAILED)
        assertEquals("ErrorCodeStrongBoxUnavailable", -32058, ErrorCodes.STRONGBOX_UNAVAILABLE)
        assertEquals("ErrorCodeSessionExpired", -32059, ErrorCodes.SESSION_EXPIRED)
        assertEquals("ErrorCodeRateLimited", -32060, ErrorCodes.RATE_LIMITED)
        assertEquals("ErrorCodeExportFailed", -32061, ErrorCodes.EXPORT_FAILED)
        assertEquals("ErrorCodeDeviceAttestationRequired", -32062, ErrorCodes.DEVICE_ATTESTATION_REQUIRED)
        assertEquals("ErrorCodePINRequired", -32063, ErrorCodes.PIN_REQUIRED)
        assertEquals("ErrorCodePINIncorrect", -32064, ErrorCodes.PIN_INCORRECT)
        assertEquals("ErrorCodePINLocked", -32065, ErrorCodes.PIN_LOCKED)
    }

    @Test
    fun vaultCodesMatchTheDesktopVectors() {
        val errors = JSONObject(
            checkNotNull(javaClass.getResourceAsStream("/usb-vault/usb_vault_vectors.json"))
                .use { it.readBytes() }.toString(Charsets.UTF_8)
        ).getJSONArray("errors")
        val codeByName = (0 until errors.length())
            .map { errors.getJSONObject(it) }
            .associate { it.getString("name") to it.getInt("code") }

        assertEquals(
            codeByName,
            mapOf(
                "not initialized" to ErrorCodes.VAULT_NOT_INITIALIZED,
                "credential rejected" to ErrorCodes.VAULT_CREDENTIAL_REJECTED,
                "invalid credential" to ErrorCodes.VAULT_INVALID_CREDENTIAL,
                "factor not found" to ErrorCodes.VAULT_FACTOR_NOT_FOUND,
                "last factor" to ErrorCodes.VAULT_LAST_FACTOR,
                "recovery factor" to ErrorCodes.VAULT_RECOVERY_FACTOR,
                "passkey exists" to ErrorCodes.VAULT_PASSKEY_EXISTS,
                "key exists" to ErrorCodes.VAULT_KEY_EXISTS,
                "relying party mismatch" to ErrorCodes.VAULT_RELYING_PARTY_MISMATCH,
                "passkey unavailable" to ErrorCodes.VAULT_PASSKEY_UNAVAILABLE,
                "store locked" to ErrorCodes.PASSWORD_STORE_LOCKED
            )
        )
    }

    @Test
    fun allCodesPinned() {
        assertEquals(52, allCodes().size)
    }

    @Test
    fun allCodesDistinct() {
        val byValue = allCodes().entries.groupBy({ it.value }, { it.key })
        val dupes = byValue.filterValues { it.size > 1 }
        assertTrue("duplicate codes: $dupes", dupes.isEmpty())
    }

    @Test
    fun applicationCodesInServerErrorRange() {
        val standard = setOf(-32700, -32600, -32601, -32602, -32603)
        allCodes().filterValues { it !in standard }.forEach { (name, code) ->
            assertTrue("$name = $code outside -32099..-32000", code in -32099..-32000)
        }
    }
}
