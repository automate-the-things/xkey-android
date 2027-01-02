// SPDX-License-Identifier: AGPL-3.0-only
package com.automatethethings.xkey.policy

import java.security.MessageDigest
import java.time.Duration
import java.time.Instant
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * The golden policy fixture `enterprise-policy/golden-policy.json`: one
 * canonical (RFC 8785) payload that sets every phone and shared field, plus
 * desktop-only and unknown fields the phone ignores.
 *
 * The fixture is shared byte for byte with the desktop repository, whose test
 * asserts the same SHA-256 (`golden-policy.json.sha256`). A fixture change
 * lands in both repositories with the new hash.
 */
class PolicyGoldenFixtureTest {

    private fun resource(name: String): ByteArray =
        javaClass.classLoader!!.getResourceAsStream("enterprise-policy/$name")!!.use { it.readBytes() }

    private val fixture: ByteArray = resource("golden-policy.json")

    private fun fixtureObject(): JsonObject = CanonicalJson.parse(fixture) as JsonObject

    private val desktopOnlyAndUnknownKeys = listOf(
        "allowed_backends",
        "storage_type",
        "extension_ssh",
        "api_explorer_enabled",
        "pin_max_attempts",
        "x_golden_unknown",
    )

    // next_so_key_spki: a well-formed P-256 SubjectPublicKeyInfo (DER) whose
    // point is 0x04 and 64 zero bytes, a placeholder not on the curve. Its
    // base64url text has low entropy, so secret scanners do not flag it.
    private val placeholderSpki: ByteArray =
        "3059301306072a8648ce3d020106082a8648ce3d030107034200"
            .chunked(2).map { it.toInt(16).toByte() }.toByteArray() +
            byteArrayOf(0x04) + ByteArray(64)

    private val expected = PolicyPayload(
        policyVersion = 2,
        policySerial = 17,
        orgId = "example-org",
        notBefore = Instant.parse("2026-01-01T00:00:00Z"),
        expires = Instant.parse("2027-01-01T00:00:00Z"),
        organizationName = "Example Org",
        nextSoKeySpki = placeholderSpki,
        phone = PhonePolicy(
            phoneAllowTcpTransport = false,
            phoneAllowNativeUsb = true,
            phoneAllowBle = false,
            phoneAllowedKeyAlgorithms = listOf("ES256", "Ed25519"),
            phoneRequireStrongbox = true,
            phoneRequireApprovedAlgorithms = true,
            attestationMode = "strict",
            pairingAllowUnattestableDevices = false,
            fido2AlwaysUv = true,
            phoneAttestationBiometricPolicy = "strong",
            phoneAuthTimeWindowMax = Duration.ofSeconds(30),
            minPinLength = 8,
            phoneAllowDesktopBackup = false,
            phoneAllowKeyExport = false,
            phoneAllowedSharingPolicies = listOf("PRIVATE"),
            phoneSyncAllowSecretExport = false,
            phoneAllowStoreSync = true,
            userCanViewAuditLog = false,
            phoneTrustedBootKeys = listOf("ab".repeat(32), "f".repeat(64)),
            phoneMaxIdleTimeout = Duration.ofMinutes(5),
            phoneSealTimeout = SealTimeout.After(Duration.ofMinutes(90)),
            phoneLockOnScreenOff = true,
            phoneAllowRequestsWhileLocked = false,
            phoneAllowUnpromptedRead = true,
            locks = mapOf(
                "lock_phone_transport_policy" to true,
                "lock_phone_pin_policy" to false,
            ),
        ),
    )

    @Test
    fun fixtureHashMatchesRecordedHash() {
        val digest = MessageDigest.getInstance("SHA-256").digest(fixture)
        val hex = digest.joinToString("") { "%02x".format(it) }
        val recorded = String(resource("golden-policy.json.sha256"), Charsets.UTF_8).trim()
        assertEquals(recorded, hex)
    }

    @Test
    fun fixtureParsesToExpectedPolicy() {
        val payload = PolicyPayload.from(fixtureObject())
        assertEquals(expected, payload)
        assertEquals(true, payload.phone.lockPhoneTransportPolicy)
    }

    @Test
    fun fixtureCarriesDesktopOnlyAndUnknownFields() {
        val members = fixtureObject().members
        assertTrue(members.containsKey("allowed_backends"))
        assertTrue(members.containsKey("storage_type"))
        assertTrue(members.keys.any { it.startsWith("extension_") })
        assertTrue(members.keys.any { it.startsWith("api_explorer_") })
        assertTrue(members.containsKey("pin_max_attempts"))
        assertTrue(members.containsKey("x_golden_unknown"))

        val without = JsonObject(members - desktopOnlyAndUnknownKeys.toSet())
        assertEquals(members.size - desktopOnlyAndUnknownKeys.size, without.members.size)
        assertEquals(PolicyPayload.from(fixtureObject()), PolicyPayload.from(without))
    }

    @Test
    fun fixtureIsCanonical() {
        assertArrayEquals(fixture, CanonicalJson.encode(CanonicalJson.parse(fixture)))
    }
}
