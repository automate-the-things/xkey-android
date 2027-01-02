// SPDX-License-Identifier: AGPL-3.0-only
package com.automatethethings.xkey.policy

import com.automatethethings.xkey.password.MakerCertificates
import com.automatethethings.xkey.testing.ReleaseMocks
import com.automatethethings.xkey.truststore.TestCertificates
import io.mockk.every
import io.mockk.mockk
import io.mockk.mockkStatic
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.time.Duration
import java.time.Instant
import java.util.Base64
import org.bouncycastle.asn1.x509.BasicConstraints
import org.bouncycastle.asn1.x509.KeyUsage
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test

class PolicyPayloadTest {

    @get:Rule
    val releaseMocks = ReleaseMocks()

    private val notBefore = "2026-01-01T00:00:00Z"
    private val expires = "2027-01-01T00:00:00Z"
    private val bootKey = "ab".repeat(32)

    /** The members every payload needs, as raw JSON values. */
    private val base: Map<String, String> = linkedMapOf(
        "policy_version" to "2",
        "policy_serial" to "17",
        "org_id" to "\"example-org\"",
        "not_before" to "\"$notBefore\"",
        "expires" to "\"$expires\"",
    )

    private fun json(members: Map<String, String>): JsonObject {
        val text = members.entries.joinToString(",", "{", "}") { (k, v) -> "\"$k\":$v" }
        return CanonicalJson.parse(text.toByteArray(Charsets.UTF_8)) as JsonObject
    }

    private fun read(members: Map<String, String>): PolicyPayload = PolicyPayload.from(json(members))

    private fun readWith(vararg extra: Pair<String, String>): PolicyPayload = read(base + extra)

    private fun assertRefused(members: Map<String, String>) {
        assertThrows("$members", PolicyFormatException::class.java) { read(members) }
    }

    private fun assertRefusedWith(vararg extra: Pair<String, String>) = assertRefused(base + extra)

    @Test
    fun readsDesignExample() {
        // The design's one policy block as JSON, plus the validity dates every payload carries.
        val payload = read(
            linkedMapOf(
                "policy_version" to "2",
                "policy_serial" to "17",
                "org_id" to "\"example-org\"",
                "organization_name" to "\"Example Org\"",
                "min_pin_length" to "8",
                "pin_max_attempts" to "5",
                "fido2_always_uv" to "true",
                "attestation_mode" to "\"strict\"",
                "allowed_backends" to "[\"tpm2\",\"pkcs11\"]",
                "phone_allow_tcp_transport" to "false",
                "lock_phone_transport_policy" to "true",
                "phone_require_strongbox" to "true",
                "phone_trusted_boot_keys" to "[\"$bootKey\"]",
                "phone_max_idle_timeout" to "\"5m\"",
                "not_before" to "\"$notBefore\"",
                "expires" to "\"$expires\"",
            ),
        )

        assertEquals(2, payload.policyVersion)
        assertEquals(17L, payload.policySerial)
        assertEquals("example-org", payload.orgId)
        assertEquals("Example Org", payload.organizationName)
        assertEquals(Instant.parse(notBefore), payload.notBefore)
        assertEquals(Instant.parse(expires), payload.expires)
        assertNull(payload.nextSoKeySpki)
        assertEquals(
            PhonePolicy(
                phoneAllowTcpTransport = false,
                phoneRequireStrongbox = true,
                attestationMode = "strict",
                fido2AlwaysUv = true,
                minPinLength = 8,
                phoneTrustedBootKeys = listOf(bootKey),
                phoneMaxIdleTimeout = Duration.ofMinutes(5),
                locks = mapOf("lock_phone_transport_policy" to true),
            ),
            payload.phone,
        )
        assertEquals(true, payload.phone.lockPhoneTransportPolicy)
    }

    @Test
    fun readsEveryKnownField() {
        val spki = ByteArray(91) { (it * 5 + 1).toByte() }
        val spkiText = Base64.getUrlEncoder().withoutPadding().encodeToString(spki)
        val payload = readWith(
            "organization_name" to "\"Example Org\"",
            "next_so_key_spki" to "\"$spkiText\"",
            "phone_allow_tcp_transport" to "false",
            "phone_allow_native_usb" to "true",
            "phone_allow_ble" to "false",
            "phone_allowed_key_algorithms" to "[\"ES256\",\"Ed25519\"]",
            "phone_require_strongbox" to "true",
            "phone_require_approved_algorithms" to "true",
            "attestation_mode" to "\"strict\"",
            "pairing_allow_unattestable_devices" to "false",
            "fido2_always_uv" to "true",
            "phone_attestation_biometric_policy" to "\"strong\"",
            "phone_auth_time_window_max" to "\"30s\"",
            "min_pin_length" to "8",
            "pin_max_attempts" to "5",
            "phone_allow_desktop_backup" to "false",
            "phone_allow_key_export" to "false",
            "phone_allowed_sharing_policies" to "[\"PRIVATE\"]",
            "phone_sync_allow_secret_export" to "false",
            "phone_allow_store_sync" to "true",
            "user_can_view_audit_log" to "false",
            "phone_trusted_boot_keys" to "[\"${bootKey.uppercase()}\",\"${"f".repeat(64)}\"]",
            "phone_max_idle_timeout" to "\"1h\"",
            "phone_seal_timeout" to "\"on_reboot\"",
            "phone_lock_on_screen_off" to "true",
            "phone_allow_requests_while_locked" to "false",
            "phone_allow_unprompted_read" to "true",
            "phone_tpm_certificate_validity" to "\"8760h\"",
            "lock_phone_transport_policy" to "false",
            "lock_phone_pin_policy" to "true",
        )

        assertArrayEquals(spki, payload.nextSoKeySpki)
        assertEquals(
            PhonePolicy(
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
                phoneTrustedBootKeys = listOf(bootKey, "f".repeat(64)),
                phoneMaxIdleTimeout = Duration.ofHours(1),
                phoneSealTimeout = SealTimeout.OnReboot,
                phoneLockOnScreenOff = true,
                phoneAllowRequestsWhileLocked = false,
                phoneAllowUnpromptedRead = true,
                phoneTpmCertificateValidity = Duration.ofDays(365),
                locks = mapOf("lock_phone_transport_policy" to false, "lock_phone_pin_policy" to true),
            ),
            payload.phone,
        )
        assertEquals(false, payload.phone.lockPhoneTransportPolicy)
        val withoutPhone = readWith(
            "organization_name" to "\"Example Org\"",
            "next_so_key_spki" to "\"$spkiText\"",
        )
        assertEquals(payload, withoutPhone.copy(phone = payload.phone))
    }

    @Test
    fun absentOrNullOptionalFieldIsNotSet() {
        val minimal = read(base)
        assertEquals(PhonePolicy(), minimal.phone)
        assertNull(minimal.organizationName)
        assertNull(minimal.nextSoKeySpki)
        assertNull(minimal.phone.lockPhoneTransportPolicy)
        assertEquals(
            minimal,
            readWith(
                "organization_name" to "null",
                "next_so_key_spki" to "null",
                "fido2_always_uv" to "null",
                "phone_max_idle_timeout" to "null",
                "phone_trusted_boot_keys" to "null",
                "min_pin_length" to "null",
                "phone_allow_unprompted_read" to "null",
                "vault_factor_rule" to "null",
                "allowed_pcr_banks" to "null",
            ),
        )
        // An empty list is a value, not "not set": no extra boot key is trusted.
        assertEquals(emptyList<String>(), readWith("phone_trusted_boot_keys" to "[]").phone.phoneTrustedBootKeys)
    }

    @Test
    fun `phone_allow_unprompted_read is read, and a value that is not a boolean is refused`() {
        val key = "phone_allow_unprompted_read"
        assertEquals(true, readWith(key to "true").phone.phoneAllowUnpromptedRead)
        assertEquals(false, readWith(key to "false").phone.phoneAllowUnpromptedRead)
        assertNull(read(base).phone.phoneAllowUnpromptedRead)
        assertNull(readWith(key to "null").phone.phoneAllowUnpromptedRead)
        for (bad in listOf("\"true\"", "1")) {
            val refused = assertThrows(bad, PolicyFormatException::class.java) { readWith(key to bad) }
            assertEquals("$key is not a boolean", refused.message)
        }
    }

    @Test
    fun `phone_require_approved_algorithms is read, and a value that is not a boolean is refused`() {
        val key = "phone_require_approved_algorithms"
        assertEquals(true, readWith(key to "true").phone.phoneRequireApprovedAlgorithms)
        assertEquals(false, readWith(key to "false").phone.phoneRequireApprovedAlgorithms)
        assertNull(read(base).phone.phoneRequireApprovedAlgorithms)
        assertNull(readWith(key to "null").phone.phoneRequireApprovedAlgorithms)
        for (bad in listOf("\"true\"", "1", "0", "[]", "{}")) {
            val refused = assertThrows(bad, PolicyFormatException::class.java) { readWith(key to bad) }
            assertEquals("$key is not a boolean", refused.message)
        }
    }

    @Test
    fun `vault_factor_rule absent and any are any`() {
        val key = "vault_factor_rule"
        assertNull(read(base).phone.vaultFactorRule)
        assertNull(readWith(key to "null").phone.vaultFactorRule)
        assertEquals(PhonePolicy.VAULT_FACTOR_ANY, readWith(key to "\"any\"").phone.vaultFactorRule)
    }

    @Test
    fun `another value or type is refused`() {
        val key = "vault_factor_rule"
        for (bad in listOf("\"ANY\"", "\"\"", "\" any\"", "\"KEY_WITH_PIN\"", "\"key\"")) {
            val refused = assertThrows(bad, PolicyFormatException::class.java) { readWith(key to bad) }
            assertEquals("$key is not any or key_with_pin", refused.message)
        }
        for (bad in listOf("true", "1", "[\"any\"]", "{}")) {
            val refused = assertThrows(bad, PolicyFormatException::class.java) { readWith(key to bad) }
            assertEquals("$key is not a string", refused.message)
        }
    }

    @Test
    fun `key_with_pin is refused until the phone enforces it`() {
        val refused = assertThrows(PolicyFormatException::class.java) {
            readWith("vault_factor_rule" to "\"key_with_pin\"")
        }
        assertEquals("vault_factor_rule key_with_pin is not enforced by this version of the app", refused.message)
    }

    @Test
    fun `allowed_pcr_banks is the set of the banks it names`() {
        val key = "allowed_pcr_banks"
        assertNull(read(base).phone.allowedPcrBanks)
        assertNull(readWith(key to "null").phone.allowedPcrBanks)
        for (bank in listOf("sha256", "sha384", "sha512")) {
            assertEquals(setOf(bank), readWith(key to "[\"$bank\"]").phone.allowedPcrBanks)
        }
        assertEquals(
            setOf("sha256", "sha384", "sha512"),
            readWith(key to "[\"sha512\",\"sha256\",\"sha384\"]").phone.allowedPcrBanks,
        )
        assertEquals(setOf("sha384"), readWith(key to "[\"sha384\",\"sha384\"]").phone.allowedPcrBanks)
    }

    @Test
    fun `allowed_pcr_banks that is empty, names another bank or is no list of strings is refused`() {
        val key = "allowed_pcr_banks"
        fun assertRefusedFor(reason: String, bad: String) {
            val refused = assertThrows(bad, PolicyFormatException::class.java) { readWith(key to bad) }
            assertEquals(bad, "$key $reason", refused.message)
        }
        assertRefusedFor("is empty", "[]")
        for (name in listOf("sha1", "sha224", "sha3-256", "SHA256", "SHA-256", "sha-256", " sha256", "sha256 ", "")) {
            assertRefusedFor("entry is not sha256, sha384 or sha512", "[\"$name\"]")
            assertRefusedFor("entry is not sha256, sha384 or sha512", "[\"sha256\",\"$name\"]")
        }
        for (bad in listOf("\"sha256\"", "true", "1", "{}", "[\"sha256\",1]", "[null]", "[[\"sha256\"]]")) {
            assertRefusedFor("is not a list of strings", bad)
        }
    }

    @Test
    fun `a root that is no certificate of an authority, and a seventeenth root, are refused`() {
        val key = "phone_vault_factor_roots"
        val encoder = Base64.getUrlEncoder().withoutPadding()
        fun list(entries: List<String>) = entries.joinToString(",", "[", "]") { "\"$it\"" }
        fun roots(entries: List<String>) = readWith(key to list(entries)).phone.phoneVaultFactorRoots
        fun assertEntriesRefused(reason: String, entries: List<String>) {
            val refused = assertThrows(reason, PolicyFormatException::class.java) { roots(entries) }
            assertEquals("$key $reason", refused.message)
        }

        val der = TestCertificates.der(TestCertificates.ROOT_CA_A_PEM)
        val root = encoder.encodeToString(der)
        val other = encoder.encodeToString(TestCertificates.der(TestCertificates.ROOT_CA_B_ANDROID_PEM))
        assertEquals(
            listOf(
                TestCertificates.cert(TestCertificates.ROOT_CA_A_PEM),
                TestCertificates.cert(TestCertificates.ROOT_CA_B_ANDROID_PEM),
            ),
            roots(listOf(root, other)),
        )
        assertNull(read(base).phone.phoneVaultFactorRoots)
        assertNull(readWith(key to "null").phone.phoneVaultFactorRoots)
        assertEquals(emptyList<X509Certificate>(), roots(emptyList()))

        assertEquals(16, roots(List(16) { root })?.size)
        assertEntriesRefused("has more than 16 entries", List(17) { root })
        // The entries are counted before one is read.
        assertEntriesRefused("has more than 16 entries", List(17) { "!" })

        val leaf = encoder.encodeToString(TestCertificates.der(TestCertificates.LEAF_A_PEM))
        assertEntriesRefused("entry is not the certificate of an authority", listOf(leaf))
        assertEntriesRefused("entry is not the certificate of an authority", listOf(root, leaf))
        val noCertificate = encoder.encodeToString(ByteArray(64) { it.toByte() })
        assertEntriesRefused("entry is not an X.509 certificate", listOf(noCertificate))

        // The DER at a length whose base64 needs padding, so the padded text differs.
        val padded = Base64.getUrlEncoder().encodeToString(der + ByteArray(if (der.size % 3 == 0) 1 else 0))
        assertTrue(padded.endsWith("="))
        assertEntriesRefused("entry is not unpadded base64url", listOf(padded))
        assertEntriesRefused("entry is not unpadded base64url", listOf(""))

        val pem = encoder.encodeToString(TestCertificates.ROOT_CA_A_PEM.toByteArray(Charsets.US_ASCII))
        assertEntriesRefused("entry is not the DER of one X.509 certificate", listOf(pem))
        val trailing = encoder.encodeToString(der + 0)
        assertEntriesRefused("entry is not the DER of one X.509 certificate", listOf(trailing))
        val two = encoder.encodeToString(der + der)
        assertEntriesRefused("entry is not the DER of one X.509 certificate", listOf(two))

        for (bad in listOf("\"$root\"", "7", "[7]", "[null]", "{}")) assertRefusedWith(key to bad)
    }

    @Test
    fun `a root whose key usage does not allow it to sign certificates is refused`() {
        val key = "phone_vault_factor_roots"
        fun root(usage: Int?) = MakerCertificates.issue(
            "CN=Example Maker Root", constraints = BasicConstraints(true), usage = usage
        ).certificate

        fun roots(root: X509Certificate) = readWith(
            key to "[\"${Base64.getUrlEncoder().withoutPadding().encodeToString(root.encoded)}\"]"
        ).phone.phoneVaultFactorRoots

        for (usage in listOf(null, KeyUsage.keyCertSign, KeyUsage.keyCertSign or KeyUsage.cRLSign)) {
            val root = root(usage)
            assertEquals("usage $usage", listOf(root), roots(root))
        }
        for (usage in listOf(KeyUsage.digitalSignature, KeyUsage.cRLSign)) {
            val refused = assertThrows("usage $usage", PolicyFormatException::class.java) { roots(root(usage)) }
            assertEquals("$key entry may not sign certificates", refused.message)
        }
    }

    @Test
    fun `an unexpected error while a root is parsed or read refuses the policy`() {
        val key = "phone_vault_factor_roots"
        val der = TestCertificates.der(TestCertificates.ROOT_CA_A_PEM)
        val list = "[\"${Base64.getUrlEncoder().withoutPadding().encodeToString(der)}\"]"
        val error = IllegalStateException("parser")
        val unreadable = mockk<X509Certificate> {
            every { encoded } returns der
            every { basicConstraints } throws error
        }
        val factory = mockk<CertificateFactory>()
        mockkStatic(CertificateFactory::class) {
            every { CertificateFactory.getInstance("X.509") } returns factory
            for (parse in listOf<() -> X509Certificate>({ throw error }, { unreadable })) {
                every { factory.generateCertificate(any()) } answers { parse() }
                val refused = assertThrows(PolicyFormatException::class.java) { readWith(key to list) }
                assertEquals("$key entry is not an X.509 certificate", refused.message)
                assertSame(error, refused.cause)
            }
        }
    }

    @Test
    fun missingSerialOrOrgRefused() {
        for (key in base.keys) {
            assertRefused(base - key)
            assertRefused(base + (key to "null"))
        }
        assertRefusedWith("org_id" to "\"\"")
        assertRefusedWith("org_id" to "\"   \"")
    }

    @Test
    fun serialZeroOrNegativeRefused() {
        assertRefusedWith("policy_serial" to "0")
        assertRefusedWith("policy_serial" to "-1")
        assertRefusedWith("policy_serial" to Long.MIN_VALUE.toString())
        assertEquals(1L, readWith("policy_serial" to "1").policySerial)
        assertEquals(Long.MAX_VALUE, readWith("policy_serial" to Long.MAX_VALUE.toString()).policySerial)
    }

    @Test
    fun wrongTypeForKnownFieldRefused() {
        val booleans = listOf(
            "phone_allow_tcp_transport", "phone_allow_native_usb", "phone_allow_ble", "phone_require_strongbox",
            "phone_require_approved_algorithms",
            "pairing_allow_unattestable_devices", "fido2_always_uv", "phone_allow_desktop_backup",
            "phone_allow_key_export", "phone_sync_allow_secret_export", "phone_allow_store_sync",
            "user_can_view_audit_log", "phone_lock_on_screen_off", "phone_allow_requests_while_locked",
            "phone_allow_unprompted_read", "lock_phone_transport_policy", "lock_anything",
        )
        for (key in booleans) {
            for (bad in listOf("\"true\"", "1", "0", "[]", "{}")) assertRefusedWith(key to bad)
        }
        for (bad in listOf("\"8\"", "true", "[8]", "0", "-1", "2147483648")) assertRefusedWith("min_pin_length" to bad)
        for (key in listOf("organization_name", "attestation_mode", "phone_attestation_biometric_policy")) {
            for (bad in listOf("7", "true", "[\"strict\"]", "{}")) assertRefusedWith(key to bad)
        }
        for (key in listOf("phone_allowed_key_algorithms", "phone_allowed_sharing_policies", "phone_trusted_boot_keys")) {
            for (bad in listOf("\"ES256\"", "7", "[7]", "[null]", "[[]]", "{}")) assertRefusedWith(key to bad)
        }
        for (bad in listOf("\"${bootKey.drop(1)}\"", "\"${bootKey}0\"", "\"${"g".repeat(64)}\"", "\"\"")) {
            assertRefusedWith("phone_trusted_boot_keys" to "[$bad]")
        }
        for (key in listOf("phone_auth_time_window_max", "phone_max_idle_timeout", "phone_seal_timeout")) {
            for (bad in listOf("300", "true", "[\"5m\"]", "\"5\"")) assertRefusedWith(key to bad)
        }
        assertRefusedWith("phone_max_idle_timeout" to "\"on_reboot\"")
        for (bad in listOf("17", "true", "[\"example-org\"]")) assertRefusedWith("org_id" to bad)
        for (bad in listOf("\"17\"", "true", "[17]")) assertRefusedWith("policy_serial" to bad)
        for (bad in listOf("\"2\"", "0", "-2", "2147483648")) assertRefusedWith("policy_version" to bad)
        for (key in listOf("not_before", "expires")) {
            for (bad in listOf(
                "1767225600", "\"2026-01-01\"", "\"2026-01-01T00:00:00\"", "\"2026-01-01T00:00:00+01:00\"",
                "\"2026-01-01 00:00:00Z\"", "\"2026-13-01T00:00:00Z\"", "\"yesterday\"",
            )) {
                assertRefusedWith(key to bad)
            }
        }
        for (bad in listOf("7", "\"\"", "\"AAAA=\"", "\"a+b/\"", "\"!!!!\"")) assertRefusedWith("next_so_key_spki" to bad)
    }

    @Test
    fun unknownAndDesktopOnlyFieldsIgnored() {
        val plain = readWith("fido2_always_uv" to "true")
        val noisy = readWith(
            "fido2_always_uv" to "true",
            "allowed_backends" to "[\"tpm2\",\"pkcs11\"]",
            "storage_type" to "7",
            "extension_ssh" to "{\"enabled\":\"maybe\"}",
            "api_explorer_enabled" to "[1,{},null]",
            "x_future_field" to "null",
            "future_object" to "{\"policy_serial\":\"not this one\"}",
            "lock_future_policy" to "true",
            "desktop_phone_future" to "1",
        )
        assertEquals(plain.copy(phone = plain.phone.copy(locks = mapOf("lock_future_policy" to true))), noisy)
        assertEquals(17L, noisy.policySerial)
        // Desktop-only keys are ignored whatever their type.
        assertEquals(read(base), readWith("allowed_backends" to "\"tpm2\"", "storage_type" to "{}"))
    }

    @Test
    fun `pin_max_attempts is a field of the desktop, ignored whatever its value or type`() {
        val key = "pin_max_attempts"
        val without = readWith("min_pin_length" to "8")
        for (value in listOf("5", "0", "-1", "2147483648", "\"5\"", "true", "[5]", "{}", "null")) {
            assertEquals(value, without, readWith("min_pin_length" to "8", key to value))
        }
    }

    @Test
    fun unknownPhoneFieldRefused() {
        for (value in listOf("\"anything\"", "true", "7", "[]", "{}", "null")) {
            assertRefusedWith("phone_future_field" to value)
        }
        assertRefusedWith("fido2_always_uv" to "true", "phone_require_strongbox" to "true", "phone_" to "true")
        // The prefix is case sensitive, as every key is: this one is not the phone's.
        assertEquals(read(base), readWith("Phone_future_field" to "true"))
    }

    @Test
    fun expiresNotAfterNotBeforeRefused() {
        assertRefusedWith("expires" to "\"$notBefore\"")
        assertRefusedWith("expires" to "\"2025-12-31T23:59:59Z\"")
        val oneSecond = readWith("expires" to "\"2026-01-01T00:00:01Z\"")
        assertEquals(Instant.parse(notBefore).plusSeconds(1), oneSecond.expires)
        val fraction = readWith("not_before" to "\"2026-01-01T00:00:00.5Z\"", "expires" to "\"2026-01-01T00:00:00.75Z\"")
        assertEquals(Instant.parse("2026-01-01T00:00:00.500Z"), fraction.notBefore)
    }

    @Test
    fun durationsParse() {
        assertEquals(Duration.ofMinutes(5), PolicyDuration.parse("5m"))
        assertEquals(Duration.ofSeconds(30), PolicyDuration.parse("30s"))
        assertEquals(Duration.ofHours(1), PolicyDuration.parse("1h"))
        assertEquals(Duration.ofMinutes(90), PolicyDuration.parse("1h30m"))
        assertEquals(Duration.ofSeconds(90), PolicyDuration.parse("90s"))
        assertEquals(Duration.ofSeconds(2 * 3600 + 5), PolicyDuration.parse("2h0m5s"))
        assertEquals(Duration.ofSeconds(1), PolicyDuration.parse("0h0m1s"))
        for (bad in listOf(
            "", "5", "5d", "5ms", "-5m", "+5m", "5M", " 5m", "5m ", "1.5h", "m", "30s5m", "1h1h", "5m30",
            "1h 30m", "٥m", "99999999999999999999h", "9223372036854775807h",
        )) {
            assertThrows(bad, PolicyFormatException::class.java) { PolicyDuration.parse(bad) }
        }

        val payload = readWith(
            "phone_auth_time_window_max" to "\"30s\"",
            "phone_max_idle_timeout" to "\"5m\"",
            "phone_seal_timeout" to "\"1h30m\"",
        )
        assertEquals(Duration.ofSeconds(30), payload.phone.phoneAuthTimeWindowMax)
        assertEquals(Duration.ofMinutes(5), payload.phone.phoneMaxIdleTimeout)
        assertEquals(SealTimeout.After(Duration.ofMinutes(90)), payload.phone.phoneSealTimeout)
        assertEquals(SealTimeout.OnReboot, readWith("phone_seal_timeout" to "\"on_reboot\"").phone.phoneSealTimeout)
    }

    @Test
    fun zeroDurationRefused() {
        for (zero in listOf("0s", "0m", "0h", "0h0m0s", "00m")) {
            assertThrows(zero, PolicyFormatException::class.java) { PolicyDuration.parse(zero) }
            for (key in listOf("phone_auth_time_window_max", "phone_max_idle_timeout", "phone_seal_timeout")) {
                assertRefusedWith(key to "\"$zero\"")
            }
        }
        for (key in listOf("phone_auth_time_window_max", "phone_max_idle_timeout", "phone_seal_timeout")) {
            assertRefusedWith(key to "\"-1s\"")
        }
    }

    @Test
    fun wholeDaysOfTheTpmCertificateValidityAreRead() {
        for ((text, days) in listOf(
            "24h" to 1, "8760h" to 365, "1440m" to 1, "86400s" to 1, "23h60m" to 1, "23h59m60s" to 1,
            "999999984h" to 41_666_666,
        )) {
            val phone = readWith("phone_tpm_certificate_validity" to "\"$text\"").phone
            assertEquals(text, Duration.ofDays(days.toLong()), phone.phoneTpmCertificateValidity)
            assertEquals(text, days, phone.phoneTpmCertificateDays)
        }
        assertEquals(null, readWith("phone_tpm_certificate_validity" to "null").phone.phoneTpmCertificateDays)
    }

    /** docs/enterprise-policy/architecture.md names these limits. */
    @Test
    fun `the largest validity a policy can carry is read and one day more is refused`() {
        fun days(text: String) = readWith("phone_tpm_certificate_validity" to "\"$text\"").phone.phoneTpmCertificateDays
        fun refused(text: String) {
            val refusal = assertThrows(text, PolicyFormatException::class.java) { days(text) }
            assertTrue(refusal.message, refusal.message!!.contains("phone_tpm_certificate_validity"))
        }

        assertEquals("in hours", 41_666_666, days("999999984h"))
        assertEquals("one day more in hours", 41_666_667L * 24, 1_000_000_008L)
        refused("1000000008h")

        assertEquals("in all three parts", 42_372_685, days("999999999h999999999m999987660s"))
        assertEquals("one day more in the seconds", 999_987_660L + 86_400, 1_000_074_060L)
        refused("999999999h999999999m1000074060s")
        // The longest duration there is ends before the next whole day.
        val longest = PolicyDuration.parse("999999999h999999999m999999999s")
        assertEquals(42_372_685, longest.toDays())
        refused("999999999h999999999m999999999s")
    }

    @Test
    fun `zero, a negative number, text and a number that is too large are refused`() {
        for (bad in listOf(
            "\"0h\"", "\"0s\"", "\"-24h\"", "\"one year\"", "\"\"", "\"365\"", "\"365d\"", "\"1h\"", "\"25h\"",
            "\"24h1s\"", "\"8759h59m\"", "\"${Int.MAX_VALUE.toLong() * 24 + 24}h\"", "8760", "365", "true",
            "[\"8760h\"]", "{}",
        )) {
            val refused = assertThrows(bad, PolicyFormatException::class.java) {
                readWith("fido2_always_uv" to "true", "phone_tpm_certificate_validity" to bad)
            }
            assertTrue(refused.message, refused.message!!.contains("phone_tpm_certificate_validity"))
        }
        // No text of a duration reaches this many days, so the limit is asked for itself.
        val largest = Duration.ofDays(Int.MAX_VALUE.toLong())
        assertEquals(Int.MAX_VALUE, PhonePolicy.wholeDays(largest, "field"))
        assertThrows(PolicyFormatException::class.java) { PhonePolicy.wholeDays(largest.plusDays(1), "field") }
    }

    @Test
    fun isWithinBounds() {
        val payload = read(base)
        val start = Instant.parse(notBefore)
        val end = Instant.parse(expires)
        assertFalse(payload.isWithin(start.minusNanos(1)))
        assertFalse(payload.isWithin(Instant.EPOCH))
        assertTrue(payload.isWithin(start))
        assertTrue(payload.isWithin(Instant.parse("2026-06-15T12:00:00Z")))
        assertTrue(payload.isWithin(end.minusNanos(1)))
        assertFalse(payload.isWithin(end))
        assertFalse(payload.isWithin(end.plusSeconds(1)))
    }

    @Test
    fun serialIsNotVersion() {
        val payload = read(base)
        assertEquals(2, payload.policyVersion)
        assertEquals(17L, payload.policySerial)
        val swapped = readWith("policy_version" to "17", "policy_serial" to "2")
        assertEquals(17, swapped.policyVersion)
        assertEquals(2L, swapped.policySerial)
        assertRefused(base - "policy_serial" + ("serial" to "17"))
        assertRefused(base - "policy_version")
        // The serial is a full 64-bit integer: no rounding above 2^53.
        assertEquals(9007199254740993L, readWith("policy_serial" to "9007199254740993").policySerial)
    }
}
