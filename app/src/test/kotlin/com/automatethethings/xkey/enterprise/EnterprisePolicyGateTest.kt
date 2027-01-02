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

package com.automatethethings.xkey.enterprise

import com.automatethethings.xkey.audit.AuditLogger
import com.automatethethings.xkey.policy.PhonePolicy
import com.automatethethings.xkey.policy.PolicyPayload
import com.automatethethings.xkey.testing.releaseMocks
import com.automatethethings.xkey.truststore.TestCertificates
import io.mockk.Runs
import io.mockk.every
import io.mockk.just
import io.mockk.mockkObject
import io.mockk.verify
import java.time.Instant
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.flow.flowOf
import kotlinx.coroutines.test.runTest
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Before
import org.junit.Test

/**
 * Each lock of [EnterprisePolicyGate]: allowed algorithms, StrongBox,
 * exportable keys, sharing policies, export, store sync and desktop backup,
 * under no policy, an applied one and an unreadable store; the vault factor
 * rule under the same three; and the one POLICY_DENIED row a refusal writes when the gate audits.
 */
class EnterprisePolicyGateTest {

    @Before
    fun setUp() {
        mockkObject(AuditLogger)
        every { AuditLogger.logPolicyDenied(any(), any(), any(), any(), any(), any()) } just Runs
    }

    @After
    fun tearDown() {
        releaseMocks()
    }

    // --- algorithms ---------------------------------------------------

    @Test
    fun noPolicyAllowsEveryAlgorithm() {
        assertTrue(EnterprisePolicyGate.allowsAlgorithm(EffectivePolicy.None, "RS512"))
        assertNull(EnterprisePolicyGate.keyCreationRefusal(EffectivePolicy.None, "RS512", false, true))
    }

    @Test
    fun aListedAlgorithmIsAllowedWithoutCase() {
        val policy = applied(PhonePolicy(phoneAllowedKeyAlgorithms = listOf("ES256", "Ed25519", "ML-DSA-65")))
        assertTrue(EnterprisePolicyGate.allowsAlgorithm(policy, "es256"))
        assertTrue(EnterprisePolicyGate.allowsAlgorithm(policy, "ED25519"))
        assertTrue(EnterprisePolicyGate.allowsAlgorithm(policy, "EdDSA"))
        assertTrue(EnterprisePolicyGate.allowsAlgorithm(policy, "ML_DSA_65"))
        assertFalse(EnterprisePolicyGate.allowsAlgorithm(policy, "ES384"))
        assertFalse(EnterprisePolicyGate.allowsAlgorithm(policy, "unknown"))
    }

    @Test
    fun anUnlistedAlgorithmIsRefused() {
        val policy = applied(PhonePolicy(phoneAllowedKeyAlgorithms = listOf("ES256")))
        val refusal = EnterprisePolicyGate.keyCreationRefusal(policy, "RS256", strongBox = true, exportable = false)
        assertEquals(EnterprisePolicyGate.FIELD_ALGORITHMS, refusal?.field)
        assertEquals("enterprise policy does not allow RS256 keys", refusal?.reason)
    }

    @Test
    fun noAlgorithmListAllowsEveryAlgorithm() {
        val policy = applied(PhonePolicy(phoneAllowedKeyAlgorithms = null))
        assertNull(EnterprisePolicyGate.keyCreationRefusal(policy, "HMAC-SHA512", strongBox = false, exportable = false))
    }

    // --- StrongBox ----------------------------------------------------

    @Test
    fun aRequiredStrongBoxRefusesAKeyOutsideIt() {
        val policy = applied(PhonePolicy(phoneRequireStrongbox = true))
        val refusal = EnterprisePolicyGate.keyCreationRefusal(policy, "ES256", strongBox = false, exportable = false)
        assertEquals(EnterprisePolicyGate.FIELD_STRONGBOX, refusal?.field)
        assertNull(EnterprisePolicyGate.keyCreationRefusal(policy, "ES256", strongBox = true, exportable = false))
        assertTrue(EnterprisePolicyGate.requiresStrongBox(policy))
    }

    @Test
    fun strongBoxNotRequiredAllowsAKeyOutsideIt() {
        val policy = applied(PhonePolicy(phoneRequireStrongbox = false))
        assertNull(EnterprisePolicyGate.keyCreationRefusal(policy, "ES256", strongBox = false, exportable = false))
        assertFalse(EnterprisePolicyGate.requiresStrongBox(policy))
    }

    // --- approved algorithms ------------------------------------------

    @Test
    fun `approved algorithms are required by the field and by an unreadable policy, and by nothing else`() = runTest {
        val required = listOf(
            applied(PhonePolicy(phoneRequireApprovedAlgorithms = true)),
            EffectivePolicy.Unreadable
        )
        val notRequired = listOf(
            EffectivePolicy.None,
            applied(PhonePolicy()),
            applied(PhonePolicy(phoneRequireApprovedAlgorithms = false)),
            applied(PhonePolicy(phoneRequireStrongbox = true, minPinLength = 8))
        )
        for ((policies, expected) in listOf(required to true, notRequired to false)) {
            for (policy in policies) {
                assertEquals("$policy", expected, EnterprisePolicyGate.requiresApprovedAlgorithms(policy))
                assertEquals("$policy", expected, EnterprisePolicyGate(flowOf(policy)).requiresApprovedAlgorithms())
            }
        }
    }

    // --- export -------------------------------------------------------

    @Test
    fun exportForbiddenRefusesExportAndExportableKeys() {
        val policy = applied(PhonePolicy(phoneAllowKeyExport = false))
        assertEquals(EnterprisePolicyGate.FIELD_EXPORT, EnterprisePolicyGate.exportRefusal(policy)?.field)
        val refusal = EnterprisePolicyGate.keyCreationRefusal(policy, "AES-256", strongBox = false, exportable = true)
        assertEquals(EnterprisePolicyGate.FIELD_EXPORT, refusal?.field)
        assertNull(EnterprisePolicyGate.keyCreationRefusal(policy, "AES-256", strongBox = false, exportable = false))
    }

    @Test
    fun exportAllowedOrUnsetAllowsExport() {
        assertNull(EnterprisePolicyGate.exportRefusal(applied(PhonePolicy(phoneAllowKeyExport = true))))
        assertNull(EnterprisePolicyGate.exportRefusal(applied(PhonePolicy())))
        assertNull(EnterprisePolicyGate.exportRefusal(EffectivePolicy.None))
    }

    // --- sharing ------------------------------------------------------

    @Test
    fun anUnlistedSharingPolicyIsRefusedAndPrivateNever() {
        val policy = applied(PhonePolicy(phoneAllowedSharingPolicies = listOf("PRIVATE")))
        assertEquals(
            EnterprisePolicyGate.FIELD_SHARING,
            EnterprisePolicyGate.sharingPolicyRefusal(policy, "ALL_PEERS")?.field
        )
        assertNull(EnterprisePolicyGate.sharingPolicyRefusal(policy, "PRIVATE"))
        val none = applied(PhonePolicy(phoneAllowedSharingPolicies = emptyList()))
        assertNull(EnterprisePolicyGate.sharingPolicyRefusal(none, "PRIVATE"))
    }

    @Test
    fun aListedSharingPolicyIsAllowedWithoutCase() {
        val policy = applied(PhonePolicy(phoneAllowedSharingPolicies = listOf("private", "all_peers")))
        assertNull(EnterprisePolicyGate.sharingPolicyRefusal(policy, "ALL_PEERS"))
        assertEquals(
            EnterprisePolicyGate.FIELD_SHARING,
            EnterprisePolicyGate.sharingPolicyRefusal(policy, "SELECTED_PEERS")?.field
        )
    }

    // --- sync and backup ----------------------------------------------

    @Test
    fun syncAndBackupFollowTheirFields() {
        val forbidden = applied(PhonePolicy(phoneAllowStoreSync = false, phoneAllowDesktopBackup = false))
        assertEquals(EnterprisePolicyGate.FIELD_STORE_SYNC, EnterprisePolicyGate.storeSyncRefusal(forbidden)?.field)
        assertEquals(
            EnterprisePolicyGate.FIELD_DESKTOP_BACKUP,
            EnterprisePolicyGate.desktopBackupRefusal(forbidden)?.field
        )
        val allowed = applied(PhonePolicy(phoneAllowStoreSync = true, phoneAllowDesktopBackup = true))
        assertNull(EnterprisePolicyGate.storeSyncRefusal(allowed))
        assertNull(EnterprisePolicyGate.desktopBackupRefusal(allowed))
        assertNull(EnterprisePolicyGate.storeSyncRefusal(EffectivePolicy.None))
        assertNull(EnterprisePolicyGate.desktopBackupRefusal(EffectivePolicy.None))
    }

    // --- unreadable ---------------------------------------------------

    @Test
    fun anUnreadablePolicyFailsClosed() {
        val policy = EffectivePolicy.Unreadable
        assertFalse(EnterprisePolicyGate.allowsAlgorithm(policy, "ES256"))
        assertTrue(EnterprisePolicyGate.requiresStrongBox(policy))
        assertEquals(
            "enterprise policy unreadable: key creation refused",
            EnterprisePolicyGate.keyCreationRefusal(policy, "ES256", strongBox = true, exportable = false)?.reason
        )
        assertEquals(EnterprisePolicyGate.FIELD_SHARING, EnterprisePolicyGate.sharingPolicyRefusal(policy, "ALL_PEERS")?.field)
        assertNull(EnterprisePolicyGate.sharingPolicyRefusal(policy, "PRIVATE"))
        assertEquals(EnterprisePolicyGate.FIELD_EXPORT, EnterprisePolicyGate.exportRefusal(policy)?.field)
        assertEquals(EnterprisePolicyGate.FIELD_STORE_SYNC, EnterprisePolicyGate.storeSyncRefusal(policy)?.field)
        assertEquals(EnterprisePolicyGate.FIELD_DESKTOP_BACKUP, EnterprisePolicyGate.desktopBackupRefusal(policy)?.field)
    }

    // --- reads without a prompt ---------------------------------------

    @Test
    fun `unprompted reads are allowed without a policy and by the field true, and refused by an absent field, by false and by an unreadable policy`() {
        assertTrue(EnterprisePolicyGate.allowsUnpromptedRead(EffectivePolicy.None))
        assertTrue(EnterprisePolicyGate.allowsUnpromptedRead(applied(PhonePolicy(phoneAllowUnpromptedRead = true))))
        assertFalse(EnterprisePolicyGate.allowsUnpromptedRead(applied(PhonePolicy())))
        assertFalse(EnterprisePolicyGate.allowsUnpromptedRead(applied(PhonePolicy(phoneAllowUnpromptedRead = false))))
        assertFalse(EnterprisePolicyGate.allowsUnpromptedRead(EffectivePolicy.Unreadable))
    }

    // --- which factors open a desktop's vault ---------------------------

    @Test
    fun `an unreadable policy is key_with_pin with no roots`() {
        assertEquals(
            EnterprisePolicyGate.VaultFactorPolicy(keyWithPin = true, roots = emptyList()),
            EnterprisePolicyGate.vaultFactorRule(EffectivePolicy.Unreadable),
        )
    }

    @Test
    fun `the vault factor rule is any without a policy or a field, and else the field, with the policy's roots`() {
        val any = EnterprisePolicyGate.VaultFactorPolicy(keyWithPin = false, roots = emptyList())
        assertEquals(any, EnterprisePolicyGate.vaultFactorRule(EffectivePolicy.None))
        assertEquals(any, EnterprisePolicyGate.vaultFactorRule(applied(PhonePolicy())))

        val roots = listOf(TestCertificates.cert(TestCertificates.ROOT_CA_A_PEM))
        fun rule(value: String?) = EnterprisePolicyGate.vaultFactorRule(
            applied(PhonePolicy(vaultFactorRule = value, phoneVaultFactorRoots = roots)),
        )
        assertEquals(any.copy(roots = roots), rule(null))
        assertEquals(any.copy(roots = roots), rule("any"))
        // No policy file can carry this value yet, so the fields are set directly.
        assertEquals(EnterprisePolicyGate.VaultFactorPolicy(keyWithPin = true, roots = roots), rule("key_with_pin"))
    }

    // --- the PCR banks of a desktop's quote -----------------------------

    @Test
    fun `every PCR bank but SHA-1 is allowed without a policy or a field, and none by an unreadable policy`() {
        val every = setOf("sha256", "sha384", "sha512")
        assertEquals(every, EnterprisePolicyGate.allowedPcrBanks(EffectivePolicy.None))
        assertEquals(every, EnterprisePolicyGate.allowedPcrBanks(applied(PhonePolicy())))
        assertEquals(
            setOf("sha384"),
            EnterprisePolicyGate.allowedPcrBanks(applied(PhonePolicy(allowedPcrBanks = setOf("sha384")))),
        )
        assertEquals(emptySet<String>(), EnterprisePolicyGate.allowedPcrBanks(EffectivePolicy.Unreadable))
    }

    @Test
    fun `a gate answers the PCR banks of the policy in force at each call`() = runTest {
        var policy: EffectivePolicy = EffectivePolicy.None
        val gate = EnterprisePolicyGate(flow { emit(policy) })
        assertEquals(setOf("sha256", "sha384", "sha512"), gate.allowedPcrBanks())
        policy = applied(PhonePolicy(allowedPcrBanks = setOf("sha512")))
        assertEquals(setOf("sha512"), gate.allowedPcrBanks())
        policy = EffectivePolicy.Unreadable
        assertEquals(emptySet<String>(), gate.allowedPcrBanks())
    }

    // --- the checks ---------------------------------------------------

    @Test
    fun anAuditingGateWritesOneRowAndThrows() = runTest {
        val gate = EnterprisePolicyGate(flowOf(applied(PhonePolicy(phoneAllowStoreSync = false))))
        try {
            gate.checkStoreSync()
            fail("expected a refusal")
        } catch (e: PolicyLockedException) {
            assertEquals("enterprise policy does not allow store sync", e.message)
        }
        verify(exactly = 1) { AuditLogger.logPolicyDenied(any(), any(), any(), any(), any(), any()) }
    }

    @Test
    fun aNonAuditingGateThrowsWithoutARow() = runTest {
        val gate = EnterprisePolicyGate(flowOf(EffectivePolicy.Unreadable), auditRefusals = false)
        try {
            gate.checkDesktopBackup()
            fail("expected a refusal")
        } catch (e: PolicyLockedException) {
            assertEquals("enterprise policy unreadable: desktop backup refused", e.message)
        }
        verify(exactly = 0) { AuditLogger.logPolicyDenied(any(), any(), any(), any(), any(), any()) }
    }

    @Test
    fun anAllowedCheckReturnsWithoutARow() = runTest {
        val gate = EnterprisePolicyGate(flowOf(EffectivePolicy.None))
        gate.checkKeyCreation("ES256", strongBox = false, exportable = true)
        gate.checkSharingPolicy("ALL_PEERS")
        gate.checkExport()
        gate.checkStoreSync()
        gate.checkDesktopBackup()
        verify(exactly = 0) { AuditLogger.logPolicyDenied(any(), any(), any(), any(), any(), any()) }
    }

    private fun applied(phone: PhonePolicy) = EffectivePolicy.Applied(
        PolicyPayload(
            policyVersion = 1,
            policySerial = 1,
            orgId = "org.example",
            notBefore = Instant.parse("2026-01-01T00:00:00Z"),
            expires = Instant.parse("2027-01-01T00:00:00Z"),
            organizationName = "Example Org",
            nextSoKeySpki = null,
            phone = phone,
        )
    )
}
