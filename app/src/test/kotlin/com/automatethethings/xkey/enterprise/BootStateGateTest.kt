// SPDX-License-Identifier: AGPL-3.0-only
package com.automatethethings.xkey.enterprise

import com.automatethethings.xkey.policy.PhonePolicy
import com.automatethethings.xkey.policy.PolicyPayload
import com.automatethethings.xkey.protocol.KeyDescriptionParser
import com.automatethethings.xkey.protocol.KeyDescriptionParser.RootOfTrust
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.MessageDigest
import java.time.Instant

class BootStateGateTest {

    private val verified = KeyDescriptionParser.BOOT_STATE_VERIFIED
    private val selfSigned = KeyDescriptionParser.BOOT_STATE_SELF_SIGNED
    private val unverified = KeyDescriptionParser.BOOT_STATE_UNVERIFIED
    private val failed = KeyDescriptionParser.BOOT_STATE_FAILED

    /** A 32-byte verified-boot key as KeyMint reports it: already a digest. */
    private val bootKey = ByteArray(32) { (it * 7 + 3).toByte() }
    private val bootKeyHex = hex(bootKey)
    private val otherKeyHex = "ab".repeat(32)

    private fun rot(state: Int, locked: Boolean, key: ByteArray = bootKey) =
        RootOfTrust(state, locked, key, ByteArray(32))

    private fun hex(bytes: ByteArray) = bytes.joinToString("") { "%02x".format(it.toInt() and 0xff) }

    private fun applied(keys: List<String>?) = EffectivePolicy.Applied(
        PolicyPayload(
            policyVersion = 1,
            policySerial = 1,
            orgId = "org.example",
            notBefore = Instant.parse("2026-01-01T00:00:00Z"),
            expires = Instant.parse("2027-01-01T00:00:00Z"),
            organizationName = "Example Org",
            nextSoKeySpki = null,
            phone = PhonePolicy(phoneTrustedBootKeys = keys),
        )
    )

    // --- accepts: every state, locked and unlocked, key in and out ----------

    @Test
    fun verifiedLockedPassesWithAnyList() {
        assertTrue(BootStateGate.accepts(rot(verified, true), emptyList()))
        assertTrue(BootStateGate.accepts(rot(verified, true), listOf(otherKeyHex)))
        assertTrue(BootStateGate.accepts(rot(verified, true), listOf(bootKeyHex)))
    }

    @Test
    fun verifiedUnlockedIsRefused() {
        assertFalse(BootStateGate.accepts(rot(verified, false), emptyList()))
        assertFalse(BootStateGate.accepts(rot(verified, false), listOf(bootKeyHex)))
    }

    @Test
    fun selfSignedLockedPassesOnlyWithItsKeyListed() {
        assertTrue(BootStateGate.accepts(rot(selfSigned, true), listOf(bootKeyHex)))
        assertTrue(BootStateGate.accepts(rot(selfSigned, true), listOf(otherKeyHex, bootKeyHex)))
        assertFalse(BootStateGate.accepts(rot(selfSigned, true), listOf(otherKeyHex)))
        assertFalse(BootStateGate.accepts(rot(selfSigned, true), emptyList()))
    }

    @Test
    fun selfSignedUnlockedIsRefusedEvenWithItsKeyListed() {
        assertFalse(BootStateGate.accepts(rot(selfSigned, false), listOf(bootKeyHex)))
        assertFalse(BootStateGate.accepts(rot(selfSigned, false), emptyList()))
    }

    @Test
    fun unverifiedIsNeverAccepted() {
        for (locked in listOf(true, false)) {
            assertFalse(BootStateGate.accepts(rot(unverified, locked), listOf(bootKeyHex)))
            assertFalse(BootStateGate.accepts(rot(unverified, locked), emptyList()))
        }
    }

    @Test
    fun failedIsNeverAccepted() {
        for (locked in listOf(true, false)) {
            assertFalse(BootStateGate.accepts(rot(failed, locked), listOf(bootKeyHex)))
            assertFalse(BootStateGate.accepts(rot(failed, locked), emptyList()))
        }
    }

    @Test
    fun anOutOfRangeStateIsNeverAccepted() {
        assertFalse(BootStateGate.accepts(rot(4, true), listOf(bootKeyHex)))
        assertFalse(BootStateGate.accepts(rot(-1, true), listOf(bootKeyHex)))
    }

    @Test
    fun theUnknownRootOfTrustIsNeverAccepted() {
        val unknown = KeyDescriptionParser.UNKNOWN_ROOT_OF_TRUST
        assertFalse(BootStateGate.accepts(unknown, emptyList()))
        assertNotNull(BootStateGate.refusalReason(applied(emptyList()), unknown))
        assertNotNull(BootStateGate.refusalReason(EffectivePolicy.Unreadable, unknown))
    }

    // --- boot key digest ----------------------------------------------------

    @Test
    fun a32ByteKeyIsComparedAsItIs() {
        assertEquals(bootKeyHex, BootStateGate.bootKeyDigest(bootKey))
        val hashedAgain = hex(MessageDigest.getInstance("SHA-256").digest(bootKey))
        assertFalse(BootStateGate.accepts(rot(selfSigned, true), listOf(hashedAgain)))
    }

    @Test
    fun aKeyOfAnotherLengthIsHashedFirst() {
        val longKey = ByteArray(64) { it.toByte() }
        val digest = hex(MessageDigest.getInstance("SHA-256").digest(longKey))
        assertEquals(digest, BootStateGate.bootKeyDigest(longKey))
        assertTrue(BootStateGate.accepts(rot(selfSigned, true, longKey), listOf(digest)))
        assertFalse(BootStateGate.accepts(rot(selfSigned, true, longKey), listOf(hex(longKey).take(64))))
    }

    @Test
    fun anEmptyKeyNeverMatches() {
        assertNull(BootStateGate.bootKeyDigest(ByteArray(0)))
        val emptyDigest = hex(MessageDigest.getInstance("SHA-256").digest(ByteArray(0)))
        assertFalse(BootStateGate.accepts(rot(selfSigned, true, ByteArray(0)), listOf(emptyDigest)))
    }

    @Test
    fun theDigestIsLowercaseHexToMatchTheParsedList() {
        val key = ByteArray(32) { 0xAB.toByte() }
        assertEquals("ab".repeat(32), BootStateGate.bootKeyDigest(key))
        assertTrue(BootStateGate.accepts(rot(selfSigned, true, key), listOf("ab".repeat(32))))
        // The policy parser lowercases every entry; an uppercase entry is never stored.
        assertFalse(BootStateGate.accepts(rot(selfSigned, true, key), listOf("AB".repeat(32))))
    }

    // --- refusalReason: policy level ----------------------------------------

    @Test
    fun noPolicyRefusesNothing() {
        for (state in listOf(verified, selfSigned, unverified, failed)) {
            for (locked in listOf(true, false)) {
                assertNull(BootStateGate.refusalReason(EffectivePolicy.None, rot(state, locked)))
            }
        }
    }

    @Test
    fun anAppliedPolicyWithoutBootKeysRefusesNothing() {
        for (state in listOf(verified, selfSigned, unverified, failed)) {
            for (locked in listOf(true, false)) {
                assertNull(BootStateGate.refusalReason(applied(null), rot(state, locked)))
            }
        }
    }

    @Test
    fun anAppliedEmptyListAcceptsOnlyLockedVerified() {
        val policy = applied(emptyList())
        assertNull(BootStateGate.refusalReason(policy, rot(verified, true)))
        assertNotNull(BootStateGate.refusalReason(policy, rot(verified, false)))
        assertNotNull(BootStateGate.refusalReason(policy, rot(selfSigned, true)))
        assertNotNull(BootStateGate.refusalReason(policy, rot(unverified, true)))
        assertNotNull(BootStateGate.refusalReason(policy, rot(failed, true)))
    }

    @Test
    fun anAppliedListAcceptsALockedSelfSignedKeyItNames() {
        val policy = applied(listOf(bootKeyHex))
        assertNull(BootStateGate.refusalReason(policy, rot(selfSigned, true)))
        assertNull(BootStateGate.refusalReason(policy, rot(verified, true)))
        assertNotNull(BootStateGate.refusalReason(applied(listOf(otherKeyHex)), rot(selfSigned, true)))
    }

    @Test
    fun theRefusalReasonNamesTheStateAndNoKeyBytes() {
        val reason = BootStateGate.refusalReason(applied(listOf(otherKeyHex)), rot(selfSigned, true))
        assertEquals(
            "enterprise policy does not accept boot state SELF_SIGNED " +
                "(bootloader locked: true, boot key not in phone_trusted_boot_keys)",
            reason
        )
        val unlocked = BootStateGate.refusalReason(applied(listOf(bootKeyHex)), rot(selfSigned, false))
        assertEquals(
            "enterprise policy does not accept boot state SELF_SIGNED " +
                "(bootloader locked: false, boot key in phone_trusted_boot_keys)",
            unlocked
        )
        assertFalse(unlocked!!.contains(bootKeyHex))
    }

    @Test
    fun anUnreadablePolicyAcceptsOnlyLockedVerified() {
        val policy = EffectivePolicy.Unreadable
        assertNull(BootStateGate.refusalReason(policy, rot(verified, true)))
        assertEquals(
            "enterprise policy unreadable: only a verified boot state is accepted",
            BootStateGate.refusalReason(policy, rot(selfSigned, true))
        )
        assertNotNull(BootStateGate.refusalReason(policy, rot(verified, false)))
        assertNotNull(BootStateGate.refusalReason(policy, rot(unverified, true)))
        assertNotNull(BootStateGate.refusalReason(policy, rot(failed, true)))
    }
}
