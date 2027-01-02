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
package com.automatethethings.xkey.settings

import com.automatethethings.xkey.policy.CanonicalJson
import com.automatethethings.xkey.policy.JsonObject
import com.automatethethings.xkey.policy.PhonePolicy
import com.automatethethings.xkey.policy.PolicyFormatException
import com.automatethethings.xkey.policy.PolicyPayload
import com.automatethethings.xkey.policy.SealTimeout
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.time.Duration

/**
 * [AppLockPolicy.from]: the four app lock fields of a parsed policy, and the
 * range checks that refuse the whole policy.
 */
class AppLockPolicyTest {

    @Test
    fun absentFieldsAreNull() {
        val policy = AppLockPolicy.from(PhonePolicy())

        assertEquals(AppLockPolicy(), policy)
        assertNull(policy.maxIdleTimeout)
        assertNull(policy.sealTimeout)
        assertNull(policy.lockOnScreenOff)
        assertNull(policy.allowRequestsWhileLocked)
        assertNull(policy.maxIdleTimeoutMinutes)
        assertNull(policy.sealTimeoutMs)
        assertFalse(policy.sealsOnReboot)
    }

    @Test
    fun idleCapOutOfRangeIsMalformed() {
        for (cap in listOf(Duration.ZERO, Duration.ofSeconds(59), Duration.ofMinutes(61))) {
            assertThrows("$cap", PolicyFormatException::class.java) {
                AppLockPolicy.from(PhonePolicy(phoneMaxIdleTimeout = cap))
            }
        }
        assertEquals(1, AppLockPolicy.from(PhonePolicy(phoneMaxIdleTimeout = Duration.ofMinutes(1))).maxIdleTimeoutMinutes)
        assertEquals(60, AppLockPolicy.from(PhonePolicy(phoneMaxIdleTimeout = Duration.ofMinutes(60))).maxIdleTimeoutMinutes)
    }

    @Test
    fun idleCapFloorsToWholeMinutes() {
        val policy = AppLockPolicy.from(PhonePolicy(phoneMaxIdleTimeout = Duration.ofSeconds(150)))

        assertEquals(2, policy.maxIdleTimeoutMinutes)
    }

    @Test
    fun sealTimeoutBelowIdleCapIsMalformed() {
        assertThrows(PolicyFormatException::class.java) {
            AppLockPolicy.from(
                PhonePolicy(
                    phoneMaxIdleTimeout = Duration.ofMinutes(10),
                    phoneSealTimeout = SealTimeout.After(Duration.ofMinutes(9)),
                )
            )
        }
        val equal = AppLockPolicy.from(
            PhonePolicy(
                phoneMaxIdleTimeout = Duration.ofMinutes(10),
                phoneSealTimeout = SealTimeout.After(Duration.ofMinutes(10)),
            )
        )
        assertEquals(600_000L, equal.sealTimeoutMs)
    }

    @Test
    fun onRebootAcceptedWithAnyCap() {
        for (minutes in listOf(1L, 30L, 60L)) {
            val policy = AppLockPolicy.from(
                PhonePolicy(phoneMaxIdleTimeout = Duration.ofMinutes(minutes), phoneSealTimeout = SealTimeout.OnReboot)
            )
            assertEquals(SealTimeout.OnReboot, policy.sealTimeout)
            assertTrue(policy.sealsOnReboot)
            assertNull(policy.sealTimeoutMs)
        }
    }

    @Test
    fun fromPhonePolicyCopiesFields() {
        val policy = AppLockPolicy.from(
            PhonePolicy(
                phoneMaxIdleTimeout = Duration.ofMinutes(5),
                phoneSealTimeout = SealTimeout.After(Duration.ofHours(2)),
                phoneLockOnScreenOff = true,
                phoneAllowRequestsWhileLocked = false,
                phoneAllowBle = false,
            )
        )

        assertEquals(
            AppLockPolicy(
                maxIdleTimeout = Duration.ofMinutes(5),
                sealTimeout = SealTimeout.After(Duration.ofHours(2)),
                lockOnScreenOff = true,
                allowRequestsWhileLocked = false,
            ),
            policy
        )
        assertTrue("a timed seal also seals at boot", policy.sealsOnReboot)
    }

    @Test
    fun goldenFixture() {
        val payload = PolicyPayload.from(CanonicalJson.parse(goldenPolicy()) as JsonObject)

        val policy = AppLockPolicy.from(payload.phone)

        assertEquals(
            AppLockPolicy(
                maxIdleTimeout = Duration.ofMinutes(5),
                sealTimeout = SealTimeout.After(Duration.ofMinutes(90)),
                lockOnScreenOff = true,
                allowRequestsWhileLocked = false,
            ),
            policy
        )
        assertTrue("a timed seal also seals at boot", policy.sealsOnReboot)
    }

    /** The shared golden policy fixture, `enterprise-policy/golden-policy.json`. */
    private fun goldenPolicy(): ByteArray =
        javaClass.classLoader!!.getResourceAsStream("enterprise-policy/golden-policy.json")!!.use { it.readBytes() }
}
