// SPDX-License-Identifier: AGPL-3.0-only
package com.automatethethings.xkey.ui

import com.automatethethings.xkey.lock.AppLockMachine
import com.automatethethings.xkey.policy.SealTimeout
import com.automatethethings.xkey.settings.AppLockPolicy
import com.automatethethings.xkey.settings.AppLockSettingsData
import java.time.Duration
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class AppLockSettingsPolicyUiTest {
    /** The names of the fields [controls] marks as set by the organization. */
    private fun marks(controls: AppLockControls): Set<String> = buildSet {
        if (controls.idleSetByOrganization) add("idle")
        if (controls.screenOffSetByOrganization) add("screenOff")
        if (controls.sealTimeoutSetByOrganization) add("sealTimeout")
        if (controls.sealOnRebootSetByOrganization) add("sealOnReboot")
        if (controls.requestsSetByOrganization) add("requests")
    }

    private fun controls(policy: AppLockPolicy?, user: AppLockSettingsData = AppLockSettingsData()) =
        appLockControls(user.effective(policy))

    @Test
    fun sliderMaxIsCap() {
        val cap = AppLockPolicy(maxIdleTimeout = Duration.ofMinutes(5))
        val longer = controls(cap, AppLockSettingsData(idleTimeoutMinutes = 30))
        assertEquals(5, longer.idleMax)
        assertEquals(5, longer.idleMinutes)
        assertEquals(setOf("idle"), marks(longer))

        val shorter = controls(cap, AppLockSettingsData(idleTimeoutMinutes = 3))
        assertEquals(5, shorter.idleMax)
        assertEquals(3, shorter.idleMinutes)
    }

    @Test
    fun screenOffSwitchDisabledWhenForced() {
        val controls = controls(AppLockPolicy(lockOnScreenOff = true), AppLockSettingsData(lockOnScreenOff = false))
        assertTrue(controls.screenOffChecked)
        assertFalse(controls.screenOffEnabled)
        assertEquals(setOf("screenOff"), marks(controls))
        assertEquals(AppLockMachine.MAX_IDLE_TIMEOUT_MINUTES, controls.idleMax)
    }

    @Test
    fun timedSealMarksTheSealTimeAndTheRestart() {
        val controls = controls(AppLockPolicy(sealTimeout = SealTimeout.After(Duration.ofMinutes(90))))
        assertEquals(setOf("sealTimeout", "sealOnReboot"), marks(controls))
        assertEquals(SealTime(90, inHours = false), controls.policySealTime)
        assertTrue(controls.sealOnRebootChecked)
        assertFalse(controls.sealOnRebootEnabled)
    }

    @Test
    fun sealOnRebootPolicyMarksTheRestartOnly() {
        val controls = controls(AppLockPolicy(sealTimeout = SealTimeout.OnReboot))
        assertEquals(setOf("sealOnReboot"), marks(controls))
        assertNull(controls.policySealTime)
        assertTrue(controls.sealOnRebootChecked)
        assertFalse(controls.sealOnRebootEnabled)
    }

    @Test
    fun requestsWhileLockedMarkedWhenTheFieldIsSet() {
        val allowed = controls(AppLockPolicy(allowRequestsWhileLocked = true))
        assertEquals(setOf("requests"), marks(allowed))
        assertTrue(allowed.requestsAllowedWhileLocked)

        val refused = controls(AppLockPolicy(allowRequestsWhileLocked = false))
        assertEquals(setOf("requests"), marks(refused))
        assertFalse(refused.requestsAllowedWhileLocked)
    }

    @Test
    fun noPolicyKeepsControlsFree() {
        val controls = controls(null, AppLockSettingsData(idleTimeoutMinutes = 30, lockOnScreenOff = false))
        assertEquals(AppLockMachine.MAX_IDLE_TIMEOUT_MINUTES, controls.idleMax)
        assertEquals(30, controls.idleMinutes)
        assertFalse(controls.screenOffChecked)
        assertTrue(controls.screenOffEnabled)
        assertFalse(controls.sealOnRebootChecked)
        assertTrue(controls.sealOnRebootEnabled)
        assertNull(controls.policySealTime)
        assertEquals(emptySet<String>(), marks(controls))
    }

    @Test
    fun theUsersOwnSealSettingsGetNoMark() {
        val controls = controls(AppLockPolicy(), AppLockSettingsData(sealTimeoutHours = 2, sealOnReboot = true))
        assertTrue(controls.sealOnRebootChecked)
        assertTrue(controls.sealOnRebootEnabled)
        assertNull(controls.policySealTime)
        assertEquals(emptySet<String>(), marks(controls))
    }

    @Test
    fun policyWithoutCapOrForceShowsNoLine() {
        val policy = AppLockPolicy(lockOnScreenOff = false, allowRequestsWhileLocked = true)
        val controls = controls(policy)
        assertTrue(controls.screenOffEnabled)
        assertFalse(controls.idleSetByOrganization)
        assertFalse(controls.screenOffSetByOrganization)
        assertFalse(controls.sealTimeoutSetByOrganization)
        assertFalse(controls.sealOnRebootSetByOrganization)
        assertTrue(controls.requestsSetByOrganization)
    }

    @Test
    fun sealTimeInWholeHoursElseMinutes() {
        fun shown(duration: Duration) = SealTime.of(duration.toMillis())
        assertEquals(SealTime(1, inHours = true), shown(Duration.ofHours(1)))
        assertEquals(SealTime(48, inHours = true), shown(Duration.ofHours(48)))
        assertEquals(SealTime(45, inHours = false), shown(Duration.ofMinutes(45)))
        assertEquals("rounded down", SealTime(61, inHours = false), shown(Duration.ofSeconds(61 * 60 + 59)))
        assertEquals("rounded down to a whole hour", SealTime(1, inHours = true), shown(Duration.ofSeconds(3659)))
        assertEquals("at least 1", SealTime(1, inHours = false), shown(Duration.ofSeconds(30)))
    }
}
