package com.automatethethings.xkey.ui

import com.automatethethings.xkey.lock.AppLockMachine
import com.automatethethings.xkey.settings.AppLockPolicy
import com.automatethethings.xkey.settings.AppLockSettingsData
import java.time.Duration
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class AppLockSettingsPolicyUiTest {
    @Test
    fun sliderMaxIsCap() {
        val cap = AppLockPolicy(maxIdleTimeout = Duration.ofMinutes(5))
        val longer = appLockControls(AppLockSettingsData(idleTimeoutMinutes = 30).effective(cap))
        assertEquals(5, longer.idleMax)
        assertEquals(5, longer.idleMinutes)
        assertTrue(longer.setByOrganization)

        val shorter = appLockControls(AppLockSettingsData(idleTimeoutMinutes = 3).effective(cap))
        assertEquals(5, shorter.idleMax)
        assertEquals(3, shorter.idleMinutes)
    }

    @Test
    fun screenOffSwitchDisabledWhenForced() {
        val forced = AppLockPolicy(lockOnScreenOff = true)
        val controls = appLockControls(AppLockSettingsData(lockOnScreenOff = false).effective(forced))
        assertTrue(controls.screenOffChecked)
        assertFalse(controls.screenOffEnabled)
        assertTrue(controls.setByOrganization)
        assertEquals(AppLockMachine.MAX_IDLE_TIMEOUT_MINUTES, controls.idleMax)
    }

    @Test
    fun noPolicyKeepsControlsFree() {
        val controls = appLockControls(AppLockSettingsData(idleTimeoutMinutes = 30, lockOnScreenOff = false).effective(null))
        assertEquals(AppLockMachine.MAX_IDLE_TIMEOUT_MINUTES, controls.idleMax)
        assertEquals(30, controls.idleMinutes)
        assertFalse(controls.screenOffChecked)
        assertTrue(controls.screenOffEnabled)
        assertFalse(controls.setByOrganization)
    }

    @Test
    fun policyWithoutCapOrForceShowsNoLine() {
        val policy = AppLockPolicy(lockOnScreenOff = false, allowRequestsWhileLocked = true)
        val controls = appLockControls(AppLockSettingsData().effective(policy))
        assertTrue(controls.screenOffEnabled)
        assertFalse(controls.setByOrganization)
    }
}
