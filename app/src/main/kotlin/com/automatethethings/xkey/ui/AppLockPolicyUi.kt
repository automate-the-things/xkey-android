package com.automatethethings.xkey.ui

import com.automatethethings.xkey.lock.AppLockMachine
import com.automatethethings.xkey.settings.EffectiveAppLockSettings

/**
 * What the App lock section of Settings shows for the settings in force.
 *
 * @property idleMinutes The idle timeout in force, in minutes.
 * @property idleMax The longest idle timeout the picker offers: the policy's cap, else 60.
 * @property screenOffChecked Whether the screen-off lock switch shows on.
 * @property screenOffEnabled Whether the user may change the screen-off lock switch.
 * @property setByOrganization Whether to show that the organization sets some of these values.
 */
internal data class AppLockControls(
    val idleMinutes: Int,
    val idleMax: Int,
    val screenOffChecked: Boolean,
    val screenOffEnabled: Boolean,
    val setByOrganization: Boolean,
)

/** The App lock controls for [settings]. */
internal fun appLockControls(settings: EffectiveAppLockSettings): AppLockControls = AppLockControls(
    idleMinutes = settings.idleTimeoutMinutes,
    idleMax = settings.idleTimeoutCapMinutes ?: AppLockMachine.MAX_IDLE_TIMEOUT_MINUTES,
    screenOffChecked = settings.lockOnScreenOff,
    screenOffEnabled = !settings.lockOnScreenOffForced,
    setByOrganization = settings.idleTimeoutCapMinutes != null || settings.lockOnScreenOffForced,
)
