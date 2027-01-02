// SPDX-License-Identifier: AGPL-3.0-only
package com.automatethethings.xkey.ui

import com.automatethethings.xkey.lock.AppLockMachine
import com.automatethethings.xkey.settings.EffectiveAppLockSettings
import java.util.concurrent.TimeUnit

/**
 * What the App lock section of Settings shows for the settings in force. Each
 * `...SetByOrganization` mark is true only when the policy imposes that value.
 *
 * @property idleMinutes The idle timeout in force, in minutes.
 * @property idleMax The longest idle timeout the picker offers: the policy's cap, else 60.
 * @property idleSetByOrganization Whether the policy caps the idle timeout.
 * @property screenOffChecked Whether the screen-off lock switch shows on.
 * @property screenOffEnabled Whether the user may change the screen-off lock switch.
 * @property screenOffSetByOrganization Whether the policy forces the screen-off lock on.
 * @property policySealTime The policy's seal time, or null when it sets none.
 * @property sealOnRebootChecked Whether the seal on restart switch shows on.
 * @property sealOnRebootEnabled Whether the user may change the seal on restart switch.
 * @property sealOnRebootSetByOrganization Whether the policy seals at every start.
 * @property requestsAllowedWhileLocked Whether stored-secret reads go through while locked.
 * @property requestsSetByOrganization Whether the policy sets requests while locked, to either value.
 */
internal data class AppLockControls(
    val idleMinutes: Int,
    val idleMax: Int,
    val idleSetByOrganization: Boolean,
    val screenOffChecked: Boolean,
    val screenOffEnabled: Boolean,
    val screenOffSetByOrganization: Boolean,
    val policySealTime: SealTime?,
    val sealOnRebootChecked: Boolean,
    val sealOnRebootEnabled: Boolean,
    val sealOnRebootSetByOrganization: Boolean,
    val requestsAllowedWhileLocked: Boolean,
    val requestsSetByOrganization: Boolean,
) {
    /** Whether the policy sets a seal time. */
    val sealTimeoutSetByOrganization: Boolean
        get() = policySealTime != null
}

/**
 * A seal time as Settings shows it.
 *
 * @property count The number of hours or minutes, at least 1.
 * @property inHours Whether [count] is in hours; else it is in minutes.
 */
internal data class SealTime(val count: Int, val inHours: Boolean) {
    companion object {
        /** [ms] rounded down to minutes, at least 1; whole hours are given in hours. */
        fun of(ms: Long): SealTime {
            val minutes = TimeUnit.MILLISECONDS.toMinutes(ms).coerceIn(1L, Int.MAX_VALUE.toLong()).toInt()
            return if (minutes % 60 == 0) SealTime(minutes / 60, inHours = true) else SealTime(minutes, inHours = false)
        }
    }
}

/** The App lock controls for [settings]. */
internal fun appLockControls(settings: EffectiveAppLockSettings): AppLockControls = AppLockControls(
    idleMinutes = settings.idleTimeoutMinutes,
    idleMax = settings.idleTimeoutCapMinutes ?: AppLockMachine.MAX_IDLE_TIMEOUT_MINUTES,
    idleSetByOrganization = settings.idleTimeoutCapMinutes != null,
    screenOffChecked = settings.lockOnScreenOff,
    screenOffEnabled = !settings.lockOnScreenOffForced,
    screenOffSetByOrganization = settings.lockOnScreenOffForced,
    policySealTime = settings.policySealTimeoutMs?.let(SealTime::of),
    sealOnRebootChecked = settings.sealOnReboot,
    sealOnRebootEnabled = !settings.sealOnRebootForced,
    sealOnRebootSetByOrganization = settings.sealOnRebootForced,
    requestsAllowedWhileLocked = settings.requestsAllowedWhileLocked,
    requestsSetByOrganization = settings.policyRequestsWhileLocked != null,
)
