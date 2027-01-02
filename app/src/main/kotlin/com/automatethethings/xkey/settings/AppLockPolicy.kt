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

import com.automatethethings.xkey.lock.AppLockMachine
import com.automatethethings.xkey.policy.PhonePolicy
import com.automatethethings.xkey.policy.PolicyFormatException
import com.automatethethings.xkey.policy.SealTimeout
import java.time.Duration

/**
 * The four app lock fields of a security officer policy. Each is null when the
 * policy does not set it; a null field leaves the user's setting in force.
 *
 * Three fields only tighten the app lock: [maxIdleTimeout] caps the user's
 * idle timeout, [sealTimeout] seals after idle time and starts the app sealed
 * at every process start, and [lockOnScreenOff] true forces the screen-off
 * lock on. [allowRequestsWhileLocked] true relaxes it: a paired desktop's
 * stored-secret reads, which are refused while the app is locked, go through
 * without a prompt.
 *
 * @property maxIdleTimeout The longest idle timeout the user may set, 1 to 60 minutes.
 * @property sealTimeout Seal after this much idle time, or only at process start;
 *   either value starts the app sealed at every process start.
 * @property lockOnScreenOff True forces the screen-off lock on.
 * @property allowRequestsWhileLocked True lets stored-secret reads through while locked.
 */
data class AppLockPolicy(
    val maxIdleTimeout: Duration? = null,
    val sealTimeout: SealTimeout? = null,
    val lockOnScreenOff: Boolean? = null,
    val allowRequestsWhileLocked: Boolean? = null,
) {
    init {
        maxIdleTimeout?.let { cap ->
            if (cap < MIN_IDLE_CAP || cap > MAX_IDLE_CAP) {
                throw PolicyFormatException("phone_max_idle_timeout must be 1 to 60 minutes")
            }
        }
        val timed = sealTimeout as? SealTimeout.After
        if (timed != null) {
            if (timed.duration <= Duration.ZERO) {
                throw PolicyFormatException("phone_seal_timeout must be longer than zero")
            }
            if (maxIdleTimeout != null && timed.duration < maxIdleTimeout) {
                throw PolicyFormatException("phone_seal_timeout is shorter than phone_max_idle_timeout")
            }
        }
    }

    /** The idle cap in whole minutes (floored, at least 1), or null for no cap. */
    val maxIdleTimeoutMinutes: Int?
        get() = maxIdleTimeout?.let { AppLockMachine.coerceIdleTimeout(it.toMinutes().toInt()) }

    /** True when the policy seals at boot: [SealTimeout.OnReboot], or any timed seal. */
    val sealsOnReboot: Boolean
        get() = sealTimeout != null

    /** The timed seal in milliseconds, or null when the policy sets none. */
    val sealTimeoutMs: Long?
        get() = (sealTimeout as? SealTimeout.After)?.duration?.toMillis()

    companion object {
        private val MIN_IDLE_CAP: Duration = Duration.ofMinutes(AppLockMachine.MIN_IDLE_TIMEOUT_MINUTES.toLong())
        private val MAX_IDLE_CAP: Duration = Duration.ofMinutes(AppLockMachine.MAX_IDLE_TIMEOUT_MINUTES.toLong())

        /**
         * The app lock fields of [phone].
         *
         * @throws PolicyFormatException when the idle cap is outside 1 to 60
         *   minutes or a timed seal is shorter than the idle cap; the whole
         *   policy is then refused.
         */
        fun from(phone: PhonePolicy): AppLockPolicy = AppLockPolicy(
            maxIdleTimeout = phone.phoneMaxIdleTimeout,
            sealTimeout = phone.phoneSealTimeout,
            lockOnScreenOff = phone.phoneLockOnScreenOff,
            allowRequestsWhileLocked = phone.phoneAllowRequestsWhileLocked,
        )
    }
}
