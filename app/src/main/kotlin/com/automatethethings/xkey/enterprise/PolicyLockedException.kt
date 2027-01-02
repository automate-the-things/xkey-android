// SPDX-License-Identifier: AGPL-3.0-only
package com.automatethethings.xkey.enterprise

/**
 * A setting write refused because the enterprise policy in force forbids the
 * value asked for. Nothing was stored; the refusal is already in the audit
 * log as `POLICY_DENIED`.
 *
 * @property policyField The policy field that forbids the value, for example
 *   `phone_allow_native_usb`.
 * @param reason Why the write was refused, as recorded in the audit entry.
 */
class PolicyLockedException(
    val policyField: String,
    reason: String,
) : IllegalStateException(reason)
