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

import com.automatethethings.xkey.policy.PhonePolicy
import com.automatethethings.xkey.policy.PolicyPayload
import java.time.Instant
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.flowOf

/** An applied enterprise policy whose phone section is [phone]. */
fun appliedPolicy(phone: PhonePolicy): EffectivePolicy = EffectivePolicy.Applied(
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

/** A policy flow that always reads [policy]. */
fun policyOf(policy: EffectivePolicy): Flow<EffectivePolicy> = flowOf(policy)

/** A gate over [policy] that writes its refusals to the audit log. */
fun gateOver(policy: EffectivePolicy): EnterprisePolicyGate = EnterprisePolicyGate(policyOf(policy))
