/*
 * Copyright (c) 2026 Jeremy Hahn
 * Copyright (c) 2026 Automate The Things, LLC
 *
 * This file is part of xkey-android.
 *
 * xkey-android is dual-licensed:
 *
 * 1. GNU Affero General Public License v3.0 (AGPL-3.0)
 *    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
 *
 * 2. Commercial License
 *    Contact licensing@automatethethings.com for commercial licensing options.
 */

package com.automatethethings.xkey.enterprise

import com.automatethethings.xkey.protocol.RequestHandler
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.flowOf

/**
 * The policy a test runs under when it never sets one: no enterprise policy
 * installed. Production code reads the policy store, and a store that cannot
 * be built (as under a mock context, with no Keystore) reads as
 * [EffectivePolicy.Unreadable] and fails closed, which a test about something
 * else must not inherit.
 */
fun noEnterprisePolicy(): Flow<EffectivePolicy> = flowOf(EffectivePolicy.None)

/** [this] handler with no enterprise policy installed; see [noEnterprisePolicy]. */
internal fun RequestHandler.withNoEnterprisePolicy(): RequestHandler =
    apply { enterprisePolicy = noEnterprisePolicy() }
