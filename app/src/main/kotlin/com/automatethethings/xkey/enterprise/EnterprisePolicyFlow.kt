// SPDX-License-Identifier: AGPL-3.0-only
package com.automatethethings.xkey.enterprise

import android.content.Context
import android.util.Log
import com.automatethethings.xkey.audit.AuditLogger
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.emitAll
import kotlinx.coroutines.flow.flow

private const val TAG = "EnterprisePolicyFlow"

/**
 * The process's enterprise policy, taken from [EnterprisePolicyStoreHolder]
 * when first collected. A store that cannot be built or read (no Keystore)
 * reads as [EffectivePolicy.Unreadable], so every setting the policy can lock
 * fails closed; the next collection reads it again.
 */
internal fun enterprisePolicyFlow(context: Context): Flow<EffectivePolicy> = flow {
    val store = try {
        EnterprisePolicyStoreHolder.get(context)
    } catch (e: Exception) {
        Log.e(TAG, "Enterprise policy store unavailable; locked settings fail closed", e)
        null
    }
    if (store == null) emit(EffectivePolicy.Unreadable) else emitAll(store.effectivePolicy)
}

/**
 * Refuses a setting write the enterprise policy forbids: records the denial
 * as [operation] (the setting's audit name) with [reason], then throws
 * [PolicyLockedException] naming [field]. The caller stores nothing.
 */
internal fun refusePolicyWrite(field: String, reason: String, operation: String): Nothing {
    AuditLogger.logPolicyDenied(reason = reason, operation = operation)
    throw PolicyLockedException(field, reason)
}
