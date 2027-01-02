// SPDX-License-Identifier: AGPL-3.0-only
package com.automatethethings.xkey.enterprise

import android.content.Context
import android.util.Log
import com.automatethethings.xkey.policy.PolicyFormatException
import com.automatethethings.xkey.policy.SealTimeout
import com.automatethethings.xkey.settings.AppLockPolicy
import java.io.File
import java.time.Duration
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.emitAll
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.flow.flowOn
import kotlinx.coroutines.flow.map

/**
 * The app lock fields of the security officer policy in force, read from the
 * [EnterprisePolicyStore].
 */
object AppLockPolicySource {
    private const val TAG = "AppLockPolicySource"

    /**
     * The values that apply when the policy in force cannot be read: the
     * shortest idle cap, seal at every boot, the screen-off lock forced on and
     * no requests while locked.
     */
    val STRICTEST: AppLockPolicy = AppLockPolicy(
        maxIdleTimeout = Duration.ofMinutes(1),
        sealTimeout = SealTimeout.OnReboot,
        lockOnScreenOff = true,
        allowRequestsWhileLocked = false,
    )

    /**
     * The app lock fields of [effective]: null when no policy was ever
     * applied, [STRICTEST] when the stored policy cannot be read or its app
     * lock fields do not map.
     */
    fun of(effective: EffectivePolicy): AppLockPolicy? = when (effective) {
        EffectivePolicy.None -> null
        is EffectivePolicy.Applied -> try {
            AppLockPolicy.from(effective.policy.phone)
        } catch (e: PolicyFormatException) {
            Log.w(TAG, "stored policy app lock fields refused: ${e.javaClass.simpleName}")
            STRICTEST
        }
        EffectivePolicy.Unreadable -> STRICTEST
    }

    /**
     * The app lock policy in force, emitted now and on every change. When
     * the store cannot be opened at all, emits null if no policy file exists
     * (no policy was ever applied), else [STRICTEST].
     */
    fun policies(context: Context): Flow<AppLockPolicy?> = policies(context, EnterprisePolicyStoreHolder::get)

    /** [policies] with the store from [storeOf]. */
    internal fun policies(
        context: Context,
        storeOf: (Context) -> EnterprisePolicyStore,
    ): Flow<AppLockPolicy?> {
        val appContext = context.applicationContext
        return flow {
            val store = try {
                storeOf(appContext)
            } catch (e: Exception) {
                Log.w(TAG, "policy store unavailable: ${e.javaClass.simpleName}")
                null
            }
            if (store == null) {
                emit(storeUnavailable(appContext))
            } else {
                emitAll(store.effectivePolicy.map(::of))
            }
        }.distinctUntilChanged().flowOn(Dispatchers.IO)
    }

    /** The policy when the store cannot be built: none without a policy file, else [STRICTEST]. */
    internal fun storeUnavailable(context: Context): AppLockPolicy? =
        if (File(context.filesDir, EnterprisePolicyStore.FILE_NAME).exists()) STRICTEST else null
}
