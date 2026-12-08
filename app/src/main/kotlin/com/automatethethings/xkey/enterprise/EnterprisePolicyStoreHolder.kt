package com.automatethethings.xkey.enterprise

import android.content.Context

/**
 * The app's one [EnterprisePolicyStore]. Every reader and carrier gets the
 * store from here, so all of them see the same policy in force and the same
 * [EnterprisePolicyStore.effectivePolicy] flow.
 */
object EnterprisePolicyStoreHolder {
    private val lock = Any()

    @Volatile
    private var store: EnterprisePolicyStore? = null

    /**
     * The store, built on first use from [context]'s application context.
     *
     * @throws Exception whatever building the store throws (for example when
     *   the Android Keystore is unavailable); the next call tries again.
     */
    fun get(context: Context): EnterprisePolicyStore {
        store?.let { return it }
        synchronized(lock) {
            store?.let { return it }
            return EnterprisePolicyStore(context.applicationContext).also { store = it }
        }
    }
}
