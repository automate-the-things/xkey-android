package com.automatethethings.xkey.enterprise

import android.content.Context
import androidx.annotation.VisibleForTesting

/**
 * The process's one [EnterprisePolicyStore]. Every carrier and reader takes
 * the store from here, so two stores never hold the same sealed record.
 */
object EnterprisePolicyStoreHolder {
    private val lock = Any()

    @Volatile
    private var store: EnterprisePolicyStore? = null

    /**
     * The store, built once from [context]'s application context on first
     * use. A build that throws (no Keystore) is not kept, so a later call
     * tries again.
     */
    fun get(context: Context): EnterprisePolicyStore {
        store?.let { return it }
        synchronized(lock) {
            store?.let { return it }
            return EnterprisePolicyStore(context.applicationContext).also { store = it }
        }
    }

    /** Forgets the store, so the next [get] builds a new one; tests only. */
    @VisibleForTesting
    internal fun resetForTest() {
        synchronized(lock) { store = null }
    }
}
