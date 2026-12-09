package com.automatethethings.xkey.enterprise

import android.content.Context
import androidx.annotation.VisibleForTesting

/**
 * The one [EnterprisePolicyStore] of the process.
 *
 * Every carrier gets the store here, never from its own constructor call: two
 * stores on one file would each hold their own lock and their own view of the
 * pin and serial, so one could apply over the other's newer policy.
 */
object EnterprisePolicyStoreHolder {
    @Volatile
    private var store: EnterprisePolicyStore? = null

    private val lock = Any()

    /** The store, built on first use from [context]'s application context. */
    fun get(context: Context): EnterprisePolicyStore {
        store?.let { return it }
        return synchronized(lock) {
            store ?: EnterprisePolicyStore(context.applicationContext).also { store = it }
        }
    }

    /** Drops the held store so the next [get] builds a new one; the file is left as it is. */
    @VisibleForTesting
    internal fun resetForTest() {
        synchronized(lock) { store = null }
    }
}
