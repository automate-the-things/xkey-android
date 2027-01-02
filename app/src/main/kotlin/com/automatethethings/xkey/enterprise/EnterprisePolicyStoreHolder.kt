// SPDX-License-Identifier: AGPL-3.0-only
package com.automatethethings.xkey.enterprise

import android.content.Context
import androidx.annotation.VisibleForTesting

/**
 * The one [EnterprisePolicyStore] of the process.
 *
 * Every carrier gets the store here, never from its own constructor call: two
 * stores on one file would each hold their own lock and their own view of the
 * pin and serial, so one could apply over the other's newer policy. Every
 * reader gets it here too, so all of them see the same policy in force and
 * the same [EnterprisePolicyStore.effectivePolicy] flow.
 */
object EnterprisePolicyStoreHolder {
    @Volatile
    private var store: EnterprisePolicyStore? = null

    private val lock = Any()

    /**
     * The store, built on first use from [context]'s application context.
     *
     * A store whose last read failed (for example because the Android Keystore
     * did not answer) is [EffectivePolicy.Unreadable]; a call reads it again
     * until a read succeeds, at most once in five seconds
     * ([EnterprisePolicyStore.readAgainIfUnreadable]). It stays the same
     * store, so whoever already collects its policy sees the result. Once the
     * store is built, no call waits for a read that another thread makes.
     *
     * @throws Exception whatever building the store throws; the next call
     *   tries again.
     */
    fun get(context: Context): EnterprisePolicyStore {
        store?.let {
            it.readAgainIfUnreadable()
            return it
        }
        return synchronized(lock) {
            store ?: EnterprisePolicyStore(context.applicationContext).also { store = it }
        }
    }

    /**
     * Makes [store] the one [get] returns, until [resetForTest]. Whoever
     * already took the former store keeps it.
     */
    @VisibleForTesting
    internal fun installForTest(store: EnterprisePolicyStore) {
        synchronized(lock) { this.store = store }
    }

    /** Drops the held store so the next [get] builds a new one; the file is left as it is. */
    @VisibleForTesting
    internal fun resetForTest() {
        synchronized(lock) { store = null }
    }
}
