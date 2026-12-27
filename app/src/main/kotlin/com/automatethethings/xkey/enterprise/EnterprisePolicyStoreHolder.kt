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
     * @throws Exception whatever building the store throws (for example when
     *   the Android Keystore is unavailable); the next call tries again.
     */
    fun get(context: Context): EnterprisePolicyStore {
        store?.let { return it }
        return synchronized(lock) {
            store ?: build(context.applicationContext).also { store = it }
        }
    }

    /** The store reads the managed configuration anew for each file, so a changed requirement counts at once. */
    private fun build(context: Context): EnterprisePolicyStore {
        val restrictions = ManagedConfigWatcher.defaultRestrictions(context)
        return EnterprisePolicyStore(
            context,
            managedSignatureClass = { ManagedConfigPolicySource.requiredSignatureClass(restrictions()) },
        )
    }

    /** Drops the held store so the next [get] builds a new one; the file is left as it is. */
    @VisibleForTesting
    internal fun resetForTest() {
        synchronized(lock) { store = null }
    }
}
