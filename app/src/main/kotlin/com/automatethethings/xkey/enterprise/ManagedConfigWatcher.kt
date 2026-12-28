package com.automatethethings.xkey.enterprise

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.RestrictionsManager
import android.os.Bundle
import android.util.Log
import androidx.core.content.ContextCompat
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlin.coroutines.cancellation.CancellationException

/**
 * Hands the app's managed configuration to [source] at start and each time
 * the EMM changes it. Android sends `ACTION_APPLICATION_RESTRICTIONS_CHANGED`
 * only to receivers registered at runtime; the receiver is not exported, so
 * the system broadcast still reaches it but no other app can send it a fake
 * change. Each read and sync runs on [scope], one at a time.
 *
 * @param restrictions Reads the current managed configuration.
 */
class ManagedConfigWatcher(
    context: Context,
    private val source: ManagedConfigPolicySource,
    private val scope: CoroutineScope,
    private val restrictions: () -> Bundle = defaultRestrictions(context.applicationContext),
) {
    private val appContext = context.applicationContext
    private val mutex = Mutex()
    private var started = false

    private val receiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) {
            if (intent.action == Intent.ACTION_APPLICATION_RESTRICTIONS_CHANGED) refresh()
        }
    }

    /** Listens for changes, then reads the configuration once; a second call is a no-op. */
    @Synchronized
    fun start() {
        if (started) return
        ContextCompat.registerReceiver(
            appContext,
            receiver,
            IntentFilter(Intent.ACTION_APPLICATION_RESTRICTIONS_CHANGED),
            ContextCompat.RECEIVER_NOT_EXPORTED,
        )
        started = true
        refresh()
    }

    /** Stops listening; tests only need this. */
    @Synchronized
    fun stop() {
        if (!started) return
        appContext.unregisterReceiver(receiver)
        started = false
    }

    private fun refresh(): Job = scope.launch {
        mutex.withLock {
            try {
                source.syncRestrictions(restrictions())
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                Log.w(TAG, "Managed policy not handled: ${e.javaClass.simpleName}")
            }
        }
    }

    companion object {
        private const val TAG = "ManagedConfigWatcher"

        /** Reads the app's managed configuration as it is at each call; [EnterprisePolicyStoreHolder] uses it too. */
        internal fun defaultRestrictions(context: Context): () -> Bundle = {
            val manager = context.getSystemService(Context.RESTRICTIONS_SERVICE) as RestrictionsManager?
            manager?.applicationRestrictions ?: Bundle.EMPTY
        }
    }
}
