package com.automatethethings.xkey.enterprise

import android.content.Context
import android.os.Bundle
import android.util.Log
import com.automatethethings.xkey.util.sha256
import kotlin.coroutines.cancellation.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/** The security officer key a managed configuration names, as [ManagedKeyName.read] finds it. */
sealed interface NamedKey {
    /** Neither `so_key_pin` nor `so_key` is set. */
    data object None : NamedKey

    /** The SHA-256 of the named key's SubjectPublicKeyInfo, 32 bytes. */
    class Key(keyId: ByteArray) : NamedKey {
        val keyId: ByteArray = keyId.copyOf()

        override fun equals(other: Any?): Boolean = other is Key && keyId.contentEquals(other.keyId)

        override fun hashCode(): Int = keyId.contentHashCode()
    }

    /** A value is set, but it names no key that can be accepted: every first policy is refused with [reason]. */
    data class Unusable(val reason: RefusalReason) : NamedKey
}

/**
 * The security officer key that the app's managed configuration names. It
 * decides which key the store may pin first, whoever brings it, and counts
 * whether or not the configuration also holds a policy.
 *
 * @param restrictions Reads the current managed configuration; called for
 *   each [read], so a value set after the start of the app counts.
 */
class ManagedKeyName(private val restrictions: () -> Bundle) {
    /** The name in the managed configuration of the app [context] belongs to. */
    constructor(context: Context) : this(ManagedConfigWatcher.restrictionsOf(context.applicationContext))

    /**
     * Reads the managed configuration now, off the caller's thread. One that
     * cannot be read is [NamedKey.Unusable] with
     * [RefusalReason.STORE_UNREADABLE], never [NamedKey.None]: it may name a
     * key. The reason is one that may pass later, so a managed policy refused
     * for it is tried again.
     */
    suspend fun read(): NamedKey = withContext(Dispatchers.IO) {
        try {
            nameIn(restrictions())
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            Log.w(TAG, "Managed configuration not read: ${e.javaClass.simpleName}")
            NamedKey.Unusable(RefusalReason.STORE_UNREADABLE)
        }
    }

    companion object {
        private const val TAG = "ManagedKeyName"

        /**
         * The key [bundle] names: `so_key_pin`, or without it the SHA-256 of
         * `so_key`. Two values that name different keys are
         * [RefusalReason.PIN_MISMATCH], a malformed value has the reason
         * [ManagedKeyValues.from] gives it.
         */
        fun nameIn(bundle: Bundle): NamedKey {
            val values = when (val read = ManagedKeyValues.from(bundle)) {
                is ManagedKeyValues.Malformed -> return NamedKey.Unusable(read.reason)
                is ManagedKeyValues.Read -> read
            }
            val keyId = values.key?.let(::sha256)
            return when {
                values.pin == null -> keyId?.let { NamedKey.Key(it) } ?: NamedKey.None
                keyId != null && !keyId.contentEquals(values.pin) -> NamedKey.Unusable(RefusalReason.PIN_MISMATCH)
                else -> NamedKey.Key(values.pin)
            }
        }
    }
}

/**
 * The one reading of `so_key_pin` and `so_key`, for the policy the managed
 * configuration delivers and for the key it names.
 */
internal sealed interface ManagedKeyValues {
    /** The raw [pin] and the [key]'s DER; null for a value that is absent or blank. */
    class Read(val pin: ByteArray?, val key: ByteArray?) : ManagedKeyValues

    /** A value is set but unreadable. */
    class Malformed(val reason: RefusalReason) : ManagedKeyValues

    companion object {
        /**
         * Reads both values of [bundle]. A `so_key_pin` that is not 64 hex
         * digits is [RefusalReason.PIN_MISMATCH], a `so_key` that is not
         * base64 [RefusalReason.BAD_FORMAT].
         */
        fun from(bundle: Bundle): ManagedKeyValues {
            val pin = bundle.getString(ManagedConfigPolicySource.KEY_PIN)?.takeUnless(String::isBlank)?.let {
                SoKeyPin.parse(it) ?: return Malformed(RefusalReason.PIN_MISMATCH)
            }
            val key = bundle.getString(ManagedConfigPolicySource.KEY_KEY)?.takeUnless(String::isBlank)?.let {
                SoKeyPin.parseKey(it) ?: return Malformed(RefusalReason.BAD_FORMAT)
            }
            return Read(pin, key)
        }
    }
}
