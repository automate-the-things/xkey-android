package com.automatethethings.xkey.enterprise

import android.content.Context
import android.content.SharedPreferences
import android.os.Bundle
import androidx.core.content.edit
import com.automatethethings.xkey.policy.PolicyFormatException
import com.automatethethings.xkey.policy.PolicyPayload
import com.automatethethings.xkey.policy.PolicySignatureClass
import java.io.ByteArrayOutputStream
import java.io.DataOutputStream
import java.security.MessageDigest
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

/** What a managed configuration holds for the policy store. */
sealed interface ManagedConfigResult {
    /** No `so_policy` is set: nothing to deliver. */
    data object None : ManagedConfigResult

    /** `so_key_pin` or `so_key` is set but unreadable: the delivery is refused with [reason]. */
    data class Malformed(val reason: RefusalReason) : ManagedConfigResult

    /** A policy to hand to the store. */
    data class Deliver(val delivery: PolicyDelivery) : ManagedConfigResult
}

/**
 * Delivers the policy an EMM sets in the app's managed configuration: the
 * signed policy file `so_policy`, the optional SO key pin `so_key_pin` (64
 * hex digits) and the optional SO key `so_key` (its SPKI DER in standard
 * base64), which a first import needs. Every delivery goes through [intake].
 * The optional `so_signature_class` is no part of the delivery: the store reads
 * it itself, for the files of every carrier.
 *
 * The SHA-256 of the last handled values is kept in [prefs], so the same
 * values are handed over once, not at every start: a managed policy that a
 * newer one from another carrier replaced is then not refused and audited
 * again each time. `so_signature_class` counts among these values, so a
 * policy it refused is tried again when it changes. A refusal the same values may pass later
 * ([RefusalReason.mayPassLater]: outside the policy's time window, or a store
 * fault) is not remembered, so they are tried again at the next sync. A policy
 * outside its time window thus costs one refusal entry in the audit log per
 * sync; a sync runs only at process start and when the managed configuration
 * changes, and the log is capped. A removed `so_policy` delivers nothing and
 * clears nothing: a policy is removed only by wiping the app.
 */
class ManagedConfigPolicySource(
    private val intake: PolicyIntake,
    private val prefs: SharedPreferences,
) {
    private val mutex = Mutex()

    /**
     * Hands [bundle]'s policy to the intake unless the same values were
     * handled before; returns the result, or null when nothing was handed.
     */
    suspend fun syncRestrictions(bundle: Bundle): ApplyResult? = mutex.withLock {
        val policy = bundle.getString(KEY_POLICY)
        if (policy.isNullOrBlank()) return@withLock null
        val digest = digestOf(bundle)
        if (digest == prefs.getString(PREF_LAST_HANDLED, null)) return@withLock null
        val result = when (val found = deliveryFrom(bundle)) {
            ManagedConfigResult.None -> return@withLock null
            is ManagedConfigResult.Malformed -> intake.refuseMalformed(KIND, found.reason)
            is ManagedConfigResult.Deliver -> intake.submitPolicy(KIND, found.delivery)
        }
        if (!(result is ApplyResult.Refused && result.reason.mayPassLater)) {
            prefs.edit(commit = true) {
                putString(PREF_LAST_HANDLED, digest)
                remove(PREF_LAST_HANDLED_OLD)
            }
        }
        result
    }

    companion object {
        /** The managed configuration keys, as `res/xml/app_restrictions.xml` declares them. */
        const val KEY_POLICY = "so_policy"
        const val KEY_PIN = "so_key_pin"
        const val KEY_KEY = "so_key"
        const val KEY_SIGNATURE_CLASS = "so_signature_class"

        /** The app-private preferences that remember the last handled values. */
        const val PREFS_NAME = "enterprise_managed_config"
        const val PREF_LAST_HANDLED = "last_handled_sha256_v2"

        /**
         * The name an older version used. It also remembered refusals for the
         * policy's time window, so its value is never read, only removed.
         */
        private const val PREF_LAST_HANDLED_OLD = "last_handled_sha256"

        private val KIND = PolicySourceKind.MANAGED_CONFIGURATION

        /** The preferences [ManagedConfigPolicySource] keeps in [context]. */
        fun prefs(context: Context): SharedPreferences =
            context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

        /**
         * Reads [bundle]: [ManagedConfigResult.None] when `so_policy` is
         * absent or blank; [ManagedConfigResult.Malformed] for a `so_key_pin`
         * that is not 64 hex digits ([RefusalReason.PIN_MISMATCH]) or a
         * `so_key` that is not base64 ([RefusalReason.BAD_FORMAT]); else the
         * policy's UTF-8 bytes with the pin and key. A blank pin or key counts
         * as not set.
         */
        fun deliveryFrom(bundle: Bundle): ManagedConfigResult {
            val policy = bundle.getString(KEY_POLICY)
            if (policy.isNullOrBlank()) return ManagedConfigResult.None
            val pinText = bundle.getString(KEY_PIN)
            val pin = if (pinText.isNullOrBlank()) {
                null
            } else {
                SoKeyPin.parse(pinText) ?: return ManagedConfigResult.Malformed(RefusalReason.PIN_MISMATCH)
            }
            val keyText = bundle.getString(KEY_KEY)
            val key = if (keyText.isNullOrBlank()) {
                null
            } else {
                SoKeyPin.parseKey(keyText) ?: return ManagedConfigResult.Malformed(RefusalReason.BAD_FORMAT)
            }
            return ManagedConfigResult.Deliver(PolicyDelivery(policy.toByteArray(Charsets.UTF_8), pin, key))
        }

        /**
         * The signature class [bundle] requires of every policy file, or null
         * when `so_signature_class` is absent or blank.
         *
         * @throws PolicyFormatException for any value but `hybrid`.
         */
        fun requiredSignatureClass(bundle: Bundle): PolicySignatureClass? =
            signatureClassText(bundle)?.let { PolicyPayload.requiredClassOf(it, KEY_SIGNATURE_CLASS) }

        /**
         * The text of `so_signature_class`, or null when it is not set. A value
         * that is no string reads as an empty text, which names no class, so it
         * does not pass for a value that is not set.
         */
        private fun signatureClassText(bundle: Bundle): String? {
            if (!bundle.containsKey(KEY_SIGNATURE_CLASS)) return null
            val text = bundle.getString(KEY_SIGNATURE_CLASS) ?: return ""
            return text.takeIf { it.isNotBlank() }
        }

        /**
         * The hex SHA-256 of [bundle]'s values, each written as present, length
         * and UTF-8 bytes. The signature class is written only when it is set:
         * without it the digest is the one an older version remembered.
         */
        private fun digestOf(bundle: Bundle): String {
            val values = listOf(KEY_POLICY, KEY_PIN, KEY_KEY).map(bundle::getString) +
                listOfNotNull(signatureClassText(bundle))
            val bytes = ByteArrayOutputStream()
            DataOutputStream(bytes).use { out ->
                for (value in values) {
                    if (value == null) {
                        out.writeByte(0)
                    } else {
                        val utf8 = value.toByteArray(Charsets.UTF_8)
                        out.writeByte(1)
                        out.writeInt(utf8.size)
                        out.write(utf8)
                    }
                }
            }
            return MessageDigest.getInstance("SHA-256").digest(bytes.toByteArray())
                .joinToString("") { "%02x".format(it) }
        }
    }
}
