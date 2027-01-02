// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Copyright (c) 2026 Jeremy Hahn
 * Copyright (c) 2026 Automate The Things, LLC
 *
 * This file is part of xkey-android.
 *
 * xkey-android is dual-licensed:
 *
 * 1. GNU Affero General Public License, version 3 only (AGPL-3.0-only)
 *    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
 *
 * 2. Commercial License
 *    Contact licensing@automatethethings.com for commercial licensing options.
 */

package com.automatethethings.xkey.enterprise

import com.automatethethings.xkey.crypto.KeySecurityLevel
import com.automatethethings.xkey.policy.PhonePolicy
import java.security.cert.X509Certificate
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.withContext

/**
 * The one choke point for the enterprise policy's key locks: key creation
 * (`phone_allowed_key_algorithms`, `phone_require_strongbox`), sharing
 * (`phone_allowed_sharing_policies`), private key export
 * (`phone_allow_key_export`), store sync (`phone_allow_store_sync`) and
 * desktop backup (`phone_allow_desktop_backup`).
 *
 * Each check reads the policy in force from [policy] and returns when it
 * allows the operation, or throws [PolicyLockedException] naming the field
 * that forbids it. Callers check before any key material is made, stored or
 * released, so a refusal leaves nothing behind.
 *
 * With [auditRefusals] (the default, for settings screens and stores) a
 * refusal writes one `POLICY_DENIED` row through [refusePolicyWrite]. The
 * protocol handler passes false: its dispatch writes the one row for every
 * `OPERATION_DENIED` answer, with the requesting peer, so a refusal there is
 * never recorded twice.
 *
 * A null field locks nothing, with one exception: a policy in which
 * `phone_allow_unprompted_read` is absent does not allow a read of the phone's
 * own vault without a prompt ([allowsUnpromptedRead]). An
 * [EffectivePolicy.Unreadable] store fails closed: no key is created, nothing
 * is exported, synced or backed up, that read is not allowed, and only the
 * private sharing policy may be set.
 *
 * [requiresApprovedAlgorithms] refuses nothing itself: it answers how a PIN or
 * a vault passphrase is derived (`phone_require_approved_algorithms`). An
 * unreadable store asks for the approved algorithm.
 *
 * [vaultFactorRule] refuses nothing itself: it answers which factors may open
 * a desktop's vault. For an unreadable store that is the strict rule with no
 * roots.
 *
 * [allowedPcrBanks] refuses nothing itself: it answers which PCR banks a
 * desktop's quote may use (`allowed_pcr_banks`). For an unreadable store that
 * is none.
 */
class EnterprisePolicyGate(
    private val policy: Flow<EffectivePolicy>,
    private val auditRefusals: Boolean = true,
) {

    /** Why an operation is refused: the [field] that forbids it, the [reason] and the audit [operation]. */
    data class Refusal(val field: String, val reason: String, val operation: String)

    /**
     * Which factors may open a desktop's vault: every kind, or with
     * [keyWithPin] only a key that is used with its PIN, as a maker under one
     * of the [roots] states.
     */
    data class VaultFactorPolicy(val keyWithPin: Boolean, val roots: List<X509Certificate>)

    /**
     * Refuses creating a key of [algorithm] (the name the request uses, such
     * as `ES256`, `EdDSA` or `AES-256`) unless the policy lists it; refuses a
     * key that will not be in StrongBox ([strongBox] false) when the policy
     * requires StrongBox; refuses an [exportable] key when export is not
     * allowed.
     */
    suspend fun checkKeyCreation(algorithm: String, strongBox: Boolean, exportable: Boolean) =
        refuseIf(keyCreationRefusal(current(), algorithm, strongBox, exportable))

    /**
     * The `phone_require_strongbox` backstop every key-creating path runs
     * once its key is made and before its row is stored: a key the Keystore
     * placed outside StrongBox ([level] not STRONGBOX, its fallback when
     * StrongBox cannot make the algorithm, or a software key) is refused when
     * the policy requires StrongBox. On a refusal [discard] removes the new
     * key material first, then the [PolicyLockedException] is thrown, so
     * nothing is left behind. The caller checks [checkKeyCreation] before it
     * makes the key; this is the second half of the same gate.
     */
    suspend fun refuseOutsideStrongBox(algorithm: String, level: KeySecurityLevel?, discard: suspend () -> Unit = {}) {
        if (level == KeySecurityLevel.STRONGBOX) return
        if (!requiresStrongBox(current())) return
        try {
            checkKeyCreation(algorithm, strongBox = false, exportable = false)
        } catch (e: PolicyLockedException) {
            withContext(NonCancellable) { runCatching { discard() } }
            throw e
        }
    }

    /** Refuses setting a key's sharing policy to [sharingPolicy] (for example `ALL_PEERS`) unless the policy lists it. */
    suspend fun checkSharingPolicy(sharingPolicy: String) =
        refuseIf(sharingPolicyRefusal(current(), sharingPolicy))

    /** Refuses releasing private or secret key material when the policy forbids export. */
    suspend fun checkExport() = refuseIf(exportRefusal(current()))

    /** Refuses a store sync (trust store, OATH, passwords) when the policy forbids it. */
    suspend fun checkStoreSync() = refuseIf(storeSyncRefusal(current()))

    /** Refuses storing or creating a desktop backup when the policy forbids it. */
    suspend fun checkDesktopBackup() = refuseIf(desktopBackupRefusal(current()))

    /** The policy in force now; the store's first read may touch the Keystore, so it runs off the main thread. */
    suspend fun current(): EffectivePolicy = withContext(Dispatchers.IO) { policy.first() }

    /** Whether the policy in force now asks for approved algorithms ([Companion.requiresApprovedAlgorithms]). */
    suspend fun requiresApprovedAlgorithms(): Boolean = requiresApprovedAlgorithms(current())

    /** The PCR banks a desktop's quote may use under the policy in force now ([Companion.allowedPcrBanks]). */
    suspend fun allowedPcrBanks(): Set<String> = allowedPcrBanks(current())

    private fun refuseIf(refusal: Refusal?) {
        if (refusal == null) return
        if (auditRefusals) refusePolicyWrite(refusal.field, refusal.reason, refusal.operation)
        throw PolicyLockedException(refusal.field, refusal.reason)
    }

    companion object {
        const val FIELD_ALGORITHMS = "phone_allowed_key_algorithms"
        const val FIELD_STRONGBOX = "phone_require_strongbox"
        const val FIELD_SHARING = "phone_allowed_sharing_policies"
        const val FIELD_EXPORT = "phone_allow_key_export"
        const val FIELD_STORE_SYNC = "phone_allow_store_sync"
        const val FIELD_DESKTOP_BACKUP = "phone_allow_desktop_backup"

        const val OP_KEY_CREATION = "key_creation"
        const val OP_SHARING_POLICY = "key_sharing_policy"
        const val OP_KEY_EXPORT = "key_export"
        const val OP_STORE_SYNC = "store_sync"
        const val OP_DESKTOP_BACKUP = "desktop_backup"

        /** The sharing policy that shares with no peer; setting it never widens anything. */
        const val PRIVATE_SHARING = "PRIVATE"

        private const val UNREADABLE = "enterprise policy unreadable"

        /**
         * The names one algorithm goes by: a request's `EdDSA` is the
         * policy's `Ed25519` (the only EdDSA curve the phone makes).
         */
        private val ALIASES = mapOf("eddsa" to setOf("eddsa", "ed25519"), "ed25519" to setOf("eddsa", "ed25519"))

        /** An algorithm name compared without case, `-` or `_` (`ML_DSA_65` is `ML-DSA-65`). */
        private fun normalise(name: String): String = name.lowercase().replace("-", "").replace("_", "")

        /**
         * True when [policy] lets a key of [algorithm] be created, matching
         * the policy's names without case, `-` or `_`. No list allows every
         * algorithm; an unreadable policy allows none.
         */
        fun allowsAlgorithm(policy: EffectivePolicy, algorithm: String): Boolean = when (policy) {
            EffectivePolicy.None -> true
            EffectivePolicy.Unreadable -> false
            is EffectivePolicy.Applied -> {
                val allowed = policy.policy.phone.phoneAllowedKeyAlgorithms
                if (allowed == null) {
                    true
                } else {
                    val names = (ALIASES[algorithm.lowercase()] ?: setOf(algorithm)).map(::normalise)
                    allowed.any { normalise(it) in names }
                }
            }
        }

        /** True when [policy] requires every new key to be in StrongBox (an unreadable policy does). */
        fun requiresStrongBox(policy: EffectivePolicy): Boolean = when (policy) {
            EffectivePolicy.None -> false
            EffectivePolicy.Unreadable -> true
            is EffectivePolicy.Applied -> policy.policy.phone.phoneRequireStrongbox == true
        }

        /**
         * True when [policy] requires PINs and vault passphrases to be derived
         * with an approved algorithm, PBKDF2 (an unreadable policy does).
         */
        fun requiresApprovedAlgorithms(policy: EffectivePolicy): Boolean = when (policy) {
            EffectivePolicy.None -> false
            EffectivePolicy.Unreadable -> true
            is EffectivePolicy.Applied -> policy.policy.phone.phoneRequireApprovedAlgorithms == true
        }

        /**
         * True when [policy] lets the phone give a desktop an entry of the
         * phone's own password vault without a prompt
         * (`phone_allow_unprompted_read`). Without a policy the user decides,
         * so it is allowed. Under a policy only the field `true` allows it:
         * an absent field does not, and neither does an unreadable policy.
         */
        fun allowsUnpromptedRead(policy: EffectivePolicy): Boolean = when (policy) {
            EffectivePolicy.None -> true
            EffectivePolicy.Unreadable -> false
            is EffectivePolicy.Applied -> policy.policy.phone.phoneAllowUnpromptedRead == true
        }

        /**
         * Which factors may open a desktop's vault under [policy]
         * (`vault_factor_rule`, `phone_vault_factor_roots`). Without a policy,
         * and in one that does not set the field, every factor may. An
         * unreadable policy may have held the strict rule, so the strict rule
         * holds; its roots are not known, so there are none and no key can
         * show that it is used with its PIN. The roots of a policy are
         * returned whatever its rule is.
         */
        fun vaultFactorRule(policy: EffectivePolicy): VaultFactorPolicy = when (policy) {
            EffectivePolicy.None -> VaultFactorPolicy(keyWithPin = false, roots = emptyList())
            EffectivePolicy.Unreadable -> VaultFactorPolicy(keyWithPin = true, roots = emptyList())
            is EffectivePolicy.Applied -> VaultFactorPolicy(
                keyWithPin = policy.policy.phone.vaultFactorRule == PhonePolicy.VAULT_FACTOR_KEY_WITH_PIN,
                roots = policy.policy.phone.phoneVaultFactorRoots.orEmpty(),
            )
        }

        /**
         * The PCR banks a desktop's quote may use under [policy]
         * (`allowed_pcr_banks`). Without a policy, and in one that does not
         * set the field, every bank the field can name. An unreadable policy
         * may have allowed fewer, and which is not known, so it allows none.
         */
        fun allowedPcrBanks(policy: EffectivePolicy): Set<String> = when (policy) {
            EffectivePolicy.None -> PhonePolicy.PCR_BANKS
            EffectivePolicy.Unreadable -> emptySet()
            is EffectivePolicy.Applied -> policy.policy.phone.allowedPcrBanks ?: PhonePolicy.PCR_BANKS
        }

        fun keyCreationRefusal(
            policy: EffectivePolicy,
            algorithm: String,
            strongBox: Boolean,
            exportable: Boolean,
        ): Refusal? = when {
            policy == EffectivePolicy.Unreadable ->
                Refusal(FIELD_ALGORITHMS, "$UNREADABLE: key creation refused", OP_KEY_CREATION)
            !allowsAlgorithm(policy, algorithm) ->
                Refusal(FIELD_ALGORITHMS, "enterprise policy does not allow $algorithm keys", OP_KEY_CREATION)
            requiresStrongBox(policy) && !strongBox ->
                Refusal(FIELD_STRONGBOX, "enterprise policy requires StrongBox keys", OP_KEY_CREATION)
            exportable && exportRefusal(policy) != null ->
                Refusal(FIELD_EXPORT, "enterprise policy does not allow exportable keys", OP_KEY_CREATION)
            else -> null
        }

        fun sharingPolicyRefusal(policy: EffectivePolicy, sharingPolicy: String): Refusal? {
            if (sharingPolicy.equals(PRIVATE_SHARING, ignoreCase = true)) return null
            return when (policy) {
                EffectivePolicy.None -> null
                EffectivePolicy.Unreadable ->
                    Refusal(FIELD_SHARING, "$UNREADABLE: keys stay private", OP_SHARING_POLICY)
                is EffectivePolicy.Applied -> {
                    val allowed = policy.policy.phone.phoneAllowedSharingPolicies
                    if (allowed == null || allowed.any { it.equals(sharingPolicy, ignoreCase = true) }) {
                        null
                    } else {
                        Refusal(FIELD_SHARING, "enterprise policy does not allow sharing policy $sharingPolicy", OP_SHARING_POLICY)
                    }
                }
            }
        }

        fun exportRefusal(policy: EffectivePolicy): Refusal? =
            booleanRefusal(policy, FIELD_EXPORT, OP_KEY_EXPORT, "key export") { it.phoneAllowKeyExport }

        fun storeSyncRefusal(policy: EffectivePolicy): Refusal? =
            booleanRefusal(policy, FIELD_STORE_SYNC, OP_STORE_SYNC, "store sync") { it.phoneAllowStoreSync }

        fun desktopBackupRefusal(policy: EffectivePolicy): Refusal? =
            booleanRefusal(policy, FIELD_DESKTOP_BACKUP, OP_DESKTOP_BACKUP, "desktop backup") { it.phoneAllowDesktopBackup }

        private fun booleanRefusal(
            policy: EffectivePolicy,
            field: String,
            operation: String,
            what: String,
            allowed: (com.automatethethings.xkey.policy.PhonePolicy) -> Boolean?,
        ): Refusal? = when (policy) {
            EffectivePolicy.None -> null
            EffectivePolicy.Unreadable -> Refusal(field, "$UNREADABLE: $what refused", operation)
            is EffectivePolicy.Applied ->
                if (allowed(policy.policy.phone) == false) {
                    Refusal(field, "enterprise policy does not allow $what", operation)
                } else {
                    null
                }
        }
    }
}
