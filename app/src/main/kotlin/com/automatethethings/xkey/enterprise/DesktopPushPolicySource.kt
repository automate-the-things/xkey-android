package com.automatethethings.xkey.enterprise

import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.asSharedFlow

/** The outcome of [DesktopPushPolicySource.applyPushedPolicy]. */
sealed interface PushResult {
    /** The pushed policy with [serial] is now in force; [rotated] when it moved the pinned key. */
    data class Applied(val serial: Long, val rotated: Boolean) : PushResult

    /** The pushed policy is the one already in force, with [serial]; nothing changed. */
    data class Unchanged(val serial: Long?) : PushResult

    /** Nothing changed; [reason] says why. */
    data class Refused(val reason: RefusalReason) : PushResult
}

/**
 * The carrier for a policy a paired desktop pushes over its session.
 *
 * The desktop is a carrier, not a trust root: the bytes it sends go unchanged
 * to [EnterprisePolicyStore], which verifies them against the pinned key and
 * serial exactly as for any other carrier. This class parses, verifies and
 * stores nothing itself. A push never carries a managed pin (that is the
 * managed configuration's value); the key it offers counts only on a first
 * import, when the store has no pin yet.
 */
class DesktopPushPolicySource(private val store: EnterprisePolicyStore) : PolicySource {
    override val kind: PolicySourceKind = PolicySourceKind.DESKTOP_PUSH

    private val pushed = MutableSharedFlow<PolicyDelivery>(replay = 0, extraBufferCapacity = 1)

    override fun deliveries(): Flow<PolicyDelivery> = pushed.asSharedFlow()

    /**
     * Hands [envelope], the signed policy file's exact bytes, to the store
     * with [offeredKey] (the SO key's SPKI DER, for a first import), and
     * records [peerPublicKeyHex], the pushing desktop, in the audit entry.
     */
    suspend fun applyPushedPolicy(
        envelope: ByteArray,
        peerPublicKeyHex: String,
        offeredKey: ByteArray?,
    ): PushResult {
        val result = store.applyPolicy(
            envelope,
            PolicySourceKind.DESKTOP_PUSH,
            managedPin = null,
            offeredKey = offeredKey,
            origin = peerPublicKeyHex,
        )
        val outcome = when (result) {
            is ApplyResult.Applied -> PushResult.Applied(result.policy.policySerial, result.rotated)
            is ApplyResult.Refused -> PushResult.Refused(result.reason)
            ApplyResult.Unchanged -> PushResult.Unchanged(
                (store.effectivePolicy.value as? EffectivePolicy.Applied)?.policy?.policySerial
            )
        }
        pushed.tryEmit(PolicyDelivery(envelope, null, offeredKey))
        return outcome
    }
}
