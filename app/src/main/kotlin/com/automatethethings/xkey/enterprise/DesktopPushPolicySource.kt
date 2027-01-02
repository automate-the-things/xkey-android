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
 * through [PolicyIntake], the one path every carrier takes, to
 * [EnterprisePolicyStore], which verifies them against the pinned key and
 * serial exactly as for any other carrier. The intake refuses what is plainly
 * not a policy file before the store sees it. This class parses, verifies and
 * stores nothing itself; it reads [store] only for the serial in force. A push
 * never carries a managed pin (that is the managed configuration's value); the
 * key it offers counts only on a first import, when the store has no pin yet,
 * and must then be the key the managed configuration names, if it names one.
 *
 * @param store The policy store, read for the serial in force.
 * @param intake The path to [store] every pushed policy takes.
 */
class DesktopPushPolicySource(
    private val store: EnterprisePolicyStore,
    private val intake: PolicyIntake,
) : PolicySource {
    /** A source in front of [store], with [managedName] as the key a first push must bring. */
    constructor(store: EnterprisePolicyStore, managedName: ManagedKeyName) :
        this(store, PolicyIntake.of(store, managedName))

    override val kind: PolicySourceKind = PolicySourceKind.DESKTOP_PUSH

    private val pushed = MutableSharedFlow<PolicyDelivery>(replay = 0, extraBufferCapacity = 1)

    override fun deliveries(): Flow<PolicyDelivery> = pushed.asSharedFlow()

    /**
     * Hands [envelope], the signed policy file's exact bytes, to the intake
     * with [offeredKey] (the SO key's SPKI DER, for a first import), and
     * records [peerPublicKeyHex], the pushing desktop, in the audit entry.
     */
    suspend fun applyPushedPolicy(
        envelope: ByteArray,
        peerPublicKeyHex: String,
        offeredKey: ByteArray?,
    ): PushResult {
        val delivery = PolicyDelivery(envelope, managedPin = null, offeredKey = offeredKey)
        val result = intake.submitPolicy(PolicySourceKind.DESKTOP_PUSH, delivery, origin = peerPublicKeyHex)
        val outcome = when (result) {
            is ApplyResult.Applied -> PushResult.Applied(result.policy.policySerial, result.rotated)
            is ApplyResult.Refused -> PushResult.Refused(result.reason)
            ApplyResult.Unchanged -> PushResult.Unchanged(
                (store.effectivePolicy.value as? EffectivePolicy.Applied)?.policy?.policySerial
            )
        }
        pushed.tryEmit(delivery)
        return outcome
    }
}
