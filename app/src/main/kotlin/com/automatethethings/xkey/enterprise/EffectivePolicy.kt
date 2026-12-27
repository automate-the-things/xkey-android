package com.automatethethings.xkey.enterprise

import com.automatethethings.xkey.policy.PolicyPayload
import com.automatethethings.xkey.policy.PolicySignatureClass

/** The security officer policy in force on this phone. */
sealed interface EffectivePolicy {
    /** No policy was ever applied. */
    data object None : EffectivePolicy

    /**
     * [policy] is in force. It stays in force after its `expires` passes: a
     * lapse never unlocks; only a policy with a higher serial replaces it.
     * [signatureClass] is the class of the signature its file carries.
     */
    data class Applied(
        val policy: PolicyPayload,
        val signatureClass: PolicySignatureClass = PolicySignatureClass.CLASSICAL,
    ) : EffectivePolicy

    /**
     * A policy record exists but does not open or does not parse, so what it
     * locked is unknown. Callers fail closed: the strictest values apply until
     * the app's data is cleared.
     */
    data object Unreadable : EffectivePolicy
}
