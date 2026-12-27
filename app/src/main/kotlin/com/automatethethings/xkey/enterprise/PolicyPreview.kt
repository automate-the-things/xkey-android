package com.automatethethings.xkey.enterprise

import com.automatethethings.xkey.policy.PolicyPayload
import com.automatethethings.xkey.policy.PolicySignatureClass

/** The outcome of [EnterprisePolicyStore.previewPolicy]: what an apply would do now, with nothing written. */
sealed interface PolicyPreview {
    /**
     * Applying would put [policy] in force. [keyId] names the key that signed
     * it; [firstPin] is true when the store holds no pin yet, so applying
     * would pin that key. [signatureClass] is the class of that key's signature.
     */
    data class Accepted(
        val policy: PolicyPayload,
        val keyId: String,
        val firstPin: Boolean,
        val signatureClass: PolicySignatureClass,
    ) : PolicyPreview

    /** Applying would be refused for [reason]; [serial] is the file's serial when it was read that far. */
    data class Refused(val reason: RefusalReason, val serial: Long? = null) : PolicyPreview
}
