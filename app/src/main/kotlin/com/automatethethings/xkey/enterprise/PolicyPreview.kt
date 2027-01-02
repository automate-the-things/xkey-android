// SPDX-License-Identifier: AGPL-3.0-only
package com.automatethethings.xkey.enterprise

import com.automatethethings.xkey.policy.PolicyPayload

/** The outcome of [EnterprisePolicyStore.previewPolicy]: what an apply would do now, with nothing written. */
sealed interface PolicyPreview {
    /**
     * Applying would put [policy] in force. [keyId] names the key that signed
     * it; [firstPin] is true when the store holds no pin yet, so applying
     * would pin that key.
     */
    data class Accepted(val policy: PolicyPayload, val keyId: String, val firstPin: Boolean) : PolicyPreview

    /**
     * Applying would be refused for [reason]; [serial] is the file's serial
     * when it was read that far. [keyId] is the retired key of a
     * [RefusalReason.RETIRED_KEY], null for every other reason.
     */
    data class Refused(
        val reason: RefusalReason,
        val serial: Long? = null,
        val keyId: String? = null,
    ) : PolicyPreview
}
