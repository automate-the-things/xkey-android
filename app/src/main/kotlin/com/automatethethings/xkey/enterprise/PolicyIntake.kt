package com.automatethethings.xkey.enterprise

import com.automatethethings.xkey.policy.PolicyFile

/**
 * The one path from every policy carrier to the policy store. It refuses
 * what has not the outer form of a policy file before the store sees it
 * ([PolicyFile.isPolicyFile]) and passes everything else to the store
 * unchanged. It never reads the payload:
 * verification, pinning, the serial and the audit of an apply are the store's.
 *
 * @param storeImport The store's import call: bytes, source, managed pin,
 *   offered key and origin in, the store's result out.
 * @param audit Where a refusal made here is reported.
 * @param storePreview The store's preview call: bytes and offered key in,
 *   what an apply would do out. Without a store it refuses everything.
 * @param trustAnchor Where a carrier's offered key comes from; never the user.
 */
class PolicyIntake(
    private val storeImport: suspend (ByteArray, PolicySourceKind, ByteArray?, ByteArray?, String?) -> ApplyResult,
    private val audit: PolicyAuditSink = PolicyAuditSink.Default,
    private val storePreview: suspend (ByteArray, ByteArray?) -> PolicyPreview =
        { _, _ -> PolicyPreview.Refused(RefusalReason.NO_KEY) },
    val trustAnchor: TrustAnchorSource = StoredPinTrustAnchor,
) {
    /**
     * What applying [bytes] from the carrier [kind] would do, with the key
     * [trustAnchor] offers for [kind]. A file that is not a policy file is
     * refused [RefusalReason.BAD_FORMAT] without calling the store. A refusal
     * is audited once with [kind]; an accepted preview is not audited, and
     * nothing is written. Applying is a separate [submitPolicy], which
     * verifies again.
     */
    suspend fun previewPolicy(kind: PolicySourceKind, bytes: ByteArray): PolicyPreview {
        if (!isPolicyFile(bytes)) {
            audit.refused(RefusalReason.BAD_FORMAT, kind, null)
            return PolicyPreview.Refused(RefusalReason.BAD_FORMAT)
        }
        val preview = storePreview(bytes, trustAnchor.anchorFor(kind))
        if (preview is PolicyPreview.Refused) {
            audit.refused(preview.reason, kind, preview.serial, origin = null, keyId = preview.keyId)
        }
        return preview
    }

    /**
     * Hands [delivery] from the carrier [kind] to the store and returns the
     * store's result, or refuses it as [RefusalReason.BAD_FORMAT] (audited
     * once) without calling the store when it is not a policy file. [origin]
     * names who delivered it (a pushing desktop's key hex), when the carrier
     * knows, and goes into the audit entry of the apply or refusal.
     */
    suspend fun submitPolicy(kind: PolicySourceKind, delivery: PolicyDelivery, origin: String? = null): ApplyResult {
        if (!isPolicyFile(delivery.bytes)) return refuseMalformed(kind, RefusalReason.BAD_FORMAT, origin)
        return storeImport(delivery.bytes, kind, delivery.managedPin, delivery.offeredKey, origin)
    }

    /**
     * Refuses a delivery the carrier [kind] could not read, such as a
     * malformed managed pin or key: audits [reason] once, with [origin], and
     * returns it.
     */
    fun refuseMalformed(kind: PolicySourceKind, reason: RefusalReason, origin: String? = null): ApplyResult {
        audit.refused(reason, kind, null, origin)
        return ApplyResult.Refused(reason)
    }

    companion object {
        /** The largest policy file accepted, the store's own limit. */
        const val MAX_ENVELOPE_BYTES = 65536

        /** An intake in front of [store]: the only place that names the store's import and preview calls. */
        fun of(
            store: EnterprisePolicyStore,
            audit: PolicyAuditSink = PolicyAuditSink.Default,
            trustAnchor: TrustAnchorSource = StoredPinTrustAnchor,
        ): PolicyIntake = PolicyIntake(
            { bytes, kind, pin, key, origin -> store.applyPolicy(bytes, kind, pin, key, origin) },
            audit,
            { bytes, key -> store.previewPolicy(bytes, key) },
            trustAnchor,
        )

        /** True when [bytes] have the outer form of a policy file. */
        internal fun isPolicyFile(bytes: ByteArray): Boolean = PolicyFile.isPolicyFile(bytes)
    }
}
