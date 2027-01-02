// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
//
// Licensed under AGPL-3.0-only (version 3 only, see LICENSE) or a commercial license.
// Contact licensing@automatethethings.com for commercial licensing options.

package com.automatethethings.xkey.remote

import android.content.Context
import android.util.Log
import com.automatethethings.xkey.audit.AuditLogger
import com.automatethethings.xkey.enterprise.EffectivePolicy
import com.automatethethings.xkey.enterprise.EnterprisePolicyGate
import com.automatethethings.xkey.enterprise.enterprisePolicyFlow
import com.automatethethings.xkey.password.PasswordStoreLockedException
import com.automatethethings.xkey.protocol.ErrorCodes
import com.automatethethings.xkey.protocol.MethodNames
import com.automatethethings.xkey.protocol.ProtocolException
import com.automatethethings.xkey.protocol.Request
import com.automatethethings.xkey.protocol.Response
import com.automatethethings.xkey.sync.SyncEngine
import kotlin.coroutines.cancellation.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.TimeoutCancellationException
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.withTimeout
import org.json.JSONArray
import org.json.JSONObject
import java.util.concurrent.atomic.AtomicLong

/**
 * Phone-initiated (outbound) synchronization client.
 *
 * Sends the phone's local store contents to the laptop via the `remote.sync*`
 * methods and merges the laptop's reply (the `local` array) back into the local
 * stores. All gather/merge logic is delegated to [SyncEngine], which is shared
 * with the inbound `local.sync*` handlers so neither direction duplicates the
 * reconciliation logic.
 *
 * Wire contract: go-xkms `pkg/pairingproto/protocol_sync.go` (RemoteSync*Params /
 * RemoteSync*Result, pinned at tag `xkey/v0.64.2-alpha`), handled on the
 * desktop by the pairing Bridge.
 *
 * `remote.syncAll` is never sent: its params carry only include flags and no
 * phone items, so the desktop could not merge the phone's stores from it.
 * [syncAll] runs the three per-store calls instead, each of which pushes the
 * phone's items and pulls the desktop's in one round trip.
 *
 * Requires an active paired connection: [messageSender] and [messageRouter]
 * come from the [ConnectedDesktop] (BLE / USB-AOA / TCP), bound to its connection.
 * [peerDeviceId] and [peerDeviceName] name that desktop in the audit entry
 * each OATH and password sync records.
 *
 * Every sync obeys the enterprise policy in [enterprisePolicy] through
 * [EnterprisePolicyGate], the gate the inbound handlers use: when
 * `phone_allow_store_sync` is false, or the policy cannot be read, a sync is
 * refused with [com.automatethethings.xkey.enterprise.PolicyLockedException]
 * and one POLICY_DENIED audit row before anything is gathered, sent or
 * merged. [syncStatus] reads and writes no store, so it is not gated.
 */
class RemoteSyncClient(
    context: Context,
    desktop: ConnectedDesktop,
    private val requestTimeoutMs: Long = 30_000L,
    private val peerDeviceId: String? = null,
    private val peerDeviceName: String? = null,
    enterprisePolicy: Flow<EffectivePolicy> = enterprisePolicyFlow(context)
) {
    /** Bound to [desktop]'s connection: a reply-awaiting call never reaches another desktop. */
    private val messageSender: MessageSender = desktop.sender
    private val messageRouter: BidirectionalMessageRouter = desktop.router
    private val engine = SyncEngine(context.applicationContext)

    /** Refuses a sync the policy forbids, writing the one POLICY_DENIED row itself. */
    private val policyGate = EnterprisePolicyGate(enterprisePolicy)

    /** What a sync run did with one store. */
    enum class StoreOutcome {
        /** The store was pushed and pulled, even if there was nothing to move. */
        SYNCED,

        /** The store's sync failed. */
        FAILED,

        /** The store was left out because the password vault is locked. */
        SKIPPED_VAULT_LOCKED
    }

    /**
     * Aggregate result of a sync run: items pushed to / pulled from the laptop
     * and the outcome of each store. A store that did not sync counts no
     * items, so only its outcome tells it from a store with nothing to move.
     */
    data class SyncResult(
        val certsPushed: Int = 0,
        val certsPulled: Int = 0,
        val oathPushed: Int = 0,
        val oathPulled: Int = 0,
        val passwordsPushed: Int = 0,
        val passwordsPulled: Int = 0,
        val trustStoreOutcome: StoreOutcome = StoreOutcome.SYNCED,
        val oathOutcome: StoreOutcome = StoreOutcome.SYNCED,
        val passwordsOutcome: StoreOutcome = StoreOutcome.SYNCED
    ) {
        val totalPulled: Int get() = certsPulled + oathPulled + passwordsPulled
        val totalPushed: Int get() = certsPushed + oathPushed + passwordsPushed

        /** True when every store synced. */
        val isComplete: Boolean
            get() = listOf(trustStoreOutcome, oathOutcome, passwordsOutcome).all { it == StoreOutcome.SYNCED }
    }

    /** One store's part of a sync run. */
    private class Leg(val pushed: Int, val pulled: Int, val outcome: StoreOutcome)

    /**
     * The desktop's view of sync, from `remote.syncStatus` (go-xkms
     * `RemoteSyncStatusResult`). [lastSync] is the desktop's RFC 3339 time of
     * its last sync, or null when it has never synced; [storeChecksums] maps a
     * store name to the desktop's digest of it.
     */
    data class DesktopSyncStatus(
        val lastSync: String?,
        val deviceId: String,
        val storeChecksums: Map<String, String>
    )

    /**
     * Runs a full bidirectional sync of all stores. The result names the
     * outcome of each store; the sync time is recorded only when every store
     * synced.
     */
    suspend fun syncAll(): SyncResult {
        // Checked once for the whole run, so a refusal is one row and is not
        // swallowed by the trust-store leg, which tolerates any failure.
        policyGate.checkStoreSync()
        // A trust-store failure is audited and does not stop the OATH and password legs.
        val certs = runLeg("trust store", { StoreOutcome.FAILED }) { syncTrustStore() }
        // An OATH failure ends the run.
        val oath = runLeg("OATH", { null }) { syncOath() }
        // A phone-initiated sync carries no unlocked vault, so with a factor
        // enrolled the password leg is refused before anything is sent; the
        // other stores still sync.
        val passwords = runLeg(
            "passwords",
            { e -> StoreOutcome.SKIPPED_VAULT_LOCKED.takeIf { e is PasswordStoreLockedException } }
        ) { syncPasswords() }
        val result = SyncResult(
            certsPushed = certs.pushed, certsPulled = certs.pulled,
            oathPushed = oath.pushed, oathPulled = oath.pulled,
            passwordsPushed = passwords.pushed, passwordsPulled = passwords.pulled,
            trustStoreOutcome = certs.outcome,
            oathOutcome = oath.outcome,
            passwordsOutcome = passwords.outcome
        )
        if (result.isComplete) engine.markSynced()
        Log.i(
            TAG,
            "sync ${if (result.isComplete) "complete" else "partly complete"}: " +
                "trust store ${certs.outcome}, OATH ${oath.outcome}, passwords ${passwords.outcome}"
        )
        return result
    }

    /**
     * Runs one store's [sync] and returns its counts and outcome. An error for
     * which [tolerated] gives an outcome becomes that outcome with no counts;
     * any other error, and always a cancellation, is rethrown.
     */
    private suspend fun runLeg(
        store: String,
        tolerated: (Exception) -> StoreOutcome?,
        sync: suspend () -> Pair<Int, Int>
    ): Leg = try {
        val (pushed, pulled) = sync()
        Leg(pushed, pulled, StoreOutcome.SYNCED)
    } catch (e: CancellationException) {
        throw e
    } catch (e: Exception) {
        val outcome = tolerated(e) ?: throw e
        Log.w(TAG, "$store not synced: ${e.javaClass.simpleName}")
        Leg(0, 0, outcome)
    }

    /**
     * Pushes the phone's certificates and merges the laptop's. Returns
     * (pushed, pulled). Records one outbound audit entry, failed or not.
     */
    suspend fun syncTrustStore(): Pair<Int, Int> = audited(
        AuditLogger::logTrustStoreSyncPerformed,
        send = {
            sendRequest(MethodNames.REMOTE_SYNC_TRUST_STORE, JSONObject().put("certificates", engine.gatherCertificates()))
        },
        merge = { local ->
            val counts = engine.mergeCertificates(local)
            SyncEngine.ItemCounts(added = counts.added, updated = 0, skipped = counts.skipped)
        }
    )

    /**
     * Pushes the phone's OATH credentials and merges the laptop's. Returns
     * (pushed, pulled). Records one outbound audit entry, failed or not.
     */
    suspend fun syncOath(): Pair<Int, Int> = audited(
        AuditLogger::logOathSyncPerformed,
        send = { sendRequest(MethodNames.REMOTE_SYNC_OATH, JSONObject().put("credentials", engine.gatherOath())) },
        merge = { engine.mergeOath(it) }
    )

    /**
     * Pushes the phone's passwords and merges the laptop's. Returns (pushed,
     * pulled). Records one outbound audit entry, failed or not; the entry
     * holds counts only.
     */
    suspend fun syncPasswords(): Pair<Int, Int> = audited(
        AuditLogger::logPasswordSyncPerformed,
        send = { sendRequest(MethodNames.REMOTE_SYNC_PASSWORDS, JSONObject().put("passwords", engine.gatherPasswords())) },
        merge = { engine.mergePasswords(it) }
    )

    /**
     * Runs one store's sync in two phases and records it through [record]:
     * [send] gathers the phone's items and returns the desktop's reply, then
     * [merge] merges the reply's `local` array. The pushed count is what the
     * desktop acknowledged ([acceptedByPeer]) and is taken as soon as [send]
     * returns, so a failed [merge] still records what the desktop took; it is
     * 0 only when [send] itself fails. On success the entry carries the merge
     * counts; on failure a failed entry and the rethrown error. The entry
     * never copies an exception message: a peer's error text could quote a
     * password, OATH secret, site or user name, so it holds a local
     * description, the protocol error code or the exception class.
     *
     * A sync the enterprise policy forbids is refused first, outside the
     * try: its one row is the gate's POLICY_DENIED, not a failed sync entry.
     */
    private suspend fun audited(
        record: (String?, String?, Int, String, Int, Int, Int, Boolean, String?) -> Unit,
        send: suspend () -> Response,
        merge: suspend (JSONArray) -> SyncEngine.ItemCounts
    ): Pair<Int, Int> {
        policyGate.checkStoreSync()
        var pushed = 0
        val merged = try {
            val resp = send()
            pushed = acceptedByPeer(resp)
            merge(resp.result?.optJSONArray("local") ?: JSONArray())
        } catch (e: Exception) {
            val why = when (e) {
                is PasswordStoreLockedException -> "password store is locked"
                is ProtocolException -> "remote sync error, code ${e.errorCode}"
                else -> e.javaClass.simpleName
            }
            record(peerDeviceId, peerDeviceName, pushed, AuditLogger.SYNC_OUTBOUND, 0, 0, 0, false, why)
            throw e
        }
        record(
            peerDeviceId, peerDeviceName, pushed, AuditLogger.SYNC_OUTBOUND,
            merged.added, merged.updated, merged.skipped, true, null
        )
        return pushed to (merged.added + merged.updated)
    }

    /**
     * Asks the desktop for its sync status (`remote.syncStatus`, empty
     * params). Reads nothing from and writes nothing to the phone's stores.
     * A missing `last_sync` (omitempty) is null; a `null` `store_checksums`
     * (a nil Go map) is empty. A missing `device_id`, or any field of the
     * wrong type, throws [ProtocolException].
     */
    suspend fun syncStatus(): DesktopSyncStatus {
        val result = sendRequest(MethodNames.REMOTE_SYNC_STATUS, JSONObject()).result
            ?: throw malformedStatus("no result")
        return decodeStatus(result)
    }

    private fun decodeStatus(result: JSONObject): DesktopSyncStatus {
        val deviceId = result.opt("device_id") as? String
            ?: throw malformedStatus("device_id is not a string")
        val lastSync = when (val v = result.opt("last_sync")) {
            null, JSONObject.NULL -> null
            is String -> v.ifEmpty { null }
            else -> throw malformedStatus("last_sync is not a string")
        }
        val checksums = when (val v = result.opt("store_checksums")) {
            null, JSONObject.NULL -> emptyMap()
            is JSONObject -> v.keys().asSequence().associateWith { store ->
                v.opt(store) as? String
                    ?: throw malformedStatus("store_checksums[$store] is not a string")
            }
            else -> throw malformedStatus("store_checksums is not an object")
        }
        return DesktopSyncStatus(lastSync = lastSync, deviceId = deviceId, storeChecksums = checksums)
    }

    private fun malformedStatus(why: String) = ProtocolException(
        "Malformed ${MethodNames.REMOTE_SYNC_STATUS} reply: $why",
        errorCode = ErrorCodes.INTERNAL_ERROR
    )

    /**
     * How many of the offered items the desktop actually took, from the
     * `added`/`updated` counts every `remote.sync*` result carries. Counting
     * what was offered instead would report a push of items the desktop
     * skipped as already present.
     */
    private fun acceptedByPeer(response: Response): Int {
        val result = response.result ?: return 0
        return result.optInt("added") + result.optInt("updated")
    }

    private suspend fun sendRequest(method: String, params: JSONObject): Response {
        val id = nextRequestId.getAndIncrement()
        val request = Request(id, method, params)
        val deferred = CompletableDeferred<Response>()
        messageRouter.registerPendingResponse(id, deferred)
        try {
            Log.d(TAG, "Sending sync request: id=$id, method=$method")
            messageSender.sendEncryptedMessage(request.toJson())
            val response = withTimeout(requestTimeoutMs) { deferred.await() }
            if (response.isError()) {
                val error = response.error!!
                throw ProtocolException("Remote sync error: ${error.message}", errorCode = error.code)
            }
            return response
        } catch (e: TimeoutCancellationException) {
            throw ProtocolException("Sync request timed out: $method", errorCode = ErrorCodes.INTERNAL_ERROR)
        } finally {
            messageRouter.removePendingResponse(id)
        }
    }

    internal companion object {
        private const val TAG = "RemoteSyncClient"

        // Distinct from RemoteKeyClient's 1_000_000 base so outbound request IDs
        // from the two clients sharing one router never collide.
        const val BASE_REQUEST_ID = 2_000_000L

        /**
         * One counter for every instance: XKeyGattService builds a client per
         * call, so a status request can be pending beside a sync from another
         * client on the same router, and per-instance counters would give
         * both the same id.
         */
        private val nextRequestId = AtomicLong(BASE_REQUEST_ID)
    }
}
