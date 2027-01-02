// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Copyright (c) 2025 Jeremy Hahn
 * Copyright (c) 2025 Automate The Things, LLC
 *
 * This file is part of xKey.
 *
 * xKey is dual-licensed:
 *
 * 1. GNU Affero General Public License, version 3 only (AGPL-3.0-only)
 *    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
 *
 * 2. Commercial License
 *    Contact licensing@automatethethings.com for commercial licensing options.
 */
package com.automatethethings.xkey.remote

import android.util.Log
import com.automatethethings.xkey.protocol.ErrorCodes
import com.automatethethings.xkey.protocol.ErrorObject
import com.automatethethings.xkey.protocol.MalformedResultException
import com.automatethethings.xkey.protocol.ProtocolException
import com.automatethethings.xkey.protocol.RequestHandler
import com.automatethethings.xkey.protocol.Response
import com.automatethethings.xkey.protocol.RpcId
import com.automatethethings.xkey.protocol.legacyLongId
import kotlinx.coroutines.CompletableDeferred
import org.json.JSONException
import org.json.JSONObject
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicLong

/**
 * Routes incoming decrypted messages to the appropriate handler.
 *
 * Incoming messages are classified as either:
 * - **Requests** (contain "method" field): routed to [RequestHandler]
 * - **Responses** (contain "result" or "error" field): routed to pending
 *   [CompletableDeferred] callbacks from outbound requests
 *
 * This enables bidirectional JSON-RPC over a single Noise-encrypted channel:
 * - `local.*` requests from the laptop are handled by [RequestHandler]
 * - Responses to `remote.*` requests from the phone are resolved by this router
 *
 * Thread safety: All mutable state uses [ConcurrentHashMap] for lock-free access.
 *
 * @param requestHandler The handler for incoming requests from the laptop.
 */
class BidirectionalMessageRouter(
    private val requestHandler: RequestHandler
) {
    companion object {
        private const val TAG = "BidirMessageRouter"
    }

    /** Pending outbound requests waiting for responses, keyed by request ID. */
    private val pendingResponses = ConcurrentHashMap<Long, CompletableDeferred<Response>>()

    /** Outbound request id counters, one per starting id, kept for this router's life. */
    private val requestIdCounters = ConcurrentHashMap<Long, AtomicLong>()

    /**
     * The counter for outbound request ids numbered from [base]. It lives as
     * long as this router, so a client replaced on the same router continues
     * the numbering and never reuses the id of a request whose late reply may
     * still arrive.
     */
    fun requestIds(base: Long): AtomicLong = requestIdCounters.computeIfAbsent(base) { AtomicLong(it) }

    /**
     * Processes an incoming decrypted message.
     *
     * Determines whether the message is a request or response and routes accordingly.
     *
     * @param plaintext The decrypted JSON-RPC message bytes.
     * @return The response bytes to send back (for requests), or null (for responses).
     */
    suspend fun processMessage(plaintext: ByteArray): ByteArray? {
        val json = String(plaintext, Charsets.UTF_8)
        val obj = JSONObject(json)

        // Check if this is a response (has "result" or "error" but no "method")
        val hasMethod = obj.has("method") && !obj.isNull("method")
        val hasResult = obj.has("result") && !obj.isNull("result")
        val hasError = obj.has("error") && !obj.isNull("error")

        // A null result is no result, unless one of our requests waits for it.
        // The id is read on purpose by the rule of Response.fromJson, which
        // decides what every other answer matches: a stricter rule here would
        // leave a request waiting for an answer that names it.
        val answersPending = obj.has("result") && !obj.has("method") &&
            pendingResponses.containsKey(legacyLongId(obj))

        if (!hasMethod && (hasResult || hasError || answersPending)) {
            // This is a response to one of our outbound requests
            handleIncomingResponse(json, obj)
            return null // No response to send back
        }

        // This is a request from the laptop - delegate to RequestHandler
        return requestHandler.handleRawRequest(plaintext)
    }

    /**
     * Registers a pending response for an outbound request.
     *
     * @param requestId The JSON-RPC request ID.
     * @param deferred The deferred to complete when the response arrives.
     */
    fun registerPendingResponse(requestId: Long, deferred: CompletableDeferred<Response>) {
        pendingResponses[requestId] = deferred
    }

    /**
     * Removes a pending response registration (e.g., on timeout or cancellation).
     *
     * @param requestId The JSON-RPC request ID.
     */
    fun removePendingResponse(requestId: Long) {
        pendingResponses.remove(requestId)
    }

    /**
     * Routes an incoming response, [json] parsed as [obj], to the matching
     * pending request.
     */
    private fun handleIncomingResponse(json: String, obj: JSONObject) {
        try {
            val response = Response.fromJson(json)
            // The phone numbers its own requests with Longs; an answer with
            // any other id is to no request of ours.
            val deferred = response.id.longValueOrNull()?.let { pendingResponses.remove(it) }
            if (deferred != null) {
                Log.d(TAG, "Routing response for request id=${response.id}")
                deferred.complete(response)
            } else {
                Log.w(TAG, "No pending request for response id=${response.id}")
            }
        } catch (e: Exception) {
            Log.e(TAG, "Failed to parse incoming response", e)
            endWithMalformedReply(obj, e)
        }
    }

    /**
     * Ends the request that [reply], which did not parse as a [Response],
     * names by its id: no better answer will come, so its caller does not wait
     * for the timeout. An error, also a malformed one, is an error reply; a
     * `result` that is not an object is a [MalformedResultException]. A reply
     * with both a readable `result` and an error says neither, so it is
     * discarded, and one that names no waiting request changes nothing.
     */
    private fun endWithMalformedReply(reply: JSONObject, cause: Exception) {
        val sentError = reply.opt("error")?.takeIf { it != JSONObject.NULL }
        if (sentError != null && reply.opt("result") is JSONObject) return
        val id = legacyLongId(reply)
        val deferred = pendingResponses.remove(id) ?: return
        when {
            sentError != null -> deferred.complete(Response.error(RpcId.of(id), errorIn(sentError)))
            reply.opt("result") !is JSONObject -> deferred.completeExceptionally(MalformedResultException(cause))
            else -> deferred.completeExceptionally(
                ProtocolException("The desktop's reply cannot be read: ${cause.message}", cause)
            )
        }
    }

    private fun errorIn(sent: Any): ErrorObject = try {
        (sent as? JSONObject)?.let { ErrorObject.fromJson(it) }
    } catch (_: JSONException) {
        null
    } ?: ErrorObject(ErrorCodes.INTERNAL_ERROR, "The desktop's error cannot be read")

    /**
     * Cancels all pending requests with an error.
     *
     * Call this when the connection is lost.
     */
    fun cancelAllPending() {
        val entries = pendingResponses.entries.toList()
        pendingResponses.clear()
        for ((id, deferred) in entries) {
            deferred.complete(
                Response.error(RpcId.of(id), ErrorCodes.INTERNAL_ERROR, "Connection lost")
            )
        }
        if (entries.isNotEmpty()) {
            Log.d(TAG, "Cancelled ${entries.size} pending requests")
        }
    }
}
