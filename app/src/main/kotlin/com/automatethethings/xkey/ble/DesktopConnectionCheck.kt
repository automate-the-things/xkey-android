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
package com.automatethethings.xkey.ble

import android.util.Log
import androidx.annotation.VisibleForTesting
import com.automatethethings.xkey.protocol.AttestationHelper.AttestationResult
import com.automatethethings.xkey.remote.DesktopPeerSession
import com.automatethethings.xkey.remote.RemoteKeyClient
import com.automatethethings.xkey.settings.DeviceLookup
import com.automatethethings.xkey.settings.PairedDeviceData
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.collectLatest
import java.lang.ref.WeakReference

/**
 * Checks a paired desktop once when it connects and its recorded check is no
 * longer within the accepted age, so that its first operation usually finds a
 * recent one. It has no timer and no retry, and it never holds up, changes or
 * ends a connection.
 *
 * The desktop asked is the peer the published session itself confirmed. A
 * connection is remembered once its check came to an outcome, or once none was
 * due, and is then not checked again, also when another transport was the
 * active one in between. A check that was cancelled came to none, so its
 * connection is checked when it is the active one again.
 *
 * @param published the active desktop session's client, null while there is none
 * @param currentSession that session's confirmed peer, client and connection, or null
 * @param lookup the paired-device store's record of a peer
 * @param checkNow checks a desktop with the function it is given, or waits for
 *   a check of it that already runs
 *   ([RequestHandler.checkDesktopNow][com.automatethethings.xkey.protocol.RequestHandler.checkDesktopNow])
 * @param ask asks the session's desktop for a quote and records what comes of
 *   it. It decides itself that a desktop with no completed ceremony, or a
 *   phone with a server configured, asks nothing.
 */
internal class DesktopConnectionCheck(
    private val published: Flow<RemoteKeyClient?>,
    private val currentSession: () -> DesktopPeerSession?,
    private val lookup: (String) -> DeviceLookup,
    private val checkNow: suspend (PairedDeviceData, suspend () -> AttestationResult) -> AttestationResult,
    private val ask: suspend (DesktopPeerSession) -> AttestationResult
) {
    /**
     * The connections that need no check any more, held weakly. Used only by
     * [run], which handles one session at a time.
     */
    private val finished = mutableListOf<WeakReference<Any>>()

    /**
     * Follows [published] until it is cancelled. The next session, or the end
     * of this one, cancels the wait for a check that still runs; the check
     * itself goes on while an operation waits for it.
     */
    suspend fun run() = published.collectLatest { client -> if (client != null) checkOnce(client) }

    /** Whether [connection] is not checked again. Call it on the thread that runs [run]. */
    @VisibleForTesting
    internal fun hasFinishedWith(connection: Any): Boolean = finished.any { it.get() === connection }

    private suspend fun checkOnce(client: RemoteKeyClient) {
        try {
            // Another transport can be the active one by now; its own session follows.
            val session = currentSession()?.takeIf { it.client === client } ?: return
            if (hasFinishedWith(session.connection)) return
            when (val found = lookup(session.peerPublicKeyHex)) {
                // Nothing is known about the desktop, so nothing is decided for its connection.
                is DeviceLookup.Unreadable -> {
                    Log.w(TAG, "The connected desktop's record cannot be read; it is not checked")
                    return
                }
                is DeviceLookup.Paired -> if (!found.device.hasCheckWithinAcceptedAge()) check(session, found.device)
                DeviceLookup.NotPaired -> Unit
            }
            finish(session.connection)
        } catch (e: Exception) {
            currentCoroutineContext().ensureActive()
            Log.w(TAG, "The connected desktop could not be checked: ${e.javaClass.simpleName}")
        }
    }

    /**
     * Runs one check and logs what it came to, never with the desktop's own
     * text. One that throws, a cancellation of its own included, came to an
     * end as a failed one does; only this coroutine's cancellation is passed on.
     */
    private suspend fun check(session: DesktopPeerSession, device: PairedDeviceData) {
        var foundRecent = false
        val outcome = try {
            when (checkNow(device) { recentCheck(session)?.also { foundRecent = true } ?: ask(session) }) {
                is AttestationResult.Verified ->
                    if (foundRecent) "not needed, a recent one is recorded" else "verified"
                is AttestationResult.NotVerified -> "not verified"
                is AttestationResult.Failure -> "not answered with a quote"
            }
        } catch (e: Exception) {
            currentCoroutineContext().ensureActive()
            "failed: ${e.javaClass.simpleName}"
        }
        Log.i(TAG, "The check of the connected desktop: $outcome")
    }

    /**
     * A check within the accepted age that was recorded after [checkOnce] read
     * the record: an operation's check can end just before this one starts, and
     * the desktop is then not asked a second time.
     */
    private fun recentCheck(session: DesktopPeerSession): AttestationResult? =
        (lookup(session.peerPublicKeyHex) as? DeviceLookup.Paired)?.device
            ?.takeIf { it.hasCheckWithinAcceptedAge() }
            ?.lastAttestationTime
            ?.let { AttestationResult.Verified(it) }

    private fun finish(connection: Any) {
        finished.removeAll { it.get() == null }
        finished += WeakReference(connection)
    }

    private companion object {
        const val TAG = "DesktopConnectionCheck"
    }
}
