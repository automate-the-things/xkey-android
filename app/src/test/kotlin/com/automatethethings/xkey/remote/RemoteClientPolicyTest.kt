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
package com.automatethethings.xkey.remote

import android.content.Context
import com.automatethethings.xkey.audit.AuditLogEntity
import com.automatethethings.xkey.audit.AuditLogger
import com.automatethethings.xkey.enterprise.EffectivePolicy
import com.automatethethings.xkey.enterprise.EnterprisePolicyGate
import com.automatethethings.xkey.enterprise.PolicyLockedException
import com.automatethethings.xkey.policy.PhonePolicy
import com.automatethethings.xkey.policy.PolicyPayload
import com.automatethethings.xkey.protocol.MethodNames
import com.automatethethings.xkey.protocol.RequestHandler
import com.automatethethings.xkey.sync.SyncEngine
import com.automatethethings.xkey.testing.releaseMocks
import io.mockk.coEvery
import io.mockk.coVerify
import io.mockk.every
import io.mockk.just
import io.mockk.mockk
import io.mockk.mockkConstructor
import io.mockk.mockkObject
import io.mockk.runs
import io.mockk.verify
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.flowOf
import kotlinx.coroutines.test.runTest
import org.json.JSONArray
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Before
import org.junit.Test
import java.time.Instant

/**
 * The phone-started sync and backup clients obey the enterprise policy
 * through the same [EnterprisePolicyGate] the inbound handlers use: with
 * `phone_allow_store_sync` false (or an unreadable policy) no `remote.sync*`
 * request is sent and nothing is gathered or merged; with
 * `phone_allow_desktop_backup` false (or an unreadable policy) no
 * `remote.createBackup` is sent and the password is still zeroed. Each
 * refusal is [PolicyLockedException] and exactly one POLICY_DENIED row, with
 * no failed sync entry beside it.
 */
class RemoteClientPolicyTest {

    private lateinit var context: Context
    private lateinit var router: BidirectionalMessageRouter
    private lateinit var sender: ScriptedMessageSender

    @Before
    fun setUp() {
        stubAndroidLog()
        mockkObject(AuditLogger)
        every { AuditLogger["log"](any<AuditLogEntity>()) } returns Unit
        every { AuditLogger.logPolicyDenied(any(), any(), any(), any(), any(), any()) } just runs

        mockkConstructor(SyncEngine::class)
        coEvery { anyConstructed<SyncEngine>().markSynced() } returns Unit
        coEvery { anyConstructed<SyncEngine>().gatherCertificates() } returns JSONArray()
        coEvery { anyConstructed<SyncEngine>().gatherOath() } returns JSONArray()
        coEvery { anyConstructed<SyncEngine>().gatherPasswords() } returns JSONArray()
        coEvery { anyConstructed<SyncEngine>().mergeOath(any()) } returns
            SyncEngine.ItemCounts(added = 0, updated = 0, skipped = 0)

        context = mockk()
        every { context.applicationContext } returns context

        router = BidirectionalMessageRouter(mockk<RequestHandler>())
        // A request that gets through is answered, so a missing refusal shows
        // as a sent request rather than a timeout.
        sender = ScriptedMessageSender(router) { req ->
            """{"id":${req.id},"result":{"added":0,"updated":0,"local":[]}}"""
        }
    }

    @After
    fun tearDown() {
        releaseMocks()
    }

    // --- store sync ---------------------------------------------------

    @Test
    fun aForbiddenSyncAllSendsGathersAndMergesNothing() = runTest {
        val client = syncClient(flowOf(applied(PhonePolicy(phoneAllowStoreSync = false))))

        val refusal = refused { client.syncAll() }

        assertEquals(EnterprisePolicyGate.FIELD_STORE_SYNC, refusal.policyField)
        assertNothingSynced()
        assertOneDenial(SYNC_REASON, EnterprisePolicyGate.OP_STORE_SYNC)
    }

    @Test
    fun eachForbiddenStoreSyncIsRefusedOnItsOwn() = runTest {
        val legs = listOf<suspend (RemoteSyncClient) -> Unit>(
            { it.syncTrustStore() },
            { it.syncOath() },
            { it.syncPasswords() },
        )
        for (leg in legs) {
            val client = syncClient(flowOf(applied(PhonePolicy(phoneAllowStoreSync = false))))
            refused { leg(client) }
        }

        assertNothingSynced()
        verify(exactly = legs.size) {
            AuditLogger.logPolicyDenied(any(), any(), any(), any(), SYNC_REASON, EnterprisePolicyGate.OP_STORE_SYNC)
        }
    }

    @Test
    fun anUnreadablePolicyRefusesTheSync() = runTest {
        val client = syncClient(flowOf(EffectivePolicy.Unreadable))

        refused { client.syncAll() }

        assertNothingSynced()
        assertOneDenial(UNREADABLE_SYNC_REASON, EnterprisePolicyGate.OP_STORE_SYNC)
    }

    @Test
    fun anAllowedSyncIsSent() = runTest {
        val client = syncClient(flowOf(applied(PhonePolicy(phoneAllowStoreSync = true))))

        client.syncOath()

        assertEquals(listOf(MethodNames.REMOTE_SYNC_OATH), sender.sent.map { it.method })
        verify(exactly = 0) { AuditLogger.logPolicyDenied(any(), any(), any(), any(), any(), any()) }
    }

    @Test
    fun theDesktopSyncStatusIsNotGated() = runTest {
        sender.replyWith { req -> """{"id":${req.id},"result":{"device_id":"desk"}}""" }
        val client = syncClient(flowOf(applied(PhonePolicy(phoneAllowStoreSync = false))))

        assertEquals("desk", client.syncStatus().deviceId)
        verify(exactly = 0) { AuditLogger.logPolicyDenied(any(), any(), any(), any(), any(), any()) }
    }

    // --- desktop backup -----------------------------------------------

    @Test
    fun aForbiddenBackupSendsNothingAndZeroesThePassword() = runTest {
        val client = backupClient(flowOf(applied(PhonePolicy(phoneAllowDesktopBackup = false))))
        val password = "correct horse".toCharArray()

        val refusal = refused {
            client.createBackup(password, RemoteBackupClient.Include(trustStore = true), "label")
        }

        assertEquals(EnterprisePolicyGate.FIELD_DESKTOP_BACKUP, refusal.policyField)
        assertTrue("nothing sent", sender.sent.isEmpty())
        assertTrue("password zeroed", password.all { it == '\u0000' })
        assertOneDenial(BACKUP_REASON, EnterprisePolicyGate.OP_DESKTOP_BACKUP)
    }

    @Test
    fun aBackupClientGivenNoPolicyFailsClosed() = runTest {
        val client = RemoteBackupClient(desktopOf(sender, router), requestTimeoutMs = 5_000L)

        refused { client.createBackup("pw".toCharArray(), RemoteBackupClient.Include(oath = true), "") }

        assertTrue("nothing sent", sender.sent.isEmpty())
        assertOneDenial(UNREADABLE_BACKUP_REASON, EnterprisePolicyGate.OP_DESKTOP_BACKUP)
    }

    @Test
    fun aForbiddenBackupStillListsTheDesktopsBackups() = runTest {
        sender.replyWith { req -> """{"id":${req.id},"result":{"backups":[]}}""" }
        val client = backupClient(flowOf(applied(PhonePolicy(phoneAllowDesktopBackup = false))))

        assertTrue(client.listBackups().isEmpty())
        verify(exactly = 0) { AuditLogger.logPolicyDenied(any(), any(), any(), any(), any(), any()) }
    }

    // --- helpers ------------------------------------------------------

    private fun syncClient(policy: Flow<EffectivePolicy>) =
        RemoteSyncClient(context, desktopOf(sender, router), requestTimeoutMs = 5_000L, enterprisePolicy = policy)

    private fun backupClient(policy: Flow<EffectivePolicy>) =
        RemoteBackupClient(desktopOf(sender, router), requestTimeoutMs = 5_000L, enterprisePolicy = policy)

    private suspend fun refused(block: suspend () -> Unit): PolicyLockedException {
        try {
            block()
        } catch (e: PolicyLockedException) {
            return e
        }
        fail("the enterprise policy did not refuse")
        throw AssertionError()
    }

    private fun assertNothingSynced() {
        assertTrue("nothing sent", sender.sent.isEmpty())
        coVerify(exactly = 0) { anyConstructed<SyncEngine>().gatherCertificates() }
        coVerify(exactly = 0) { anyConstructed<SyncEngine>().gatherOath() }
        coVerify(exactly = 0) { anyConstructed<SyncEngine>().gatherPasswords() }
        coVerify(exactly = 0) { anyConstructed<SyncEngine>().mergeCertificates(any()) }
        coVerify(exactly = 0) { anyConstructed<SyncEngine>().mergeOath(any()) }
        coVerify(exactly = 0) { anyConstructed<SyncEngine>().mergePasswords(any()) }
        coVerify(exactly = 0) { anyConstructed<SyncEngine>().markSynced() }
        verify(exactly = 0) {
            AuditLogger.logTrustStoreSyncPerformed(any(), any(), any(), any(), any(), any(), any(), any(), any())
        }
        verify(exactly = 0) {
            AuditLogger.logOathSyncPerformed(any(), any(), any(), any(), any(), any(), any(), any(), any())
        }
        verify(exactly = 0) {
            AuditLogger.logPasswordSyncPerformed(any(), any(), any(), any(), any(), any(), any(), any(), any())
        }
    }

    private fun assertOneDenial(reason: String, operation: String) {
        verify(exactly = 1) { AuditLogger.logPolicyDenied(any(), any(), any(), any(), any(), any()) }
        verify(exactly = 1) { AuditLogger.logPolicyDenied(any(), any(), any(), any(), reason, operation) }
    }

    private fun applied(phone: PhonePolicy) = EffectivePolicy.Applied(
        PolicyPayload(
            policyVersion = 1,
            policySerial = 1,
            orgId = "org.example",
            notBefore = Instant.parse("2026-01-01T00:00:00Z"),
            expires = Instant.parse("2027-01-01T00:00:00Z"),
            organizationName = "Example Org",
            nextSoKeySpki = null,
            phone = phone
        )
    )

    private companion object {
        const val SYNC_REASON = "enterprise policy does not allow store sync"
        const val BACKUP_REASON = "enterprise policy does not allow desktop backup"
        const val UNREADABLE_SYNC_REASON = "enterprise policy unreadable: store sync refused"
        const val UNREADABLE_BACKUP_REASON = "enterprise policy unreadable: desktop backup refused"
    }
}
