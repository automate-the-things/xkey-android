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

import android.app.Application
import com.automatethethings.xkey.audit.AuditLogDao
import com.automatethethings.xkey.audit.AuditLogEntity
import com.automatethethings.xkey.audit.AuditLogger
import com.automatethethings.xkey.audit.AuditOperationType
import com.automatethethings.xkey.backup.BackupStore
import com.automatethethings.xkey.enterprise.EffectivePolicy
import com.automatethethings.xkey.enterprise.PolicyLockedException
import com.automatethethings.xkey.enterprise.enterprisePolicyFlow
import com.automatethethings.xkey.enterprise.noEnterprisePolicy
import com.automatethethings.xkey.protocol.MethodNames
import com.automatethethings.xkey.protocol.RequestHandler
import com.automatethethings.xkey.remote.BidirectionalMessageRouter
import com.automatethethings.xkey.remote.RemoteBackupClient
import com.automatethethings.xkey.remote.RemoteBackupException
import com.automatethethings.xkey.remote.ScriptedMessageSender
import com.automatethethings.xkey.remote.TEST_PEER_KEY_HEX
import com.automatethethings.xkey.remote.desktopOf
import com.automatethethings.xkey.tcp.TcpHsmServer
import io.mockk.coEvery
import io.mockk.every
import io.mockk.mockk
import io.mockk.mockkStatic
import com.automatethethings.xkey.testing.releaseMocks
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.flowOf
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import java.io.File
import java.io.IOException
import java.util.Base64
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicReference

/**
 * The phone-initiated desktop backup entry points of [XKeyGattService]:
 * [XKeyGattService.createDesktopBackup], [XKeyGattService.restoreDesktopBackup],
 * [XKeyGattService.listDesktopBackups] and
 * [XKeyGattService.latestStoredBackupId].
 *
 * `RemoteBackupClientTest` pins the wire format and the client's own buffer
 * zeroing. These pin what the service adds: the refusal with no desktop, the
 * envelope kept in [BackupStore] under the id handed back, the stored
 * envelope sent on a restore, the caller's password zeroed on every exit, and
 * one audit entry for each backup and each restore.
 *
 * The service is built without `create()`, which would start Bluetooth, the
 * Keystore and the request handler. A connected desktop is a mocked
 * [TcpHsmServer] on the private `tcpHsmServer` field whose desktop is a
 * [ScriptedMessageSender] over a real [BidirectionalMessageRouter].
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36], application = Application::class)
class DesktopBackupServiceTest {

    private lateinit var app: Application
    private lateinit var service: XKeyGattService
    private lateinit var router: BidirectionalMessageRouter
    private lateinit var sender: ScriptedMessageSender

    private val envelope = """{"version":1,"ciphertext":"AAEC"}""".toByteArray(Charsets.UTF_8)
    /** Every audit entry written, in order. */
    private val logged = CopyOnWriteArrayList<AuditLogEntity>()
    /** Runs on the writing thread after each entry is added to [logged]. */
    private var onLogged: () -> Unit = {}
    private val auditDao = mockk<AuditLogDao>(relaxed = true)
    private val all = RemoteBackupClient.Include(trustStore = true, oath = true, passwords = true)

    @Before
    fun setUp() {
        app = RuntimeEnvironment.getApplication()
        backupsDir().deleteRecursively()
        // The service reads the enterprise policy store, which cannot open a
        // Keystore here and so fails closed; these tests run with no policy.
        mockkStatic("com.automatethethings.xkey.enterprise.EnterprisePolicyFlowKt")
        every { enterprisePolicyFlow(any()) } returns noEnterprisePolicy()
        service = Robolectric.buildService(XKeyGattService::class.java).get()
        router = BidirectionalMessageRouter(mockk<RequestHandler>())
        sender = ScriptedMessageSender(router)
        coEvery { auditDao.insert(any()) } answers {
            logged += firstArg<AuditLogEntity>()
            onLogged()
            logged.size.toLong()
        }
        auditHolder<AuditLogDao>("daoRef").set(auditDao)
        auditHolder<CoroutineScope>("scopeRef").set(CoroutineScope(Dispatchers.Unconfined))
    }

    @After
    fun tearDown() {
        auditHolder<AuditLogDao>("daoRef").set(null)
        auditHolder<CoroutineScope>("scopeRef").set(null)
        releaseMocks()
        backupsDir().deleteRecursively()
    }

    // --- Fixtures -----------------------------------------------------------

    @Suppress("UNCHECKED_CAST")
    private fun <T> auditHolder(name: String): AtomicReference<T?> =
        AuditLogger::class.java.getDeclaredField(name).apply { isAccessible = true }
            .get(AuditLogger) as AtomicReference<T?>

    /** The single audit entry, a phone-started [type] for [backupId] of [sizeBytes]; none of it is secret or the peer's text. */
    private fun assertOneEntry(type: AuditOperationType, backupId: String, sizeBytes: Int, error: String?) {
        assertEquals(listOf(type), logged.map { it.operationType })
        val entry = logged.single()
        val details = JSONObject(entry.details!!)
        assertEquals(backupId, details.getString("backupId"))
        assertEquals(sizeBytes, details.getInt("sizeBytes"))
        assertEquals("phone", details.getString("startedOn"))
        assertEquals(error == null, entry.success)
        assertEquals(error, entry.errorMessage)
        for (secret in listOf(String(password()), b64(envelope), String(envelope), PEER_TEXT)) {
            assertFalse("the entry holds $secret", secret in entry.toString())
        }
    }

    /** Runs [action] until its request is sent, then cancels it. */
    private suspend fun cancelOnceSent(action: suspend () -> Unit) = withTimeout(10_000) {
        sender.neverReply()
        val job = launch(Dispatchers.IO) { action() }
        while (sender.sent.isEmpty()) delay(5)
        job.cancelAndJoin()
        assertTrue("the cancellation is passed on", job.isCancelled)
    }

    private fun backupsDir() = File(app.filesDir, "backups")

    private fun password() = "c0rrect horse".toCharArray()

    private fun b64(bytes: ByteArray) = Base64.getEncoder().encodeToString(bytes)

    private fun createReply(backupId: String = "desk-1") =
        """{"backup_data":"${b64(envelope)}","backup_id":"$backupId","item_count":3}"""

    private val restoreReply =
        """{"success":true,"restored":["oath"],"items":[{"item":"oath","restored":2}]}"""

    /** Puts a desktop on the TCP transport, the one [XKeyGattService.connectedDesktop] reaches here. */
    private fun connectDesktop() {
        val tcp = mockk<TcpHsmServer>()
        every { tcp.connectedDesktop(any()) } returns desktopOf(sender, router)
        XKeyGattService::class.java.getDeclaredField("tcpHsmServer")
            .apply { isAccessible = true }
            .set(service, tcp)
    }

    private fun store() = BackupStore(app)

    private fun assertZeroed(chars: CharArray) =
        assertTrue("password chars must be zeroed", chars.all { it == '\u0000' })

    private fun assertNothingStored() =
        assertTrue(
            "no backup may be stored",
            backupsDir().listFiles().isNullOrEmpty() || store().latestId() == null
        )

    private inline fun <reified T : Throwable> expect(block: () -> Unit): T {
        try {
            block()
        } catch (e: Throwable) {
            if (e is T) return e
            fail("expected ${T::class.simpleName}, got ${e::class.simpleName}: ${e.message}")
        }
        fail("expected ${T::class.simpleName}")
        throw IllegalStateException("unreachable")
    }

    // --- No desktop ---------------------------------------------------------

    @Test
    fun `create with no desktop throws, sends and stores nothing and zeroes the password`() = runBlocking {
        val pw = password()

        expect<IllegalStateException> { service.createDesktopBackup(pw, all) }

        assertTrue(sender.sent.isEmpty())
        assertNothingStored()
        assertZeroed(pw)
    }

    @Test
    fun `restore with no desktop throws, sends nothing and zeroes the password`() = runBlocking {
        store().store("desk-1", envelope)
        val pw = password()

        expect<IllegalStateException> { service.restoreDesktopBackup("desk-1", pw) }

        assertTrue(sender.sent.isEmpty())
        assertZeroed(pw)
    }

    @Test
    fun `list with no desktop throws and sends nothing`() = runBlocking {
        expect<IllegalStateException> { service.listDesktopBackups() }

        assertTrue(sender.sent.isEmpty())
    }

    // --- Create -------------------------------------------------------------

    @Test
    fun `create keeps the envelope under the desktop's id and zeroes the password`() = runBlocking {
        connectDesktop()
        sender.succeedWith(createReply("desk-1"))
        val pw = password()

        val result = service.createDesktopBackup(pw, all)

        assertEquals("desk-1", result.backupId)
        assertEquals(3, result.itemCount)
        assertArrayEquals(envelope, result.backupData)
        assertArrayEquals(envelope, store().load(result.backupId))
        assertEquals("desk-1", service.latestStoredBackupId())
        assertEquals(1, sender.sent.size)
        assertEquals(MethodNames.REMOTE_CREATE_BACKUP, sender.lastRequest.method)
        assertTrue(sender.lastRequest.params!!.getString("label").startsWith("phone-"))
        assertZeroed(pw)
    }

    @Test
    fun `create with no backup_id in the reply returns the id the envelope was stored under`() = runBlocking {
        connectDesktop()
        sender.succeedWith("""{"backup_data":"${b64(envelope)}","item_count":3}""")

        val result = service.createDesktopBackup(password(), all)

        assertTrue("the returned id must name a backup", result.backupId.isNotBlank())
        assertEquals(3, result.itemCount)
        assertArrayEquals(envelope, result.backupData)
        assertArrayEquals(envelope, store().load(result.backupId))
        assertEquals(result.backupId, service.latestStoredBackupId())

        sender.succeedWith(restoreReply)
        service.restoreDesktopBackup(result.backupId, password())
        assertEquals(b64(envelope), sender.lastRequest.params!!.getString("backup_data"))
    }

    @Test
    fun `latestStoredBackupId is null with nothing stored`() = runBlocking {
        assertNull(service.latestStoredBackupId())
    }

    @Test
    fun `create on an error reply propagates, stores nothing and zeroes the password`() = runBlocking {
        connectDesktop()
        sender.failWith(-32603, "backup failed")
        val pw = password()

        expect<RemoteBackupException> { service.createDesktopBackup(pw, all) }

        assertEquals(1, sender.sent.size)
        assertNothingStored()
        assertZeroed(pw)
    }

    @Test
    fun `create on a send that throws propagates, stores nothing and zeroes the password`() = runBlocking {
        connectDesktop()
        sender.replyWith { throw IOException("link down") }
        val pw = password()

        expect<IOException> { service.createDesktopBackup(pw, all) }

        assertNothingStored()
        assertZeroed(pw)
    }

    @Test
    fun `create whose envelope cannot be stored throws IOException and zeroes the password`() = runBlocking {
        connectDesktop()
        sender.succeedWith(createReply("desk-1"))
        // A plain file where the backups directory goes: no record can be written.
        backupsDir().writeBytes(byteArrayOf(1))
        val pw = password()

        expect<IOException> { service.createDesktopBackup(pw, all) }

        assertEquals(1, sender.sent.size)
        assertTrue("backups is still the plain file", backupsDir().isFile)
        assertZeroed(pw)
    }

    // --- Restore ------------------------------------------------------------

    @Test
    fun `restore of an unknown id throws No stored backup, sends nothing and zeroes the password`() = runBlocking {
        connectDesktop()
        sender.succeedWith(restoreReply)
        val pw = password()

        val e = expect<IllegalStateException> { service.restoreDesktopBackup("missing", pw) }

        assertTrue(e.message!!.contains("No stored backup"))
        assertTrue(sender.sent.isEmpty())
        assertZeroed(pw)
    }

    @Test
    fun `restore sends the stored envelope and zeroes the password`() = runBlocking {
        connectDesktop()
        store().store("other", "other".toByteArray())
        store().store("desk-1", envelope)
        sender.succeedWith(restoreReply)
        val pw = password()

        val result = service.restoreDesktopBackup("desk-1", pw)

        assertTrue(result.success)
        assertEquals(listOf("oath"), result.restored)
        assertEquals(MethodNames.REMOTE_RESTORE_BACKUP, sender.lastRequest.method)
        assertEquals(b64(envelope), sender.lastRequest.params!!.getString("backup_data"))
        assertZeroed(pw)
    }

    @Test
    fun `restore on an error reply propagates and zeroes the password`() = runBlocking {
        connectDesktop()
        store().store("desk-1", envelope)
        sender.failWith(-32603, "restore failed")
        val pw = password()

        expect<RemoteBackupException> { service.restoreDesktopBackup("desk-1", pw) }

        assertEquals(1, sender.sent.size)
        assertZeroed(pw)
    }

    @Test
    fun `restore on a send that throws propagates and zeroes the password`() = runBlocking {
        connectDesktop()
        store().store("desk-1", envelope)
        sender.replyWith { throw IOException("link down") }
        val pw = password()

        expect<IOException> { service.restoreDesktopBackup("desk-1", pw) }

        assertZeroed(pw)
    }

    // --- List ---------------------------------------------------------------

    @Test
    fun `list returns the desktop's backups and sends no password`() = runBlocking {
        connectDesktop()
        sender.succeedWith(
            """{"backups":[{"backup_id":"desk-1","created_at":"2026-11-01T00:00:00Z","label":"phone-1","size":42}]}"""
        )

        val backups = service.listDesktopBackups()

        assertEquals(
            listOf(RemoteBackupClient.BackupInfo("desk-1", "2026-11-01T00:00:00Z", "phone-1", 42L)),
            backups
        )
        assertEquals(MethodNames.REMOTE_LIST_BACKUPS, sender.lastRequest.method)
        assertFalse(sender.lastRequest.params?.has("password") ?: false)
    }

    // --- Audit log ----------------------------------------------------------

    @Test
    fun `a backup writes one entry with the desktop it came from`() = runBlocking {
        connectDesktop()
        sender.succeedWith(createReply())

        service.createDesktopBackup(password(), all)

        assertOneEntry(AuditOperationType.BACKUP_CREATED, "desk-1", envelope.size, null)
        assertEquals(TEST_PEER_KEY_HEX, logged.single().deviceId)
    }

    @Test
    fun `a backup without an id is logged under the generated one`() = runBlocking {
        connectDesktop()
        sender.succeedWith(createReply(""))

        val result = service.createDesktopBackup(password(), all)

        assertOneEntry(AuditOperationType.BACKUP_CREATED, result.backupId, envelope.size, null)
    }

    @Test
    fun `a failed backup writes one failed entry without the desktop's text`() = runBlocking {
        connectDesktop()
        sender.failWith(-32603, PEER_TEXT)

        val e = expect<RemoteBackupException> { service.createDesktopBackup(password(), all) }

        assertOneEntry(AuditOperationType.BACKUP_CREATED, "", 0, e.javaClass.simpleName)
    }

    @Test
    fun `a backup or restore with no desktop writes one failed entry`() = runBlocking {
        expect<IllegalStateException> { service.createDesktopBackup(password(), all) }
        assertOneEntry(AuditOperationType.BACKUP_CREATED, "", 0, "IllegalStateException")

        logged.clear()
        expect<IllegalStateException> { service.restoreDesktopBackup("desk-1", password()) }
        assertOneEntry(AuditOperationType.BACKUP_RESTORED, "desk-1", 0, "IllegalStateException")
    }

    @Test
    fun `a backup that cannot be stored writes one failed entry`() = runBlocking {
        connectDesktop()
        sender.succeedWith(createReply())
        backupsDir().writeText("not a directory")

        val e = expect<IOException> { service.createDesktopBackup(password(), all) }

        assertOneEntry(AuditOperationType.BACKUP_CREATED, "", 0, e.javaClass.simpleName)
    }

    @Test
    fun `a cancelled backup writes one failed entry`() = runBlocking {
        connectDesktop()

        cancelOnceSent { service.createDesktopBackup(password(), all) }

        assertOneEntry(AuditOperationType.BACKUP_CREATED, "", 0, "cancelled")
    }

    @Test
    fun `a backup cancelled once it is stored writes one successful entry`() = runBlocking {
        connectDesktop()
        sender.succeedWith(createReply())

        // The entry is written inside the call's store block, once the envelope
        // is stored: a cancel from there always lands before the call can take
        // the block's result.
        var returned = false
        val job = launch(start = CoroutineStart.LAZY) {
            service.createDesktopBackup(password(), all)
            returned = true
        }
        onLogged = { job.cancel() }
        job.start()
        withTimeout(10_000) { job.join() }

        assertTrue("the cancellation is passed on", job.isCancelled)
        assertFalse("the cancelled call returned a result", returned)
        assertOneEntry(AuditOperationType.BACKUP_CREATED, "desk-1", envelope.size, null)
    }

    @Test
    fun `a backup the policy refuses keeps its one policy entry`() = runBlocking {
        every { enterprisePolicyFlow(any()) } returns flowOf(EffectivePolicy.Unreadable)
        connectDesktop()

        expect<PolicyLockedException> { service.createDesktopBackup(password(), all) }

        assertEquals(listOf(AuditOperationType.POLICY_DENIED), logged.map { it.operationType })
        assertTrue(sender.sent.isEmpty())
    }

    @Test
    fun `a restore writes one entry`() = runBlocking {
        connectDesktop()
        store().store("desk-1", envelope)
        sender.succeedWith(restoreReply)

        service.restoreDesktopBackup("desk-1", password())

        assertOneEntry(AuditOperationType.BACKUP_RESTORED, "desk-1", envelope.size, null)
    }

    @Test
    fun `a restore the desktop reports as failed writes one failed entry without its text`() = runBlocking {
        connectDesktop()
        store().store("desk-1", envelope)
        sender.succeedWith("""{"success":false,"restored":[],"message":"$PEER_TEXT","items":[]}""")

        assertFalse(service.restoreDesktopBackup("desk-1", password()).success)

        assertOneEntry(
            AuditOperationType.BACKUP_RESTORED, "desk-1", envelope.size, "the desktop did not complete the restore"
        )
    }

    @Test
    fun `a failed restore writes one failed entry without the desktop's text`() = runBlocking {
        connectDesktop()
        store().store("desk-1", envelope)
        sender.failWith(-32603, PEER_TEXT)

        val e = expect<RemoteBackupException> { service.restoreDesktopBackup("desk-1", password()) }

        assertOneEntry(AuditOperationType.BACKUP_RESTORED, "desk-1", envelope.size, e.javaClass.simpleName)
    }

    @Test
    fun `a cancelled restore writes one failed entry`() = runBlocking {
        connectDesktop()
        store().store("desk-1", envelope)

        cancelOnceSent { service.restoreDesktopBackup("desk-1", password()) }

        assertOneEntry(AuditOperationType.BACKUP_RESTORED, "desk-1", envelope.size, "cancelled")
    }

    @Test
    fun `a backup and a restore complete when their audit entry cannot be written`() = runBlocking {
        var attempts = 0
        coEvery { auditDao.insert(any()) } answers {
            attempts++
            throw IllegalStateException("audit log unavailable")
        }
        connectDesktop()
        sender.succeedWith(createReply())
        assertEquals("desk-1", service.createDesktopBackup(password(), all).backupId)
        sender.succeedWith(restoreReply)
        assertTrue(service.restoreDesktopBackup("desk-1", password()).success)

        assertEquals(2, attempts)
    }

    private companion object {
        /** Error text only the desktop sends. */
        const val PEER_TEXT = "text from the desktop"
    }
}
