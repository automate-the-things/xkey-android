// SPDX-License-Identifier: AGPL-3.0-only
package com.automatethethings.xkey.audit

import android.app.Application
import androidx.room.Room
import androidx.test.core.app.ApplicationProvider
import com.automatethethings.xkey.crypto.AppSealKeyring
import com.automatethethings.xkey.enterprise.PolicyAuditSink
import com.automatethethings.xkey.enterprise.PolicySourceKind
import com.automatethethings.xkey.enterprise.RefusalReason
import com.automatethethings.xkey.storage.XKeyDatabase
import com.automatethethings.xkey.ui.FakeAndroidKeyStore
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.runBlocking
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.util.concurrent.atomic.AtomicReference

/**
 * Each policy event writes one entry of its own type with the details an
 * auditor needs: the serial, org and source of an applied policy, the reason
 * and source of a refusal, and both key ids of a rotation.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36], application = Application::class)
class AuditLoggerPolicyTest {

    private lateinit var database: XKeyDatabase
    private lateinit var dao: AuditLogDao
    private val job = SupervisorJob()

    @Suppress("UNCHECKED_CAST")
    private fun <T> holder(name: String): AtomicReference<T?> =
        AuditLogger::class.java.getDeclaredField(name)
            .apply { isAccessible = true }
            .get(AuditLogger) as AtomicReference<T?>

    @Before
    fun setUp() {
        FakeAndroidKeyStore.install()
        AppSealKeyring.uninstallForTest()
        database = Room.inMemoryDatabaseBuilder(
            ApplicationProvider.getApplicationContext(),
            XKeyDatabase::class.java,
        )
            .allowMainThreadQueries()
            .setQueryExecutor { it.run() }
            .setTransactionExecutor { it.run() }
            .build()
        dao = database.auditLogDao()
        holder<AuditLogDao>("daoRef").set(dao)
        holder<CoroutineScope>("scopeRef").set(CoroutineScope(job + Dispatchers.Unconfined))
    }

    @After
    fun tearDown() {
        holder<AuditLogDao>("daoRef").set(null)
        holder<CoroutineScope>("scopeRef").set(null)
        job.cancel()
        database.close()
        AppSealKeyring.uninstallForTest()
        FakeAndroidKeyStore.clear()
    }

    private fun entries(type: AuditOperationType): List<AuditLogEntity> = runBlocking {
        job.children.toList().forEach { (it as Job).join() }
        dao.getByOperationType(type).sortedBy { it.id }
    }

    private fun detailsOf(entry: AuditLogEntity): JSONObject = JSONObject(entry.details!!)

    @Test
    fun appliedWritesSerialOrgSourceAndKey() {
        AuditLogger.logPolicyApplied(7L, "example.org", "MANAGED_CONFIGURATION", "ab12")

        val applied = entries(AuditOperationType.POLICY_APPLIED)
        assertEquals(1, applied.size)
        assertTrue(applied.single().success)
        val details = detailsOf(applied.single())
        assertEquals(7L, details.getLong("serial"))
        assertEquals("example.org", details.getString("orgId"))
        assertEquals("MANAGED_CONFIGURATION", details.getString("source"))
        assertEquals("ab12", details.getString("keyId"))
    }

    @Test
    fun refusedWritesReasonSourceAndSerialWhenKnown() {
        AuditLogger.logPolicyRefused("LOW_SERIAL", "USER_IMPORT", 4L)
        AuditLogger.logPolicyRefused("BAD_FORMAT", "DESKTOP_PUSH")

        val refused = entries(AuditOperationType.POLICY_REFUSED)
        assertEquals(2, refused.size)
        assertTrue(refused.none { it.success })
        val first = detailsOf(refused[0])
        assertEquals("LOW_SERIAL", first.getString("reason"))
        assertEquals("USER_IMPORT", first.getString("source"))
        assertEquals(4L, first.getLong("serial"))
        val second = detailsOf(refused[1])
        assertEquals("BAD_FORMAT", second.getString("reason"))
        assertEquals("DESKTOP_PUSH", second.getString("source"))
        assertFalse(second.has("serial"))
    }

    @Test
    fun refusedForARetiredKeyWritesTheKeyId() {
        val source = PolicySourceKind.MANAGED_CONFIGURATION
        PolicyAuditSink.Default.refused(RefusalReason.RETIRED_KEY, source, 5L, origin = null, keyId = "ab12")
        PolicyAuditSink.Default.refused(RefusalReason.PIN_MISMATCH, source, null)

        val refused = entries(AuditOperationType.POLICY_REFUSED).map(::detailsOf)
        assertEquals(2, refused.size)
        assertEquals("RETIRED_KEY", refused[0].getString("reason"))
        assertEquals("MANAGED_CONFIGURATION", refused[0].getString("source"))
        assertEquals(5L, refused[0].getLong("serial"))
        assertEquals("ab12", refused[0].getString("keyId"))
        assertFalse(refused[1].has("keyId"))
    }

    @Test
    fun keyRotatedWritesBothKeyIdsAndSerial() {
        AuditLogger.logPolicyKeyRotated("ab12", "cd34", 2L)

        val rotated = entries(AuditOperationType.POLICY_KEY_ROTATED)
        assertEquals(1, rotated.size)
        assertTrue(rotated.single().success)
        val details = detailsOf(rotated.single())
        assertEquals("ab12", details.getString("fromKeyId"))
        assertEquals("cd34", details.getString("toKeyId"))
        assertEquals(2L, details.getLong("serial"))
        assertTrue(entries(AuditOperationType.POLICY_APPLIED).isEmpty())
    }

    @Test
    fun pinReplacedWritesBothKeyIdsSerialAndSource() {
        AuditLogger.logPolicyPinReplaced("ab12", "ef56", 3L, "MANAGED_CONFIGURATION")

        val replaced = entries(AuditOperationType.POLICY_PIN_REPLACED)
        assertEquals(1, replaced.size)
        assertTrue(replaced.single().success)
        val details = detailsOf(replaced.single())
        assertEquals("ab12", details.getString("fromKeyId"))
        assertEquals("ef56", details.getString("toKeyId"))
        assertEquals(3L, details.getLong("serial"))
        assertEquals("MANAGED_CONFIGURATION", details.getString("source"))
        assertTrue(entries(AuditOperationType.POLICY_KEY_ROTATED).isEmpty())
        assertTrue(entries(AuditOperationType.POLICY_APPLIED).isEmpty())
    }

    @Test
    fun originIsWrittenAsPeerOnlyWhenKnown() {
        AuditLogger.logPolicyApplied(7L, "example.org", "DESKTOP_PUSH", "ab12", origin = "0a0b")
        AuditLogger.logPolicyApplied(8L, "example.org", "USER_IMPORT", "ab12")
        AuditLogger.logPolicyRefused("LOW_SERIAL", "DESKTOP_PUSH", 4L, origin = "0a0b")
        AuditLogger.logPolicyRefused("LOW_SERIAL", "USER_IMPORT", 4L)

        val applied = entries(AuditOperationType.POLICY_APPLIED)
        assertEquals("0a0b", detailsOf(applied[0]).getString("peer"))
        assertFalse(detailsOf(applied[1]).has("peer"))
        val refused = entries(AuditOperationType.POLICY_REFUSED)
        assertEquals("0a0b", detailsOf(refused[0]).getString("peer"))
        assertFalse(detailsOf(refused[1]).has("peer"))
    }
}
