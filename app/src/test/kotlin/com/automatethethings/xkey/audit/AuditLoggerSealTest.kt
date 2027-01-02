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

package com.automatethethings.xkey.audit

import android.app.Application
import androidx.room.Room
import androidx.test.core.app.ApplicationProvider
import com.automatethethings.xkey.crypto.AppSealKeyring
import com.automatethethings.xkey.lock.AppLock
import com.automatethethings.xkey.lock.AppSeal
import com.automatethethings.xkey.lock.SealReason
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
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.util.concurrent.atomic.AtomicReference

/**
 * Every seal writes one APP_SEALED event with its reason and every unseal one
 * APP_UNSEALED; a seal of an already sealed app writes nothing.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36], application = Application::class)
class AuditLoggerSealTest {

    @get:Rule
    val tmp = TemporaryFolder()

    private lateinit var database: XKeyDatabase
    private lateinit var dao: AuditLogDao
    private lateinit var keyring: AppSealKeyring
    private val job = SupervisorJob()

    @Suppress("UNCHECKED_CAST")
    private fun <T> holder(name: String): AtomicReference<T?> =
        AuditLogger::class.java.getDeclaredField(name)
            .apply { isAccessible = true }
            .get(AuditLogger) as AtomicReference<T?>

    @Before
    fun setUp() {
        FakeAndroidKeyStore.install()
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
        AppLock.resetForTest()
        AppSealKeyring.uninstallForTest()
        AppSeal.resetForTest()
        keyring = AppSealKeyring(tmp.newFolder("app_seal"), bootCount = { 1 })
        AppSeal.createAtLaunch(keyring)
    }

    @After
    fun tearDown() {
        holder<AuditLogDao>("daoRef").set(null)
        holder<CoroutineScope>("scopeRef").set(null)
        job.cancel()
        database.close()
        AppLock.resetForTest()
        AppSealKeyring.uninstallForTest()
        AppSeal.resetForTest()
        FakeAndroidKeyStore.clear()
    }

    private fun entries(type: AuditOperationType): List<AuditLogEntity> = runBlocking {
        job.children.toList().forEach { (it as Job).join() }
        dao.getByOperationType(type).sortedBy { it.id }
    }

    private fun reasonOf(entry: AuditLogEntity): String =
        JSONObject(entry.details!!).getString("reason")

    @Test
    fun eachSealWritesOneAppSealedWithItsReason() {
        AppSeal.seal(SealReason.ACTION)
        AppSeal.seal(SealReason.ACTION)
        AppSeal.unsealWith(keyring.unsealCipher())
        AppSeal.sealTimeoutMs = 0L
        AppSeal.checkTimeout()

        val sealed = entries(AuditOperationType.APP_SEALED)
        assertEquals(listOf("ACTION", "TIMEOUT"), sealed.map(::reasonOf))
        assertTrue(sealed.all { it.success })
    }

    @Test
    fun eachUnsealWritesOneAppUnsealed() {
        AppSeal.seal(SealReason.ACTION)
        AppSeal.unsealWith(keyring.unsealCipher())
        AppSeal.seal(SealReason.ACTION)
        AppSeal.unsealWith(keyring.unsealCipher())

        val unsealed = entries(AuditOperationType.APP_UNSEALED)
        assertEquals(2, unsealed.size)
        assertTrue(unsealed.all { it.success })
    }

    @Test
    fun directLoggerCallsWriteOneEventEach() {
        AuditLogger.logAppSealed("REBOOT")
        AuditLogger.logAppUnsealed()

        assertEquals(listOf("REBOOT"), entries(AuditOperationType.APP_SEALED).map(::reasonOf))
        assertEquals(1, entries(AuditOperationType.APP_UNSEALED).size)
    }
}
