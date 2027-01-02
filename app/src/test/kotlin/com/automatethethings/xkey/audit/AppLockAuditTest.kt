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
import com.automatethethings.xkey.lock.AppLock
import com.automatethethings.xkey.lock.LockReason
import com.automatethethings.xkey.storage.XKeyDatabase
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
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.util.concurrent.atomic.AtomicReference

/**
 * Each real lock writes one APP_LOCKED entry with its reason, each real
 * unlock one APP_UNLOCKED entry, and a lock while already locked writes
 * nothing.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36], application = Application::class)
class AppLockAuditTest {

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
    }

    @After
    fun tearDown() {
        holder<AuditLogDao>("daoRef").set(null)
        holder<CoroutineScope>("scopeRef").set(null)
        job.cancel()
        database.close()
        AppLock.resetForTest()
    }

    private fun entries(type: AuditOperationType): List<AuditLogEntity> = runBlocking {
        job.children.toList().forEach { (it as Job).join() }
        dao.getByOperationType(type).sortedBy { it.id }
    }

    private fun reasonOf(entry: AuditLogEntity): String =
        JSONObject(entry.details!!).getString("reason")

    @Test
    fun eachLockWritesOneAppLockedWithItsReason() {
        val machine = AppLock.machine
        machine.unlocked()
        machine.lock(LockReason.ACTION)
        machine.unlocked()
        machine.lock(LockReason.TILE)

        val locked = entries(AuditOperationType.APP_LOCKED)
        assertEquals(listOf("ACTION", "TILE"), locked.map(::reasonOf))
        assertTrue(locked.all { it.success })
    }

    @Test
    fun eachUnlockWritesOneAppUnlocked() {
        val machine = AppLock.machine
        machine.unlocked()
        machine.lock(LockReason.IDLE)
        machine.unlocked()

        val unlocked = entries(AuditOperationType.APP_UNLOCKED)
        assertEquals(2, unlocked.size)
        assertTrue(unlocked.all { it.success })
    }

    @Test
    fun aNoOpLockOrUnlockWritesNothing() {
        val machine = AppLock.machine
        // Starts locked: these locks change nothing.
        machine.lock(LockReason.ACTION)
        machine.screenOff()
        assertEquals(0, entries(AuditOperationType.APP_LOCKED).size)

        machine.unlocked()
        machine.unlocked()
        machine.lock(LockReason.SCREEN_OFF)
        machine.lock(LockReason.TILE)

        assertEquals(listOf("SCREEN_OFF"), entries(AuditOperationType.APP_LOCKED).map(::reasonOf))
        assertEquals(1, entries(AuditOperationType.APP_UNLOCKED).size)
    }
}
