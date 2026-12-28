/*
 * Copyright (c) 2025 Jeremy Hahn
 * Copyright (c) 2025 Automate The Things, LLC
 *
 * This file is part of xKey.
 *
 * xKey is dual-licensed:
 *
 * 1. GNU Affero General Public License v3.0 (AGPL-3.0)
 *    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
 *
 * 2. Commercial License
 *    Contact licensing@automatethethings.com for commercial licensing options.
 */
package com.automatethethings.xkey.settings

import android.app.Application
import android.content.Context
import androidx.datastore.core.DataStore
import androidx.datastore.preferences.core.Preferences
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.core.stringPreferencesKey
import androidx.room.Room
import androidx.test.core.app.ApplicationProvider
import com.automatethethings.xkey.audit.AuditLogDao
import com.automatethethings.xkey.audit.AuditLogEntity
import com.automatethethings.xkey.audit.AuditLogger
import com.automatethethings.xkey.audit.AuditOperationType
import com.automatethethings.xkey.crypto.UserCancelledException
import com.automatethethings.xkey.storage.XKeyDatabase
import java.util.concurrent.atomic.AtomicReference
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.runBlocking
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/** Unit tests for [VaultSettingsRepository] over a real DataStore and a real audit log. */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36], application = Application::class)
class VaultSettingsTest {

    private val context: Context = ApplicationProvider.getApplicationContext()
    private val settings = VaultSettingsRepository(context)
    private lateinit var database: XKeyDatabase
    private lateinit var dao: AuditLogDao
    private val job = SupervisorJob()

    @Suppress("UNCHECKED_CAST")
    private fun <T> holder(name: String): AtomicReference<T?> =
        AuditLogger::class.java.getDeclaredField(name)
            .apply { isAccessible = true }
            .get(AuditLogger) as AtomicReference<T?>

    @Suppress("UNCHECKED_CAST")
    private val dataStore: DataStore<Preferences> =
        VaultSettingsRepository::class.java.getDeclaredField("dataStore")
            .apply { isAccessible = true }
            .get(settings) as DataStore<Preferences>

    @Before
    fun setUp() {
        database = Room.inMemoryDatabaseBuilder(context, XKeyDatabase::class.java)
            .allowMainThreadQueries()
            .setQueryExecutor { it.run() }
            .setTransactionExecutor { it.run() }
            .build()
        dao = database.auditLogDao()
        holder<AuditLogDao>("daoRef").set(dao)
        holder<CoroutineScope>("scopeRef").set(CoroutineScope(job + Dispatchers.Unconfined))
        runBlocking { dataStore.edit { it.clear() } }
    }

    @After
    fun tearDown() {
        holder<AuditLogDao>("daoRef").set(null)
        holder<CoroutineScope>("scopeRef").set(null)
        job.cancel()
        database.close()
    }

    private suspend fun changes(): List<AuditLogEntity> {
        job.children.toList().forEach { it.join() }
        return dao.getByOperationType(AuditOperationType.SETTINGS_CHANGED).sortedBy { it.id }
    }

    @Test
    fun `the check is off until the user turns it on, first with the device credential`() = runBlocking {
        assertEquals(VaultCheckMode.OFF, settings.secondCheck())
        assertEquals(VaultCheckMode.DEVICE_CREDENTIAL, VaultCheckMode.DEFAULT_KIND)
    }

    @Test
    fun `a change is applied first, then stored and recorded`() = runBlocking {
        for (mode in listOf(VaultCheckMode.BIOMETRIC, VaultCheckMode.DEVICE_CREDENTIAL, VaultCheckMode.OFF)) {
            val before = settings.secondCheck()
            val recorded = changes().size
            val applied = mutableListOf<VaultCheckMode>()

            settings.setSecondCheck(mode) {
                assertEquals(before, settings.secondCheck())
                assertEquals(recorded, changes().size)
                applied += it
            }

            assertEquals(listOf(mode), applied)
            assertEquals(mode, settings.secondCheck())
            val entry = changes().drop(recorded).single()
            assertTrue(entry.success)
            val details = JSONObject(checkNotNull(entry.details))
            assertEquals("passwordVaultCheck", details.getString("settingName"))
            assertEquals(mode.stored, details.getString("newValue"))
        }
    }

    @Test
    fun `a change that is not applied is neither stored nor recorded`() = runBlocking {
        settings.setSecondCheck(VaultCheckMode.BIOMETRIC) {}

        assertThrows(UserCancelledException::class.java) {
            runBlocking { settings.setSecondCheck(VaultCheckMode.OFF) { throw UserCancelledException() } }
        }

        assertEquals(VaultCheckMode.BIOMETRIC, settings.secondCheck())
        assertEquals(1, changes().size)
    }

    @Test
    fun `an unknown stored value is not off`() = runBlocking {
        dataStore.edit { it[stringPreferencesKey("second_check")] = "example" }

        assertEquals(VaultCheckMode.DEVICE_CREDENTIAL, settings.secondCheck())
    }
}
