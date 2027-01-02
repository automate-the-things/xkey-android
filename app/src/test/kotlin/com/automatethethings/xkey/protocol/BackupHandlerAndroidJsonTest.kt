// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Copyright (c) 2026 Jeremy Hahn
 * Copyright (c) 2026 Automate The Things, LLC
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
package com.automatethethings.xkey.protocol

import android.app.Application
import android.app.KeyguardManager
import android.app.NotificationManager
import android.content.Context
import com.automatethethings.xkey.audit.AuditLogDao
import com.automatethethings.xkey.audit.AuditLogEntity
import com.automatethethings.xkey.audit.AuditLogger
import com.automatethethings.xkey.audit.AuditOperationType
import com.automatethethings.xkey.crypto.KeystoreManager
import com.automatethethings.xkey.enterprise.withNoEnterprisePolicy
import com.automatethethings.xkey.storage.XKeyDatabase
import com.automatethethings.xkey.testing.releaseMocks
import com.automatethethings.xkey.testing.unlockAppLockForTest
import io.mockk.coEvery
import io.mockk.every
import io.mockk.mockk
import io.mockk.mockkObject
import java.io.File
import java.util.Base64
import java.util.concurrent.atomic.AtomicReference
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.UnconfinedTestDispatcher
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.test.setMain
import org.json.JSONException
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/**
 * `local.createBackup` and `local.restoreBackup` read through Android's own
 * `org.json`, whose `optString` gives the text "null" for a JSON null and the
 * text of a number, a boolean, an object or an array. The plain JVM tests use
 * another implementation, which gives the default for null.
 */
@OptIn(ExperimentalCoroutinesApi::class)
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36],application = Application::class)
class BackupHandlerAndroidJsonTest {

    @get:Rule
    val tmp = TemporaryFolder()

    private lateinit var handler: RequestHandler
    private val inserted = mutableListOf<AuditLogEntity>()

    @Suppress("UNCHECKED_CAST")
    private fun <T> holder(name: String): AtomicReference<T?> =
        AuditLogger::class.java.getDeclaredField(name)
            .apply { isAccessible = true }
            .get(AuditLogger) as AtomicReference<T?>

    @Before
    fun setUp() {
        val database = mockk<XKeyDatabase>(relaxed = true)
        mockkObject(XKeyDatabase.Companion)
        every { XKeyDatabase.getInstance(any()) } returns database

        Dispatchers.setMain(UnconfinedTestDispatcher())

        val dao = mockk<AuditLogDao>(relaxed = true)
        coEvery { dao.insert(any()) } answers {
            inserted += firstArg<AuditLogEntity>()
            inserted.size.toLong()
        }
        holder<AuditLogDao>("daoRef").set(dao)
        holder<CoroutineScope>("scopeRef").set(CoroutineScope(Dispatchers.Unconfined))

        val context = mockk<Context>(relaxed = true)
        every { context.filesDir } returns tmp.root
        every { context.applicationContext } returns context
        every { context.getSystemService(Context.KEYGUARD_SERVICE) } returns
            mockk<KeyguardManager>(relaxed = true)
        every { context.getSystemService(NotificationManager::class.java) } returns
            mockk<NotificationManager>(relaxed = true)

        handler = RequestHandler(
            context = context,
            keystoreManager = mockk<KeystoreManager>(relaxed = true),
            biometricLauncher = null,
            sessionAuthManager = null,
            pairedDeviceRepository = null,
            pinManager = mockk(relaxed = true)
        ).withNoEnterprisePolicy()
        // The app lock starts locked, and locked it refuses these requests.
        unlockAppLockForTest()
    }

    @After
    fun tearDown() {
        holder<AuditLogDao>("daoRef").set(null)
        holder<CoroutineScope>("scopeRef").set(null)
        Dispatchers.resetMain()
        releaseMocks()
    }

    @Test
    fun `the parser under test is Android's`() = assertParserIsAndroids()

    // -----------------------------------------------------------------
    // local.createBackup
    // -----------------------------------------------------------------

    @Test
    fun `createBackup with null backup_data is refused and stores nothing`() = runTest {
        assertCreateRefused("""{"backup_data":null}""")
    }

    @Test
    fun `createBackup with a number as backup_data is refused and stores nothing`() = runTest {
        // Four digits are valid base64.
        assertCreateRefused("""{"backup_data":1234}""")
    }

    @Test
    fun `createBackup with a boolean as backup_data is refused and stores nothing`() = runTest {
        // The text "true" is valid base64.
        assertCreateRefused("""{"backup_data":true}""")
    }

    @Test
    fun `createBackup with an object, an array, an empty or no backup_data is refused and stores nothing`() = runTest {
        for (params in listOf("""{"backup_data":{}}""", """{"backup_data":["AQID"]}""", """{"backup_data":""}""", "{}")) {
            assertCreateRefused(params)
        }
    }

    @Test
    fun `createBackup with a label that is no string answers as without a label`() = runTest {
        for (label in listOf("null", "7", "true", "{}", "[]")) {
            val result = call(MethodNames.LOCAL_CREATE_BACKUP, """{"backup_data":"AQID","label":$label}""")
                .getJSONObject("result")
            assertTrue(result.getBoolean("success"))
            assertTrue(result.getString("backup_id").isNotEmpty())
            assertFalse("label $label: $result", result.has("message"))
        }
    }

    @Test
    fun `createBackup with the quoted text null stores its three bytes`() = runTest {
        val id = createBackup("null")

        val result = call(MethodNames.LOCAL_RESTORE_BACKUP, """{"backup_id":"$id"}""").getJSONObject("result")
        assertEquals("null", result.getString("backup_data"))
        assertArrayEquals(Base64.getDecoder().decode("null"), Base64.getDecoder().decode(result.getString("backup_data")))
    }

    @Test
    fun `createBackup with data and a label answers with the label and records one entry`() = runTest {
        val result = call(MethodNames.LOCAL_CREATE_BACKUP, """{"backup_data":"AQID","label":"nightly"}""")
            .getJSONObject("result")

        assertTrue(result.getBoolean("success"))
        assertEquals("stored backup 'nightly'", result.getString("message"))
        val entry = inserted.single { it.operationType == AuditOperationType.BACKUP_CREATED }
        assertTrue(entry.success)
        val details = JSONObject(entry.details!!)
        assertEquals(result.getString("backup_id"), details.getString("backupId"))
        assertEquals(3, details.getInt("sizeBytes"))
    }

    // -----------------------------------------------------------------
    // local.restoreBackup
    // -----------------------------------------------------------------

    @Test
    fun `restoreBackup with a null, an empty or no id returns the latest backup`() = runTest {
        createBackup("AQ==")
        val latest = createBackup("Ag==")

        for (params in listOf("""{"backup_id":null}""", """{"backup_id":""}""", "{}")) {
            val response = call(MethodNames.LOCAL_RESTORE_BACKUP, params)
            assertFalse("$params: $response", response.has("error"))
            val result = response.getJSONObject("result")
            assertEquals(latest, result.getString("backup_id"))
            assertEquals("Ag==", result.getString("backup_data"))
        }
    }

    @Test
    fun `restoreBackup of an unknown id is refused`() = runTest {
        createBackup("AQ==")

        for (id in listOf("backup-unknown", "null")) {
            val response = call(MethodNames.LOCAL_RESTORE_BACKUP, """{"backup_id":"$id"}""")
            assertEquals(ErrorCodes.INVALID_PARAMS, errorCode(response))
        }
        assertNoEntry(AuditOperationType.BACKUP_RESTORED)
    }

    @Test
    fun `restoreBackup with an id that is no string is refused as an invalid parameter`() = runTest {
        createBackup("AQ==")

        for (id in listOf("7", "true", "{}", "[]")) {
            val response = call(MethodNames.LOCAL_RESTORE_BACKUP, """{"backup_id":$id}""")
            assertEquals(ErrorCodes.INVALID_PARAMS, errorCode(response))
            assertEquals("backup_id must be a string", response.getJSONObject("error").getString("message"))
        }
        assertNoEntry(AuditOperationType.BACKUP_RESTORED)
    }

    // -----------------------------------------------------------------

    private suspend fun assertCreateRefused(params: String) {
        val response = call(MethodNames.LOCAL_CREATE_BACKUP, params)
        assertFalse("$params: $response", response.has("result"))
        assertEquals(ErrorCodes.INVALID_PARAMS, errorCode(response))
        val stored = File(tmp.root, "backups").walk().filter { it.isFile }.toList()
        assertTrue("$params stored $stored", stored.isEmpty())
        assertNoEntry(AuditOperationType.BACKUP_CREATED)
    }

    private fun assertNoEntry(type: AuditOperationType) =
        assertTrue("$type recorded", inserted.none { it.operationType == type })

    private suspend fun createBackup(data: String): String =
        call(MethodNames.LOCAL_CREATE_BACKUP, """{"backup_data":"$data"}""")
            .getJSONObject("result").getString("backup_id")

    private suspend fun call(method: String, params: String): JSONObject {
        // Every test goes through here: it means nothing with another parser.
        assertParserIsAndroids()
        val request = """{"id":1,"method":"$method","params":$params}"""
        return JSONObject(String(handler.handleRawRequest(request.toByteArray(Charsets.UTF_8)), Charsets.UTF_8))
    }

    /** Android's JSONException is a checked exception; the other one is not. */
    private fun assertParserIsAndroids() {
        assertFalse(RuntimeException::class.java.isAssignableFrom(JSONException::class.java))
        assertEquals("null", JSONObject("""{"a":null}""").optString("a", ""))
    }

    private fun errorCode(response: JSONObject): Int = response.getJSONObject("error").getInt("code")
}
