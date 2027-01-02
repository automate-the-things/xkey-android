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

package com.automatethethings.xkey.protocol

import android.app.KeyguardManager
import android.app.NotificationManager
import android.content.Context
import android.os.Looper
import android.util.Log
import com.automatethethings.xkey.crypto.KeystoreManager
import com.automatethethings.xkey.settings.DeviceLookup
import com.automatethethings.xkey.settings.PairedDeviceData
import com.automatethethings.xkey.settings.PairedDeviceRepository
import com.automatethethings.xkey.storage.FakeKeyPolicyTables
import com.automatethethings.xkey.storage.KeyMaterial
import com.automatethethings.xkey.storage.KeyPolicyStore
import com.automatethethings.xkey.storage.XKeyDatabase
import com.automatethethings.xkey.storage.dao.KeyDao
import com.automatethethings.xkey.storage.dao.KeyPolicyDao
import com.automatethethings.xkey.storage.entity.KeyDeletionEntity
import com.automatethethings.xkey.storage.keyMaterialDeleter
import com.automatethethings.xkey.testing.ReleaseMocks
import io.mockk.coEvery
import io.mockk.every
import io.mockk.mockk
import io.mockk.mockkObject
import io.mockk.mockkStatic
import io.mockk.spyk
import io.mockk.verify
import java.io.File
import java.io.IOException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.UnconfinedTestDispatcher
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.test.setMain
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

/**
 * A request that fails with an unexpected exception is answered with the
 * fixed text "Internal error": the peer learns that the phone failed, and
 * the exception goes to the phone's log only. A known refusal keeps a fixed
 * text of its own, which carries nothing of the exception either.
 *
 * This drives the real [RequestHandler] through [RequestHandler.handleRawRequest],
 * the entry every transport uses, with only its Android edges mocked, as in
 * [GenerationEchoTest]. The answer the BLE server builds itself is covered by
 * GattServerGenerationEchoTest.
 */
@OptIn(ExperimentalCoroutinesApi::class)
class InternalErrorTextTest {

    @get:Rule
    val releaseMocks = ReleaseMocks()

    @get:Rule
    val files = TemporaryFolder()

    private lateinit var keyDao: KeyDao
    private lateinit var keystore: KeystoreManager
    private lateinit var handler: RequestHandler

    @Before
    fun setUp() {
        mockkStatic(Log::class)
        every { Log.v(any(), any<String>()) } returns 0
        every { Log.d(any(), any<String>()) } returns 0
        every { Log.i(any(), any<String>()) } returns 0
        every { Log.w(any(), any<String>()) } returns 0
        every { Log.e(any(), any<String>()) } returns 0
        every { Log.w(any(), any<String>(), any()) } returns 0
        every { Log.e(any(), any<String>(), any()) } returns 0

        // BiometricNotificationHelper builds a Handler on the main looper.
        mockkStatic(Looper::class)
        every { Looper.getMainLooper() } returns mockk(relaxed = true)

        keyDao = mockk(relaxed = true)
        val database = mockk<XKeyDatabase>(relaxed = true)
        // No key has a pending deletion.
        every { database.keyPolicyDao() } returns mockk<KeyPolicyDao>(relaxed = true) {
            coEvery { deletion(any()) } returns null
        }
        every { database.keyDao() } returns keyDao
        mockkObject(XKeyDatabase.Companion)
        every { XKeyDatabase.getInstance(any()) } returns database

        Dispatchers.setMain(UnconfinedTestDispatcher())

        keystore = mockk(relaxed = true)
        val context = mockk<Context>(relaxed = true)
        every { context.filesDir } returns files.root
        every { context.getSystemService(Context.KEYGUARD_SERVICE) } returns
            mockk<KeyguardManager>(relaxed = true)
        every { context.getSystemService(NotificationManager::class.java) } returns
            mockk<NotificationManager>(relaxed = true)

        val pairedDevices = mockk<PairedDeviceRepository> {
            every { lookupDevice(PEER) } returns DeviceLookup.Paired(
                mockk<PairedDeviceData>(relaxed = true) {
                    every { requireAttestationForKeyUse } returns false
                }
            )
        }
        handler = RequestHandler(
            context = context,
            keystoreManager = keystore,
            biometricLauncher = null,
            sessionAuthManager = null,
            pairedDeviceRepository = pairedDevices
        )
        // Key-use methods answer only a paired desktop.
        handler.setConnectedDevicePublicKeyHex(PEER)
    }

    @After
    fun tearDown() {
        Dispatchers.resetMain()
    }

    @Test
    fun `a method that throws is answered with the fixed text`() = runTest {
        val thrown = IllegalStateException(DETAIL)
        coEvery { keyDao.getByKeyId("boom") } throws thrown

        assertFixedInternalError(handler, thrown)
    }

    /** What [RequestHandler.handleRequest] itself lets through ends in the last catch of the raw entry. */
    @Test
    fun `a request that fails outside its method is answered with the fixed text`() = runTest {
        val thrown = IllegalStateException(DETAIL)
        val failing = spyk(handler)
        coEvery { failing.handleRequest(any()) } throws thrown

        assertFixedInternalError(failing, thrown)
    }

    @Test
    fun `a request refused for an unfinished delete is told to try again`() = runTest {
        coEvery { keyDao.getByKeyId("boom") } throws KeyPolicyStore.DeletionPendingException("boom")

        assertRefused("local.getPublicKey", "\"keyId\":\"boom\"", ErrorCodes.INTERNAL_ERROR, DELETION_PENDING)
    }

    /** This handler answers its own failures, so the refusal has to get past it. */
    @Test
    fun `a shared key under an id whose delete is unfinished is told to try again`() = runTest {
        val tables = useTables()
        tables.deletions.value = mapOf("boom" to KeyDeletionEntity("boom", 1L, "android", "old"))
        mockkStatic("com.automatethethings.xkey.storage.KeyDeletionReplayKt")
        every { keyMaterialDeleter(any(), any(), any(), any()) } returns object : KeyMaterial {
            override suspend fun generation(held: KeyPolicyStore.KeyMaterialHeld, source: String?) = "old"
            override suspend fun delete(held: KeyPolicyStore.KeyMaterialHeld, tombstone: KeyDeletionEntity): Boolean =
                throw IOException(DETAIL)
        }

        assertRefused(
            "local.shareSymmetric",
            "\"key_id\":\"boom\",\"wrapped_key\":\"AAAA\"",
            ErrorCodes.INTERNAL_ERROR,
            DELETION_PENDING
        )
        assertTrue("the delete is still owed", "boom" in tables.deletions.value)
    }

    /** The id names an internal key only by the time the delete holds the key's lock. */
    @Test
    fun `a delete refused under the lock for an internal key keeps its own text`() = runTest {
        val tables = useTables()
        coEvery { keyDao.getByKeyId("boom") } returns null
        every { keystore.userKeyGeneration("boom") } returns emptyMap()
        every { keystore.softwareKeys().generation("boom") } returns null
        every { keystore.holdsInternalKey("boom") } returnsMany listOf(false, true)

        assertRefused(
            "local.deleteKey",
            "\"keyId\":\"boom\"",
            ErrorCodes.OPERATION_DENIED,
            "This key is not a user key; not deleted"
        )
        verify(exactly = 2) { keystore.holdsInternalKey("boom") }
        assertTrue("nothing is recorded as deleted", tables.deletions.value.isEmpty())
    }

    /**
     * The scan reads single lines and knows the usual ways to write a longer
     * text. It does not prove that no detail is ever added by other means,
     * for example through a variable or on the next line.
     */
    @Test
    fun `no main source appends a detail to the internal error text`() {
        val offenders = mainSources().flatMap { (path, text) ->
            text.lines().mapIndexedNotNull { index, line ->
                "$path line ${index + 1}".takeIf { addsDetailToInternalError(line) }
            }
        }
        if (offenders.isNotEmpty()) fail("internal errors sent with a detail:\n" + offenders.joinToString("\n"))
    }

    @Test
    fun `the scan for the internal error text finds a detail in any form`() {
        val withDetail = listOf(
            "message = \"Internal error: \${e.message}\"",
            "message = \"Internal error - \${e.message}\"",
            "message = \"Internal error (\$code)\"",
            "message = \"Internal error\$detail\"",
            "message = \"Internal error \" + e.message",
            "message = \"Internal error\" + e.message",
            "message = \"\$INTERNAL_ERROR_TEXT: \${e.message}\"",
            "message = \"\${INTERNAL_ERROR_TEXT}: \${e.message}\"",
            "message = \"Failed, \$INTERNAL_ERROR_TEXT\"",
            "message = INTERNAL_ERROR_TEXT + e.message",
            "message = INTERNAL_ERROR_TEXT+e.message"
        )
        val plain = listOf(
            "internal const val INTERNAL_ERROR_TEXT = \"Internal error\"",
            "import com.automatethethings.xkey.protocol.INTERNAL_ERROR_TEXT",
            "message = INTERNAL_ERROR_TEXT,",
            "Response.error(request.id, ErrorCodes.INTERNAL_ERROR, INTERNAL_ERROR_TEXT)",
            "SCAN_FAILED_INTERNAL_ERROR -> \"Internal error\"",
            "AdvertiseError.INTERNAL_ERROR to \"Internal error\""
        )

        assertEquals("lines with a detail", withDetail, withDetail.filter(::addsDetailToInternalError))
        assertEquals("plain lines", emptyList<String>(), plain.filter(::addsDetailToInternalError))
    }

    /** Whether [line] writes the internal error text, as a literal or by its constant, with something added. */
    private fun addsDetailToInternalError(line: String): Boolean =
        "Internal error: " in line || INTERNAL_ERROR_WITH_DETAIL.any { it.containsMatchIn(line) }

    /** Asserts [target] answers with the internal error alone, and logs [thrown] itself. */
    private suspend fun assertFixedInternalError(target: RequestHandler, thrown: Exception) {
        val answer = String(
            target.handleRawRequest(
                """{"id":6,"generation":47,"method":"local.getPublicKey","params":{"keyId":"boom"}}""".toByteArray()
            ),
            Charsets.UTF_8
        )

        val json = JSONObject(answer)
        val error = json.getJSONObject("error")
        assertEquals(ErrorCodes.INTERNAL_ERROR, error.getInt("code"))
        assertEquals("Internal error", error.getString("message"))
        assertFalse("the exception's text is in $answer", DETAIL in answer)
        assertEquals(6, json.getInt("id"))
        assertEquals(47, json.getInt("generation"))
        verify(exactly = 1) { Log.e(any(), any<String>(), thrown) }
    }

    /** Puts the handler's policy store on in-memory tables, and returns them. */
    private fun useTables(): FakeKeyPolicyTables {
        val tables = FakeKeyPolicyTables()
        mockkObject(KeyPolicyStore.Companion)
        every { KeyPolicyStore.of(any(), any(), any()) } answers { tables.store() }
        return tables
    }

    /** Asserts [method] is answered with [code] and exactly [text], which names neither the key nor the exception. */
    private suspend fun assertRefused(method: String, params: String, code: Int, text: String) {
        val answer = String(
            handler.handleRawRequest(
                """{"id":8,"generation":48,"method":"$method","params":{$params}}""".toByteArray()
            ),
            Charsets.UTF_8
        )

        val json = JSONObject(answer)
        val error = json.getJSONObject("error")
        assertEquals(text, error.getString("message"))
        assertEquals(code, error.getInt("code"))
        assertFalse("the key id is in $answer", "boom" in answer)
        assertFalse("the exception's text is in $answer", DETAIL in answer)
        assertEquals(8, json.getInt("id"))
        assertEquals(48, json.getInt("generation"))
    }

    /** Each main Kotlin source as (path under the xkey package, text). */
    private fun mainSources(): List<Pair<String, String>> {
        val rel = "src/main/kotlin/com/automatethethings/xkey"
        val root = listOf(File(rel), File("app/$rel")).firstOrNull { it.isDirectory }
            ?: error("$rel not found from ${File(".").absolutePath}")
        val sources = root.walkTopDown()
            .filter { it.isFile && it.extension == "kt" }
            .map { it.relativeTo(root).invariantSeparatorsPath to it.readText() }
            .toList()
        assertTrue("no main sources found; is the scan stale?", sources.size > 50)
        assertTrue(
            "Handler.kt is gone; is the scan stale?",
            sources.any { (path, _) -> path == "protocol/Handler.kt" }
        )
        return sources
    }

    private companion object {
        const val PEER = "aa01"
        const val DETAIL = "database closed"
        const val DELETION_PENDING = "An earlier delete of this key is not finished; try again"

        val INTERNAL_ERROR_WITH_DETAIL = listOf(
            // A literal that goes on after the text, or has something appended.
            Regex(""""Internal error(?!")"""),
            Regex(""""Internal error"\s*\+"""),
            // The constant in a template, or with something appended.
            Regex("""[$](?:\{[^}]*)?\bINTERNAL_ERROR_TEXT\b"""),
            Regex("""\bINTERNAL_ERROR_TEXT\s*\+""")
        )
    }
}
