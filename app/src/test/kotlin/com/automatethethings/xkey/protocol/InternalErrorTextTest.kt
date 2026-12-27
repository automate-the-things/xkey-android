/*
 * Copyright (c) 2026 Jeremy Hahn
 * Copyright (c) 2026 Automate The Things, LLC
 *
 * This file is part of xkey-android.
 *
 * xkey-android is dual-licensed:
 *
 * 1. GNU Affero General Public License v3.0 (AGPL-3.0)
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
import com.automatethethings.xkey.settings.DeviceLookup
import com.automatethethings.xkey.settings.PairedDeviceData
import com.automatethethings.xkey.settings.PairedDeviceRepository
import com.automatethethings.xkey.storage.XKeyDatabase
import com.automatethethings.xkey.storage.dao.KeyDao
import com.automatethethings.xkey.storage.dao.KeyPolicyDao
import com.automatethethings.xkey.testing.ReleaseMocks
import io.mockk.coEvery
import io.mockk.every
import io.mockk.mockk
import io.mockk.mockkObject
import io.mockk.mockkStatic
import io.mockk.spyk
import io.mockk.verify
import java.io.File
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

/**
 * A request that fails with an unexpected exception is answered with the
 * fixed text "Internal error": the peer learns that the phone failed, and
 * the exception goes to the phone's log only.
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

    private lateinit var keyDao: KeyDao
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

        val context = mockk<Context>(relaxed = true)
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
            keystoreManager = mockk(relaxed = true),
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
    fun `no main source appends a detail to the internal error text`() {
        val offenders = mainSources().flatMap { (path, text) ->
            text.lines().mapIndexedNotNull { index, line ->
                "$path line ${index + 1}".takeIf { "Internal error: " in line }
            }
        }
        if (offenders.isNotEmpty()) fail("internal errors sent with a detail:\n" + offenders.joinToString("\n"))
    }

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
    }
}
