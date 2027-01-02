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

import android.app.KeyguardManager
import android.app.NotificationManager
import android.content.Context
import android.os.Looper
import android.os.SystemClock
import android.util.Log
import com.automatethethings.xkey.audit.AuditLogger
import com.automatethethings.xkey.crypto.AppDataKey
import com.automatethethings.xkey.crypto.AppSealKeyring
import com.automatethethings.xkey.crypto.AppSealedException
import com.automatethethings.xkey.crypto.KeystoreManager
import com.automatethethings.xkey.lock.AppLock
import com.automatethethings.xkey.lock.AppSeal
import com.automatethethings.xkey.lock.AppSealState
import com.automatethethings.xkey.lock.SealReason
import com.automatethethings.xkey.storage.XKeyDatabase
import com.automatethethings.xkey.storage.dao.KeyDao
import com.automatethethings.xkey.testing.releaseMocks
import com.automatethethings.xkey.testing.unlockAppLockForTest
import io.mockk.every
import io.mockk.mockk
import io.mockk.mockkObject
import io.mockk.mockkStatic
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.UnconfinedTestDispatcher
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.test.setMain
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.util.Collections
import java.util.concurrent.TimeUnit

/**
 * A sealed app serves no paired-desktop request: every method in the
 * handler's table is refused with OPERATION_DENIED ("App is sealed") before
 * its handler runs. The table is read from the handler itself, so a method
 * added later is covered without a change here. Once unsealed, each method
 * reaches its handler again, and an [AppSealedException] a handler meets
 * (the app sealed while it ran) is the same refusal.
 */
@OptIn(ExperimentalCoroutinesApi::class)
class RequestHandlerSealTest {

    private lateinit var handler: RequestHandler
    private lateinit var methods: Set<String>
    private val keyring = mockk<AppSealKeyring>()

    /** The methods whose stand-in handler ran, in order. */
    private val reached = Collections.synchronizedList(mutableListOf<String>())

    /** Methods whose stand-in throws [AppSealedException] instead of answering. */
    private val sealedMidway = mutableSetOf<String>()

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
        mockkStatic(Looper::class)
        every { Looper.getMainLooper() } returns mockk(relaxed = true)
        mockkStatic(SystemClock::class)
        every { SystemClock.elapsedRealtime() } returns 0L

        val keyDao = mockk<KeyDao>(relaxed = true)
        val database = mockk<XKeyDatabase>(relaxed = true)
        every { database.keyDao() } returns keyDao
        mockkObject(XKeyDatabase.Companion)
        every { XKeyDatabase.getInstance(any()) } returns database

        Dispatchers.setMain(UnconfinedTestDispatcher())

        val context = mockk<Context>(relaxed = true)
        every { context.getSystemService(Context.KEYGUARD_SERVICE) } returns mockk<KeyguardManager>(relaxed = true)
        every { context.getSystemService(NotificationManager::class.java) } returns mockk<NotificationManager>(relaxed = true)

        handler = RequestHandler(
            context = context,
            keystoreManager = mockk<KeystoreManager>(relaxed = true),
            biometricLauncher = null,
            sessionAuthManager = null,
            pairedDeviceRepository = null
        )
        methods = standInHandlers()

        AppSealKeyring.uninstallForTest()
        AppSealKeyring.install(keyring)
        // The app lock starts locked, and locked it refuses the lock-gated
        // methods; these cases are about the seal, so they run unlocked.
        unlockAppLockForTest()
    }

    @After
    fun tearDown() {
        AppSealKeyring.uninstallForTest()
        AppSeal.resetForTest()
        AppLock.resetForTest()
        Dispatchers.resetMain()
        releaseMocks()
    }

    /**
     * Swaps each handler in the table for one that records it ran, keeping
     * the table's methods; returns them. What is under test is the dispatch
     * in front of the table, not the handlers.
     */
    private fun standInHandlers(): Set<String> {
        val field = RequestHandler::class.java.getDeclaredField("handlers").apply { isAccessible = true }
        @Suppress("UNCHECKED_CAST")
        val table = field.get(handler) as Map<String, Any>
        val standIns: Map<String, suspend (Request) -> Response> = table.keys.associateWith { method ->
            val standIn: suspend (Request) -> Response = { request ->
                reached += request.method
                if (request.method in sealedMidway) throw AppSealedException()
                Response.success(request.id, JSONObject().put("ran", request.method))
            }
            standIn
        }
        field.set(handler, standIns)
        return table.keys
    }

    private fun sealed(on: Boolean) {
        every { keyring.dataKey } returns if (on) null else mockk<AppDataKey>()
    }

    private suspend fun call(method: String): Response =
        handler.handleRequest(Request.fromJson(JSONObject().put("id", 7).put("method", method).toString()))

    private fun assertRefused(method: String, response: Response) {
        assertNull("$method answered while sealed", response.result)
        assertEquals("$method: ${response.error}", ErrorCodes.OPERATION_DENIED, response.error?.code)
        assertEquals("App is sealed", response.error?.message)
    }

    @Test
    fun `the table is read`() {
        assertTrue("the handler table has the methods a desktop calls: $methods", methods.size > 20 && "ping" in methods)
    }

    @Test
    fun `sealed, every method in the table is refused before its handler runs`() = runTest {
        sealed(true)
        for (method in methods.sorted()) assertRefused(method, call(method))
        assertEquals("handlers reached while sealed", emptyList<String>(), reached.toList())
    }

    @Test
    fun `unsealed, every method in the table reaches its handler`() = runTest {
        sealed(false)
        for (method in methods.sorted()) {
            val response = call(method)
            assertNull("$method: ${response.error}", response.error)
            assertEquals(method, response.result?.getString("ran"))
        }
        assertEquals(methods.sorted(), reached.toList())
    }

    @Test
    fun `no keyring installed, every method reaches its handler as before`() = runTest {
        AppSealKeyring.uninstallForTest()
        for (method in methods.sorted()) assertNull("$method", call(method).error)
        assertEquals(methods.size, reached.size)
    }

    @Test
    fun `a request after the seal timeout is refused with no screen start or service tick between`() = runTest {
        var now = 1_000L
        var held: AppDataKey? = mockk()
        every { keyring.dataKey } answers { held }
        every { keyring.seal() } answers {
            held = null
            true
        }
        mockkObject(AuditLogger)
        every { AuditLogger.logAppSealed(any()) } returns Unit
        every { AuditLogger.logAppLocked(any()) } returns Unit
        AppLock.resetForTest(clock = { now })
        AppSeal.start(AppSealState(clock = { now }, bootCount = { 1 }))
        AppSeal.state.markUnsealed()
        AppSeal.sealTimeoutMs = TimeUnit.HOURS.toMillis(1)

        now += TimeUnit.MINUTES.toMillis(59)
        assertNull("served before the timeout", call("ping").error)
        now += TimeUnit.MINUTES.toMillis(2)
        assertRefused("ping", call("ping"))
        assertEquals("only the request before the timeout ran", listOf("ping"), reached.toList())
        assertNull("the seal dropped the data key", held)
        assertEquals(SealReason.TIMEOUT, AppSeal.state.reason)
    }

    @Test
    fun `a handler that finds the app sealed answers the same refusal`() = runTest {
        sealed(false)
        sealedMidway += "ping"
        assertRefused("ping", call("ping"))
        assertEquals(listOf("ping"), reached.toList())
    }
}
