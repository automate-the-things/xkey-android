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

package com.automatethethings.xkey.protocol

import android.app.KeyguardManager
import android.app.NotificationManager
import android.content.Context
import android.os.Looper
import android.util.Log
import com.automatethethings.xkey.applock.AppLockState
import com.automatethethings.xkey.applock.LockWipeRegistry
import com.automatethethings.xkey.audit.AuditLogger
import com.automatethethings.xkey.crypto.KeystoreManager
import com.automatethethings.xkey.lock.AppLock
import com.automatethethings.xkey.lock.LockReason
import com.automatethethings.xkey.storage.XKeyDatabase
import com.automatethethings.xkey.testing.releaseMocks
import com.automatethethings.xkey.testing.unlockAppLockForTest
import io.mockk.coEvery
import io.mockk.every
import io.mockk.mockk
import io.mockk.mockkObject
import io.mockk.mockkStatic
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.launch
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

/**
 * While the app is locked, a paired desktop's request that reads stored
 * secrets (OATH list and codes, OATH and password sync, a backup) is refused
 * with OPERATION_DENIED "phone app is locked" before its handler runs. Key
 * operations (sign, decrypt, FIDO2) are not refused: they keep their per-use
 * prompt. Unlocked, every request reaches its handler as before.
 *
 * Each method's handler is replaced by a stub that records the call, so
 * "never called" is observed directly; the dispatcher in front of it is the
 * real one, built as in [PolicyDeniedAuditTest].
 */
@OptIn(ExperimentalCoroutinesApi::class)
class AppLockedRequestTest {

    private lateinit var handler: RequestHandler
    private val called = mutableListOf<String>()
    private val denials = mutableListOf<String>()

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
        Dispatchers.setMain(UnconfinedTestDispatcher())

        mockkObject(AuditLogger)
        every { AuditLogger.logPolicyDenied(any(), any(), any(), any(), any(), any()) } answers {
            // The refusal reason.
            denials += arg<String>(4)
        }

        val database = mockk<XKeyDatabase>(relaxed = true)
        every { database.keyPolicyDao() } returns mockk<com.automatethethings.xkey.storage.dao.KeyPolicyDao>(relaxed = true) {
            coEvery { deletion(any()) } returns null
        }
        mockkObject(XKeyDatabase.Companion)
        every { XKeyDatabase.getInstance(any()) } returns database

        val context = mockk<Context>(relaxed = true)
        every { context.getSystemService(Context.KEYGUARD_SERVICE) } returns
            mockk<KeyguardManager>(relaxed = true)
        every { context.getSystemService(NotificationManager::class.java) } returns
            mockk<NotificationManager>(relaxed = true)

        handler = RequestHandler.withStandIns(
            context = context,
            keystoreManager = mockk<KeystoreManager>(relaxed = true),
            biometricLauncher = null,
            sessionAuthManager = null,
            stubHandlers = (REFUSED + SERVED).associateWith<String, suspend (Request) -> Response> { _ ->
                { request ->
                    called += request.method
                    Response.success(request.id, JSONObject().put("ok", true))
                }
            }
        )
        handler.setConnectedDevicePublicKeyHex(PEER)
        LockWipeRegistry.clear()
        unlockAppLockForTest()
    }

    @After
    fun tearDown() {
        AppLock.resetForTest { 0L }
        LockWipeRegistry.clear()
        Dispatchers.resetMain()
        releaseMocks()
    }

    @Test
    fun `locked, each stored-secret read is refused and its handler never runs`() = runTest {
        AppLock.machine.lock(LockReason.ACTION)

        for (method in REFUSED) {
            val response = call(method)
            assertEquals("$method code", ErrorCodes.OPERATION_DENIED, response.error?.code)
            assertEquals("$method message", "phone app is locked", response.error?.message)
            assertNull("$method result", response.result)
        }

        assertEquals(emptyList<String>(), called)
        assertEquals("each refusal is audited as a policy denial", REFUSED.size, denials.size)
        assertTrue(denials.all { it == "phone app is locked" })
    }

    @Test
    fun `unlocked, the same requests reach their handlers`() = runTest {
        for (method in REFUSED) {
            val response = call(method)
            assertNull("$method error", response.error)
        }

        assertEquals(REFUSED, called)
        assertEquals(emptyList<String>(), denials)
    }

    @Test
    fun `locked, sign, decrypt and FIDO2 requests still reach their handlers`() = runTest {
        AppLock.machine.lock(LockReason.ACTION)

        for (method in SERVED) {
            val response = call(method)
            assertNull("$method error", response.error)
        }

        assertEquals(SERVED, called)
    }

    @Test
    fun `the app lock's lock refuses desktop reads and wipes, and its unlock lifts the refusal`() = runTest {
        var wipes = 0
        LockWipeRegistry.register("test") { wipes++ }
        // As the app collects it at start-up.
        backgroundScope.launch(UnconfinedTestDispatcher(testScheduler)) {
            LockWipeRegistry.wipeOnEachLock(AppLockState.locked)
        }

        assertTrue(AppLock.machine.lock(LockReason.ACTION))
        testScheduler.runCurrent()

        val refused = call(MethodNames.LOCAL_OATH_LIST)
        assertEquals(ErrorCodes.OPERATION_DENIED, refused.error?.code)
        assertEquals("phone app is locked", refused.error?.message)
        assertEquals("the lock ran the registered wipe", 1, wipes)
        assertEquals(emptyList<String>(), called)

        assertTrue(AppLock.machine.unlocked())
        testScheduler.runCurrent()

        assertNull(call(MethodNames.LOCAL_OATH_LIST).error)
        assertEquals(listOf(MethodNames.LOCAL_OATH_LIST), called)
        assertEquals("an unlock wipes nothing", 1, wipes)
    }

    @Test
    fun `from process start, with no lock call, each stored-secret read is refused and its handler never runs`() = runTest {
        startProcess()

        for (method in RequestHandler.LOCKED_REFUSED_METHODS) {
            val response = call(method)
            assertEquals("$method code", ErrorCodes.OPERATION_DENIED, response.error?.code)
            assertEquals("$method message", "phone app is locked", response.error?.message)
            assertNull("$method result", response.result)
        }

        assertEquals(emptyList<String>(), called)
    }

    @Test
    fun `from process start, the first unlock lets the same requests reach their handlers`() = runTest {
        startProcess()
        assertEquals(ErrorCodes.OPERATION_DENIED, call(MethodNames.LOCAL_OATH_LIST).error?.code)

        assertTrue(AppLock.machine.unlocked())

        for (method in RequestHandler.LOCKED_REFUSED_METHODS) {
            assertNull("$method error", call(method).error)
        }
        assertEquals(RequestHandler.LOCKED_REFUSED_METHODS.toList(), called)
    }

    /** The app lock as a new process finds it: a fresh machine, never locked or unlocked by a call. */
    private fun startProcess() {
        AppLock.resetForTest { 0L }
        assertTrue(AppLockState.isLocked)
        assertEquals(LockReason.START, AppLock.machine.lockReason)
    }

    @Test
    fun `the refused set is exactly the stored-secret reads`() {
        assertEquals(REFUSED.toSet(), RequestHandler.LOCKED_REFUSED_METHODS)
    }

    private suspend fun call(method: String): Response {
        val request = Request(id = 7, method = method, params = JSONObject())
        return Response.fromJson(handler.handleRawRequest(request.toJson()))
    }

    private companion object {
        const val PEER = "0a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f9"

        val REFUSED = listOf(
            MethodNames.LOCAL_OATH_LIST,
            MethodNames.LOCAL_OATH_GENERATE,
            MethodNames.LOCAL_SYNC_OATH,
            MethodNames.LOCAL_SYNC_PASSWORDS,
            MethodNames.LOCAL_CREATE_BACKUP,
        )

        val SERVED = listOf(
            "sign",
            MethodNames.LOCAL_SIGN,
            MethodNames.LOCAL_DECRYPT,
            MethodNames.LOCAL_SIGN_FIDO2_ASSERTION,
        )
    }
}
