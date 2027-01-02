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
import android.os.SystemClock
import android.util.Log
import com.automatethethings.xkey.applock.AppLockState
import com.automatethethings.xkey.applock.LockWipeRegistry
import com.automatethethings.xkey.audit.AuditLogger
import com.automatethethings.xkey.crypto.AppSealKeyring
import com.automatethethings.xkey.crypto.KeystoreManager
import com.automatethethings.xkey.lock.AppLock
import com.automatethethings.xkey.lock.AppSeal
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
import kotlinx.coroutines.test.UnconfinedTestDispatcher
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.test.setMain
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Before
import org.junit.Test

/**
 * A policy that allows requests while locked lets a paired desktop's
 * stored-secret reads reach their handlers while the app is locked, each
 * one audited. A backup stays refused, a sealed app refuses them all, and
 * key operations are served as before. With no policy, nothing changes.
 */
@OptIn(ExperimentalCoroutinesApi::class)
class AppLockPolicyRequestTest {

    private lateinit var handler: RequestHandler
    private val called = mutableListOf<String>()
    private val allowed = mutableListOf<String>()
    private val keyring = mockk<AppSealKeyring>()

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

        mockkStatic(SystemClock::class)
        every { SystemClock.elapsedRealtime() } returns 0L

        mockkStatic(Looper::class)
        every { Looper.getMainLooper() } returns mockk(relaxed = true)
        Dispatchers.setMain(UnconfinedTestDispatcher())

        mockkObject(AuditLogger)
        every { AuditLogger.logPolicyDenied(any(), any(), any(), any(), any(), any()) } returns Unit
        every { AuditLogger.logLockedRequestAllowed(any()) } answers { allowed += firstArg<String>() }
        every { AuditLogger.logAppSealed(any()) } returns Unit

        val database = mockk<XKeyDatabase>(relaxed = true)
        every { database.keyPolicyDao() } returns mockk<com.automatethethings.xkey.storage.dao.KeyPolicyDao>(relaxed = true) {
            coEvery { deletion(any()) } returns null
            // A key whose delete reported success: the deleted-key gate refuses it.
            coEvery { deletion(DELETED_KEY) } returns com.automatethethings.xkey.storage.entity.KeyDeletionEntity(
                keyId = DELETED_KEY,
                keyInstance = com.automatethethings.xkey.storage.KeyPolicyStore.NO_ROW,
                source = null
            )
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
            stubHandlers = (RequestHandler.LOCKED_REFUSED_METHODS + KEY_OPERATIONS)
                .associateWith<String, suspend (Request) -> Response> { _ ->
                    { request ->
                        called += request.method
                        Response.success(request.id, JSONObject().put("ok", true))
                    }
                }
        )
        handler.setConnectedDevicePublicKeyHex(PEER)
        AppSealKeyring.uninstallForTest()
        LockWipeRegistry.clear()
        unlockAppLockForTest()
    }

    @After
    fun tearDown() {
        AppLockState.requestsAllowedWhileLocked = false
        AppSealKeyring.uninstallForTest()
        AppSeal.resetForTest()
        AppLock.resetForTest { 0L }
        LockWipeRegistry.clear()
        Dispatchers.resetMain()
        releaseMocks()
    }

    @Test
    fun `locked with no policy, each read is refused as before`() = runTest {
        AppLock.machine.lock(LockReason.ACTION)

        for (method in READS) assertLocked(method, call(method))

        assertEquals(emptyList<String>(), called)
        assertEquals(emptyList<String>(), allowed)
    }

    @Test
    fun `locked, a policy that allows requests lets each read reach its handler`() = runTest {
        AppLockState.requestsAllowedWhileLocked = true
        AppLock.machine.lock(LockReason.ACTION)

        for (method in READS) assertNull("$method error", call(method).error)

        assertEquals(READS, called)
    }

    @Test
    fun `each read let through while locked is audited`() = runTest {
        AppLockState.requestsAllowedWhileLocked = true
        AppLock.machine.lock(LockReason.ACTION)

        for (method in READS) call(method)

        assertEquals(READS, allowed)
    }

    @Test
    fun `unlocked, a read is not audited as let through`() = runTest {
        AppLockState.requestsAllowedWhileLocked = true

        for (method in READS) assertNull("$method error", call(method).error)

        assertEquals(emptyList<String>(), allowed)
    }

    @Test
    fun `locked, a backup stays refused when the policy allows requests`() = runTest {
        AppLockState.requestsAllowedWhileLocked = true
        AppLock.machine.lock(LockReason.ACTION)

        assertLocked(MethodNames.LOCAL_CREATE_BACKUP, call(MethodNames.LOCAL_CREATE_BACKUP))

        assertEquals(emptyList<String>(), called)
        assertEquals(emptyList<String>(), allowed)
    }

    @Test
    fun `sealed, each read is refused even when the policy allows requests`() = runTest {
        every { keyring.dataKey } returns null
        AppSealKeyring.install(keyring)
        AppLockState.requestsAllowedWhileLocked = true
        AppLock.machine.lock(LockReason.ACTION)

        for (method in READS) {
            val response = call(method)
            assertEquals("$method code", ErrorCodes.OPERATION_DENIED, response.error?.code)
            assertEquals("$method message", "App is sealed", response.error?.message)
            assertNull("$method result", response.result)
        }

        assertEquals(emptyList<String>(), called)
        assertEquals(emptyList<String>(), allowed)
    }

    @Test
    fun `locked, key operations are served the same with or without the policy`() = runTest {
        AppLock.machine.lock(LockReason.ACTION)
        for (method in KEY_OPERATIONS) assertNull("$method error", call(method).error)

        AppLockState.requestsAllowedWhileLocked = true
        for (method in KEY_OPERATIONS) assertNull("$method error", call(method).error)

        assertEquals(KEY_OPERATIONS + KEY_OPERATIONS, called)
        assertEquals(emptyList<String>(), allowed)
    }

    @Test
    fun `locked, a read the policy allows but a later gate refuses is not audited`() = runTest {
        AppLockState.requestsAllowedWhileLocked = true
        AppLock.machine.lock(LockReason.ACTION)

        val response = call(MethodNames.LOCAL_OATH_GENERATE, JSONObject().put("keyId", DELETED_KEY))

        assertEquals("refused by the deleted-key gate", true, response.error != null)
        assertNull(response.result)
        assertEquals(emptyList<String>(), called)
        assertEquals(emptyList<String>(), allowed)
    }

    @Test
    fun `locked, a read the policy allows and that is served is audited exactly once`() = runTest {
        AppLockState.requestsAllowedWhileLocked = true
        AppLock.machine.lock(LockReason.ACTION)

        val response = call(MethodNames.LOCAL_OATH_GENERATE, JSONObject().put("keyId", "kept-key"))

        assertNull(response.error)
        assertEquals(listOf(MethodNames.LOCAL_OATH_GENERATE), called)
        assertEquals(listOf(MethodNames.LOCAL_OATH_GENERATE), allowed)
    }

    private fun assertLocked(method: String, response: Response) {
        assertEquals("$method code", ErrorCodes.OPERATION_DENIED, response.error?.code)
        assertEquals("$method message", "phone app is locked", response.error?.message)
        assertNull("$method result", response.result)
    }

    private suspend fun call(method: String, params: JSONObject = JSONObject()): Response {
        val request = Request(id = 7, method = method, params = params)
        return Response.fromJson(handler.handleRawRequest(request.toJson()))
    }

    private companion object {
        const val DELETED_KEY = "deleted-key"
        const val PEER = "0a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f9"

        val READS = listOf(
            MethodNames.LOCAL_OATH_LIST,
            MethodNames.LOCAL_OATH_GENERATE,
            MethodNames.LOCAL_SYNC_OATH,
            MethodNames.LOCAL_SYNC_PASSWORDS,
        )

        val KEY_OPERATIONS = listOf(
            "sign",
            MethodNames.LOCAL_SIGN,
            MethodNames.LOCAL_DECRYPT,
            MethodNames.LOCAL_SIGN_FIDO2_ASSERTION,
        )
    }
}
