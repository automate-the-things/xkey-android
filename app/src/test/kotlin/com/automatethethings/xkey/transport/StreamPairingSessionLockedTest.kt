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
package com.automatethethings.xkey.transport

import android.app.Application
import com.automatethethings.xkey.applock.AppLockState
import com.automatethethings.xkey.audit.AuditLogger
import com.automatethethings.xkey.lock.AppLock
import com.automatethethings.xkey.lock.LockReason
import com.automatethethings.xkey.password.PasswordRepository
import com.automatethethings.xkey.password.PasswordVault
import com.automatethethings.xkey.password.VaultAttempts
import com.automatethethings.xkey.password.VaultKeyring
import com.automatethethings.xkey.password.VaultUnlockLimits
import com.automatethethings.xkey.pin.FakeLockoutClock
import com.automatethethings.xkey.protocol.ErrorCodes
import com.automatethethings.xkey.storage.SealStore
import com.automatethethings.xkey.testing.releaseMocks
import com.automatethethings.xkey.testing.unlockAppLockForTest
import com.automatethethings.xkey.usb.PasswordStoreMethods
import com.automatethethings.xkey.usb.SealStoreMethods
import com.automatethethings.xkey.usb.UsbAccessoryServer
import io.mockk.coEvery
import io.mockk.coVerify
import io.mockk.confirmVerified
import io.mockk.every
import io.mockk.just
import io.mockk.mockk
import io.mockk.mockkObject
import io.mockk.runs
import io.mockk.verify
import kotlinx.coroutines.test.runTest
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/**
 * While the app is locked, the password and seal stores a USB desktop
 * reaches through the session's own method families refuse every method
 * but the status and lock ones with OPERATION_DENIED "phone app is locked",
 * before the store is read. Unlocked, they answer as before.
 *
 * Requests enter through [UsbAccessoryServer.handlePlaintext], the dispatch
 * a confirmed session runs, on a server wired as the service wires USB.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36], application = Application::class)
class StreamPairingSessionLockedTest {

    private lateinit var repository: PasswordRepository
    private lateinit var factors: VaultKeyring
    private lateinit var attempts: VaultAttempts
    private lateinit var sealStore: SealStore
    private lateinit var server: UsbAccessoryServer
    private var nextId = 1L

    @Before
    fun setUp() {
        repository = mockk(relaxed = true)
        coEvery { repository.get(any(), any()) } returns null
        factors = mockk(relaxed = true)
        coEvery { factors.list() } returns emptyList()
        sealStore = mockk(relaxed = true)
        attempts = mockk(relaxed = true)
        val vault = PasswordVault(attempts, { VaultUnlockLimits(5, 60) }, FakeLockoutClock()) { factors }
        vault.bind(ByteArray(32))
        server = UsbAccessoryServer(
            requestHandler = mockk(relaxed = true),
            storeMethods = listOf(PasswordStoreMethods(repository, vault), SealStoreMethods(sealStore))
        )
        unlockAppLockForTest()
    }

    @After
    fun tearDown() {
        AppLockState.requestsAllowedWhileLocked = false
        AppLock.resetForTest()
        releaseMocks()
    }

    @Test
    fun `locked, PasswordGet, PasswordList, PasswordStoreUnlock and SealStoreGet are refused unread`() = runTest {
        AppLock.machine.lock(LockReason.ACTION)

        for (method in listOf("PasswordGet", "PasswordList", "PasswordStoreUnlock", "SealStoreGet")) {
            assertRefused(method, call(method, """{"id":"entry-1","name":"seal-1","passphrase":"pass"}"""))
        }

        confirmVerified(repository, factors, attempts, sealStore)
    }

    @Test
    fun `locked, every store method but status and lock is refused`() = runTest {
        AppLock.machine.lock(LockReason.ACTION)

        for (method in REFUSED) {
            assertRefused(method, call(method, "{}"))
        }

        confirmVerified(repository, factors, attempts, sealStore)
    }

    @Test
    fun `locked, PasswordStoreStatus and SealStoreStatus are answered`() = runTest {
        AppLock.machine.lock(LockReason.ACTION)

        for (method in listOf("PasswordStoreStatus", "SealStoreStatus")) {
            val envelope = call(method)
            assertFalse("$method: unexpected error ${envelope.opt("error")}", envelope.has("error"))
            assertTrue("$method: result", envelope.get("result") is JSONObject)
        }
    }

    @Test
    fun `locked, PasswordStoreLock is not refused for the app lock`() = runTest {
        AppLock.machine.lock(LockReason.ACTION)

        val envelope = call("PasswordStoreLock")

        assertNotEquals(LOCKED, envelope.optJSONObject("error")?.optString("message"))
    }

    @Test
    fun `unlocked, PasswordGet reads the store as before`() = runTest {
        val envelope = call("PasswordGet", """{"id":"entry-1"}""")

        val error = envelope.getJSONObject("error")
        assertNotEquals(ErrorCodes.OPERATION_DENIED, error.getInt("code"))
        assertNotEquals(LOCKED, error.getString("message"))
        coVerify(exactly = 1) { repository.get("entry-1", any()) }
    }

    @Test
    fun `from process start, with no lock call, PasswordGet, PasswordList and SealStoreGet are refused unread`() = runTest {
        startProcess()

        for (method in listOf("PasswordGet", "PasswordList", "SealStoreGet")) {
            assertRefused(method, call(method, """{"id":"entry-1","name":"seal-1"}"""))
        }

        confirmVerified(repository, factors, attempts, sealStore)
    }

    @Test
    fun `from process start, PasswordStoreStatus is answered`() = runTest {
        startProcess()

        val envelope = call("PasswordStoreStatus")

        assertFalse("unexpected error ${envelope.opt("error")}", envelope.has("error"))
        assertTrue(envelope.get("result") is JSONObject)
    }

    @Test
    fun `from process start, after the first unlock PasswordGet reads the store as before`() = runTest {
        startProcess()
        assertRefused("PasswordGet", call("PasswordGet", """{"id":"entry-1"}"""))

        assertTrue(AppLock.machine.unlocked())
        val envelope = call("PasswordGet", """{"id":"entry-1"}""")

        val error = envelope.getJSONObject("error")
        assertNotEquals(ErrorCodes.OPERATION_DENIED, error.getInt("code"))
        assertNotEquals(LOCKED, error.getString("message"))
        coVerify(exactly = 1) { repository.get("entry-1", any()) }
    }

    @Test
    fun `locked, a policy that allows requests lets the password and seal reads through, audited`() = runTest {
        mockkObject(AuditLogger)
        every { AuditLogger.logLockedRequestAllowed(any()) } just runs
        AppLockState.requestsAllowedWhileLocked = true
        AppLock.machine.lock(LockReason.ACTION)

        for (method in READ_BY_POLICY) {
            val envelope = call(method, """{"id":"entry-1","name":"seal-1","passphrase":"pass"}""")
            assertNotEquals("$method", LOCKED, envelope.optJSONObject("error")?.optString("message"))
            verify(exactly = 1) { AuditLogger.logLockedRequestAllowed(method) }
        }
        coVerify(exactly = 1) { repository.get("entry-1", any()) }
    }

    @Test
    fun `locked, a policy that allows requests still refuses every write`() = runTest {
        AppLockState.requestsAllowedWhileLocked = true
        AppLock.machine.lock(LockReason.ACTION)

        for (method in REFUSED - READ_BY_POLICY.toSet()) {
            assertRefused(method, call(method, "{}"))
        }

        confirmVerified(repository, factors, attempts, sealStore)
    }

    @Test
    fun `locked, with the policy on, status methods are answered as before`() = runTest {
        AppLockState.requestsAllowedWhileLocked = true
        AppLock.machine.lock(LockReason.ACTION)

        for (method in listOf("PasswordStoreStatus", "SealStoreStatus")) {
            val envelope = call(method)
            assertFalse("$method: unexpected error ${envelope.opt("error")}", envelope.has("error"))
            assertTrue("$method: result", envelope.get("result") is JSONObject)
        }
    }

    /** The app lock as a new process finds it: a fresh machine, never locked or unlocked by a call. */
    private fun startProcess() {
        AppLock.resetForTest { 0L }
        assertTrue(AppLock.machine.isLocked)
        assertEquals(LockReason.START, AppLock.machine.lockReason)
    }

    private fun assertRefused(method: String, envelope: JSONObject) {
        assertFalse("$method: unexpected result", envelope.has("result"))
        val error = envelope.getJSONObject("error")
        assertEquals("$method code", ErrorCodes.OPERATION_DENIED, error.getInt("code"))
        assertEquals("$method message", LOCKED, error.getString("message"))
    }

    private suspend fun call(method: String, params: String? = null): JSONObject {
        val id = nextId++
        val paramsField = if (params == null) "" else ""","params":$params"""
        val request = """{"jsonrpc":"2.0","id":$id,"method":"$method"$paramsField}"""
        val answer = server.handlePlaintext(request.toByteArray(Charsets.UTF_8))
        val envelope = JSONObject(String(answer!!, Charsets.UTF_8))
        assertEquals("$method: id echoed", id, envelope.getLong("id"))
        return envelope
    }

    private companion object {
        const val LOCKED = "phone app is locked"

        val READ_BY_POLICY = listOf(
            PasswordStoreMethods.PASSWORD_GET,
            PasswordStoreMethods.PASSWORD_LIST,
            PasswordStoreMethods.PASSWORD_STORE_UNLOCK,
            SealStoreMethods.SEAL_STORE_GET,
            SealStoreMethods.SEAL_STORE_LIST,
        )

        val REFUSED = listOf(
            PasswordStoreMethods.PASSWORD_ADD,
            PasswordStoreMethods.PASSWORD_GET,
            PasswordStoreMethods.PASSWORD_LIST,
            PasswordStoreMethods.PASSWORD_UPDATE,
            PasswordStoreMethods.PASSWORD_DELETE,
            PasswordStoreMethods.PASSWORD_STORE_UNLOCK,
            PasswordStoreMethods.PASSWORD_GENERATE,
            SealStoreMethods.SEAL_STORE_PUT,
            SealStoreMethods.SEAL_STORE_GET,
            SealStoreMethods.SEAL_STORE_DELETE,
            SealStoreMethods.SEAL_STORE_LIST,
            SealStoreMethods.SEAL_STORE_RESEAL,
        )
    }
}
