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
package com.automatethethings.xkey.ble

import android.app.Application
import com.automatethethings.xkey.applock.LockWipeRegistry
import com.automatethethings.xkey.audit.AuditLogDao
import com.automatethethings.xkey.audit.AuditLogger
import com.automatethethings.xkey.crypto.AppSealKeyring
import com.automatethethings.xkey.lock.AppLock
import com.automatethethings.xkey.lock.AppSeal
import com.automatethethings.xkey.lock.LockReason
import com.automatethethings.xkey.lock.SealReason
import com.automatethethings.xkey.password.PasswordRepository
import com.automatethethings.xkey.password.PasswordStoreLockedException
import com.automatethethings.xkey.password.PasswordVault
import com.automatethethings.xkey.password.PasswordVaultCredential
import com.automatethethings.xkey.password.VaultAttempts
import com.automatethethings.xkey.password.VaultUnlockLimits
import com.automatethethings.xkey.pin.FakeLockoutClock
import com.automatethethings.xkey.pin.PinHasher
import com.automatethethings.xkey.protocol.ErrorCodes
import com.automatethethings.xkey.settings.PinSettingsData
import com.automatethethings.xkey.testing.releaseMocks
import com.automatethethings.xkey.testing.unlockAppLockForTest
import com.automatethethings.xkey.ui.FakeAndroidKeyStore
import com.automatethethings.xkey.usb.PasswordStoreMethods
import com.automatethethings.xkey.usb.UsbAccessoryServer
import com.automatethethings.xkey.usb.UsbAccessoryState
import io.mockk.coEvery
import io.mockk.coVerify
import io.mockk.every
import io.mockk.mockk
import java.io.File
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.cancel
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.UnconfinedTestDispatcher
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.withContext
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/**
 * A USB session's password vault is locked on each app lock: once unlocked
 * by the desktop, a lock leaves it locked, so the desktop must unlock it
 * again before any entry is read. An app seal locks it too, also when the
 * app is locked already. The wipe is registered for as long as
 * the session's server is open. When the session ends, on whichever path, the
 * wipe is dropped and the vault is closed for good.
 */
@OptIn(ExperimentalCoroutinesApi::class)
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36], application = Application::class)
class UsbVaultLockWipeTest {

    private lateinit var vault: PasswordVault
    private lateinit var repository: PasswordRepository

    @get:Rule
    val filesDir = TemporaryFolder()

    private val argon2id = PinHasher.generator

    /** Runs inside each derivation, so a test can act while an unlock is under way. */
    @Volatile
    private var duringDerivation: () -> Unit = {}

    /** The sessions [register] made, ended after the test: the seal's listeners outlive it otherwise. */
    private val registered = mutableListOf<UsbVaultLockWipe.Session>()

    @Before
    fun setUp() {
        LockWipeRegistry.clear()
        AppSealKeyring.uninstallForTest()
        AppSeal.resetForTest()
        unlockAppLockForTest()
        // The rule under test is the wipe, not the derivation: the passphrase itself is the key.
        PinHasher.generator = { _, input, out ->
            duringDerivation()
            input.copyInto(out)
        }
        vault = newVault()
        repository = mockk(relaxed = true)
        coEvery { repository.get(any(), any()) } returns null
    }

    /** A session's vault over the same files, bound to the same desktop. */
    private fun newVault(): PasswordVault = PasswordVault(
        VaultAttempts(File(filesDir.root, PasswordVault.ATTEMPTS_DIR)),
        { PinSettingsData().let { VaultUnlockLimits(it.maxPinAttempts, it.lockoutDurationSeconds) } },
        FakeLockoutClock()
    ) { PasswordVault.keyringOf(filesDir.root, it) }.apply { bind(ByteArray(32) { 7 }) }

    @After
    fun tearDown() {
        registered.forEach { it.end() }
        LockWipeRegistry.clear()
        auditHolder<AuditLogDao>("daoRef").set(null)
        auditHolder<CoroutineScope>("scopeRef").set(null)
        AppSealKeyring.uninstallForTest()
        AppSeal.resetForTest()
        FakeAndroidKeyStore.clear()
        AppLock.resetForTest()
        PinHasher.generator = argon2id
        releaseMocks()
    }

    @Test
    fun `an unlocked session vault is locked after wipeAll`() = runTest {
        unlockedVault()
        register()

        val failures = LockWipeRegistry.wipeAll()

        assertTrue(failures.isEmpty())
        assertFalse("the vault is locked", vault.isUnlocked())
    }

    @Test
    fun `after the wipe PasswordGet answers PASSWORD_STORE_LOCKED and no entry is read`() = runTest {
        unlockedVault()
        register()
        val server = UsbAccessoryServer(
            requestHandler = mockk(relaxed = true),
            storeMethods = listOf(PasswordStoreMethods(repository, vault))
        )

        LockWipeRegistry.wipeAll()
        // The app unlocks again; the desktop's vault stays locked until it unlocks it.
        val answer = server.handlePlaintext(
            """{"jsonrpc":"2.0","id":3,"method":"PasswordGet","params":{"id":"entry-1"}}"""
                .toByteArray(Charsets.UTF_8)
        )

        val error = JSONObject(String(answer!!, Charsets.UTF_8)).getJSONObject("error")
        assertEquals(ErrorCodes.PASSWORD_STORE_LOCKED, error.getInt("code"))
        coVerify(exactly = 0) { repository.get(any(), any()) }
    }

    @Test
    fun `a vault with no factor enrolled is wiped without a failure`() = runTest {
        register()

        val failures = LockWipeRegistry.wipeAll()

        assertTrue(failures.isEmpty())
        assertFalse(vault.isUnlocked())
    }

    @Test
    fun `the wipe is dropped when the session's server closes`() = runTest {
        unlockedVault()
        val state = MutableStateFlow<UsbAccessoryState>(UsbAccessoryState.Handshaking)
        val server = serverIn(state)
        assertSame(server, UsbVaultLockWipe.serve(vault, wipeScope()) { server })

        state.value = UsbAccessoryState.Connected("desktop")
        LockWipeRegistry.wipeAll()
        assertFalse("still registered while connected", vault.isUnlocked())

        vault.unlock(PasswordVaultCredential.Passphrase(PASSPHRASE))
        assertTrue(vault.isUnlocked())
        state.value = UsbAccessoryState.Disconnected

        assertFalse("locked by the close", vault.isUnlocked())
        assertTrue("dropped once the server closed", LockWipeRegistry.registeredNames().isEmpty())
        assertVaultClosed()
    }

    @Test
    fun `an unlock running when the server closes leaves the vault locked`() = runTest {
        val state = MutableStateFlow<UsbAccessoryState>(UsbAccessoryState.Connected("desktop"))
        assertEndedDuringUnlock {
            UsbVaultLockWipe.serve(vault, wipeScope()) { serverIn(state) }
            state.value = UsbAccessoryState.Error("read failed")
        }
    }

    @Test
    fun `an open that throws closes the vault, also during an unlock`() = runTest {
        assertEndedDuringUnlock {
            val thrown = runCatching {
                UsbVaultLockWipe.serve(vault, wipeScope()) { throw IllegalStateException("no accessory") }
            }.exceptionOrNull()
            assertEquals("no accessory", thrown?.message)
        }
    }

    @Test
    fun `an open that is refused closes the vault, also during an unlock`() = runTest {
        assertEndedDuringUnlock {
            assertNull(UsbVaultLockWipe.serve(vault, wipeScope()) { null })
        }
    }

    @Test
    fun `an open that is cancelled closes the vault, also during an unlock`() = runTest {
        assertEndedDuringUnlock {
            val opening = launch(UnconfinedTestDispatcher(testScheduler)) {
                UsbVaultLockWipe.serve(vault, wipeScope()) { awaitCancellation() }
            }
            opening.cancelAndJoin()
        }
    }

    @Test
    fun `a session whose scope is cancelled closes the vault, before or after the open`() = runTest {
        val state = MutableStateFlow<UsbAccessoryState>(UsbAccessoryState.Connected("desktop"))
        assertEndedDuringUnlock {
            val scope = wipeScope()
            UsbVaultLockWipe.serve(vault, scope) { serverIn(state) }
            scope.cancel()
        }

        vault = newVault()
        vault.unlock(PasswordVaultCredential.Passphrase(PASSPHRASE))
        val ended = wipeScope().apply { cancel() }
        UsbVaultLockWipe.serve(vault, ended) { serverIn(state) }
        assertFalse(vault.isUnlocked())
        assertVaultClosed()
    }

    @Test
    fun `each session registers under its own name`() = runTest {
        val first = register()
        val second = register()

        assertTrue(first.name != second.name)
        assertEquals(setOf(first.name, second.name), LockWipeRegistry.registeredNames())
    }

    @Test
    fun `sealing an app that is locked already wipes the vault`() = runTest {
        installSeal()
        unlockedVault()
        register()
        AppLock.machine.lock(LockReason.ACTION)
        vault.unlock(PasswordVaultCredential.Passphrase(PASSPHRASE))
        assertTrue(vault.isUnlocked())

        assertTrue(AppSeal.seal(SealReason.ACTION))

        assertFalse("the seal locks the vault", vault.isUnlocked())
        // A seal locks the vault, it does not close it: the session is still open.
        vault.unlock(PasswordVaultCredential.Passphrase(PASSPHRASE))
        assertTrue(vault.isUnlocked())
    }

    @Test
    fun `a seal during an unlock wipes at once and again after the unlock`() = runTest {
        installSeal()
        unlockedVault()
        register()
        duringDerivation = {
            AppSeal.seal(SealReason.TIMEOUT)
            assertFalse("wiped before the seal returned", vault.isUnlocked())
        }

        vault.unlock(PasswordVaultCredential.Passphrase(PASSPHRASE))
        // The vault serves one call at a time, so this one ends after the wipe that waited.
        assertTrue(vault.isLocked())

        assertFalse(vault.isUnlocked())
    }

    @Test
    fun `the seal no longer reaches a vault whose session ended, nor does an unseal wipe one`() = runTest {
        unlockedVault()
        register()
        installSeal()
        assertTrue("an unseal wipes nothing", vault.isUnlocked())
        registered.removeAt(0).end()

        val other = newVault()
        other.unlock(PasswordVaultCredential.Passphrase(PASSPHRASE))
        assertTrue(AppSeal.seal(SealReason.ACTION))

        assertTrue("no session holds this vault", other.isUnlocked())
        assertTrue(LockWipeRegistry.registeredNames().isEmpty())
        other.close()
    }

    /** Installs the app seal, unsealed. */
    private fun installSeal() {
        FakeAndroidKeyStore.install()
        FakeAndroidKeyStore.clear()
        auditHolder<AuditLogDao>("daoRef").set(mockk(relaxed = true))
        auditHolder<CoroutineScope>("scopeRef").set(CoroutineScope(Dispatchers.Unconfined))
        assertTrue(AppSeal.createAtLaunch(AppSealKeyring(filesDir.newFolder("app_seal"), bootCount = { 1 })))
    }

    @Suppress("UNCHECKED_CAST")
    private fun <T> auditHolder(name: String): AtomicReference<T?> =
        AuditLogger::class.java.getDeclaredField(name)
            .apply { isAccessible = true }
            .get(AuditLogger) as AtomicReference<T?>

    /** Runs [end] while an unlock with the right passphrase is under way: neither leaves the vault unlocked. */
    private suspend fun assertEndedDuringUnlock(end: suspend () -> Unit) {
        unlockedVault()
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1)
        duringDerivation = {
            entered.countDown()
            release.await(WAIT_SECONDS, TimeUnit.SECONDS)
        }
        coroutineScope {
            val unlock = async(Dispatchers.IO) {
                runCatching { vault.unlock(PasswordVaultCredential.Passphrase(PASSPHRASE)) }
            }
            try {
                assertTrue(withContext(Dispatchers.IO) { entered.await(WAIT_SECONDS, TimeUnit.SECONDS) })
                end()
                assertFalse("wiped without waiting for the unlock", vault.isUnlocked())
            } finally {
                release.countDown()
            }
            val refusal = unlock.await().exceptionOrNull()
            assertTrue("refused with $refusal", refusal is PasswordStoreLockedException)
        }
        duringDerivation = {}
        assertFalse(vault.isUnlocked())
        assertTrue(LockWipeRegistry.registeredNames().isEmpty())
        assertVaultClosed()
    }

    /** A closed vault takes no unlock, not even with the right passphrase. */
    private suspend fun assertVaultClosed() {
        val refusal = runCatching {
            vault.unlock(PasswordVaultCredential.Passphrase(PASSPHRASE))
        }.exceptionOrNull()
        assertTrue("refused with $refusal", refusal is PasswordStoreLockedException)
        assertFalse(vault.isUnlocked())
    }

    private fun serverIn(state: MutableStateFlow<UsbAccessoryState>): UsbAccessoryServer =
        mockk { every { this@mockk.state } returns state }

    private suspend fun unlockedVault() {
        vault.enroll(PasswordVaultCredential.Passphrase(PASSPHRASE))
        assertTrue(vault.isUnlocked())
    }

    private fun TestScope.register(): UsbVaultLockWipe.Session =
        UsbVaultLockWipe.register(vault, wipeScope()).also { registered += it }

    private fun TestScope.wipeScope(): CoroutineScope = CoroutineScope(UnconfinedTestDispatcher(testScheduler))

    private companion object {
        const val PASSPHRASE = "correct horse"
        const val WAIT_SECONDS = 20L
    }
}
