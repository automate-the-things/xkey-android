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
package com.automatethethings.xkey.ble

import android.app.Application
import com.automatethethings.xkey.applock.LockWipeRegistry
import com.automatethethings.xkey.lock.AppLock
import com.automatethethings.xkey.password.PassphraseHasher
import com.automatethethings.xkey.password.PasswordRepository
import com.automatethethings.xkey.password.PasswordVault
import com.automatethethings.xkey.password.PasswordVaultCredential
import com.automatethethings.xkey.password.PasswordVaultFactorRecord
import com.automatethethings.xkey.password.PasswordVaultFactorStore
import com.automatethethings.xkey.password.VaultUnlockAttemptStore
import com.automatethethings.xkey.password.VaultUnlockLimits
import com.automatethethings.xkey.pin.FakeLockoutClock
import com.automatethethings.xkey.protocol.ErrorCodes
import com.automatethethings.xkey.settings.PinSettingsData
import com.automatethethings.xkey.settings.VaultUnlockAttempts
import com.automatethethings.xkey.testing.releaseMocks
import com.automatethethings.xkey.testing.unlockAppLockForTest
import com.automatethethings.xkey.usb.PasswordStoreMethods
import com.automatethethings.xkey.usb.UsbAccessoryServer
import com.automatethethings.xkey.usb.UsbAccessoryState
import io.mockk.coEvery
import io.mockk.coVerify
import io.mockk.every
import io.mockk.mockk
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.UnconfinedTestDispatcher
import kotlinx.coroutines.test.runTest
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.security.MessageDigest

/**
 * A USB session's password vault is locked on each app lock: once unlocked
 * by the desktop, a lock leaves it locked, so the desktop must unlock it
 * again before any entry is read. The wipe is registered for as long as
 * the session's server is open and dropped when it closes.
 */
@OptIn(ExperimentalCoroutinesApi::class)
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34], application = Application::class)
class UsbVaultLockWipeTest {

    private lateinit var vault: PasswordVault
    private lateinit var repository: PasswordRepository

    private class InMemoryFactorStore : PasswordVaultFactorStore {
        val records = mutableListOf<PasswordVaultFactorRecord>()
        override suspend fun list(): List<PasswordVaultFactorRecord> = records.toList()
        override suspend fun add(record: PasswordVaultFactorRecord) {
            records += record
        }
    }

    private class InMemoryAttemptStore : VaultUnlockAttemptStore {
        var counter = VaultUnlockAttempts()
        override suspend fun limits(): VaultUnlockLimits =
            PinSettingsData().let { VaultUnlockLimits(it.maxPinAttempts, it.lockoutDurationSeconds) }
        override suspend fun read(): VaultUnlockAttempts = counter
        override suspend fun write(attempts: VaultUnlockAttempts) {
            counter = attempts
        }
    }

    @Before
    fun setUp() {
        LockWipeRegistry.clear()
        unlockAppLockForTest()
        vault = PasswordVault(InMemoryFactorStore(), InMemoryAttemptStore(), PassphraseHasher { passphrase, salt ->
            MessageDigest.getInstance("SHA-256").run {
                update(salt)
                digest(passphrase.toByteArray(Charsets.UTF_8))
            }
        }, clock = FakeLockoutClock())
        repository = mockk(relaxed = true)
        coEvery { repository.get(any(), any()) } returns null
    }

    @After
    fun tearDown() {
        LockWipeRegistry.clear()
        AppLock.resetForTest()
        releaseMocks()
    }

    @Test
    fun `an unlocked session vault is locked after wipeAll`() = runTest {
        unlockedVault()
        UsbVaultLockWipe.register(vault, wipeScope())

        val failures = LockWipeRegistry.wipeAll()

        assertTrue(failures.isEmpty())
        assertFalse("the vault is locked", vault.isUnlocked())
    }

    @Test
    fun `after the wipe PasswordGet answers PASSWORD_STORE_LOCKED and no entry is read`() = runTest {
        unlockedVault()
        UsbVaultLockWipe.register(vault, wipeScope())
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
        UsbVaultLockWipe.register(vault, wipeScope())

        val failures = LockWipeRegistry.wipeAll()

        assertTrue(failures.isEmpty())
        assertFalse(vault.isUnlocked())
    }

    @Test
    fun `the wipe is dropped when the session's server closes`() = runTest {
        unlockedVault()
        val name = UsbVaultLockWipe.register(vault, wipeScope())
        val state = MutableStateFlow<UsbAccessoryState>(UsbAccessoryState.Handshaking)
        val server = mockk<UsbAccessoryServer> { every { this@mockk.state } returns state }
        val watcher = launch(UnconfinedTestDispatcher(testScheduler)) {
            UsbVaultLockWipe.unregisterOnClose(name, server)
        }

        state.value = UsbAccessoryState.Connected("desktop")
        LockWipeRegistry.wipeAll()
        assertFalse("still registered while connected", vault.isUnlocked())

        vault.unlock(PasswordVaultCredential.Passphrase(PASSPHRASE))
        state.value = UsbAccessoryState.Disconnected
        LockWipeRegistry.wipeAll()

        assertTrue("dropped once the server closed", vault.isUnlocked())
        assertTrue(watcher.isCompleted)
    }

    @Test
    fun `each session registers under its own name`() = runTest {
        val first = UsbVaultLockWipe.register(vault, wipeScope())
        val second = UsbVaultLockWipe.register(vault, wipeScope())

        assertTrue(first != second)
    }

    private suspend fun unlockedVault() {
        vault.enrollPassphrase(PASSPHRASE)
        vault.unlock(PasswordVaultCredential.Passphrase(PASSPHRASE))
        assertTrue(vault.isUnlocked())
    }

    private fun TestScope.wipeScope(): CoroutineScope = CoroutineScope(UnconfinedTestDispatcher(testScheduler))

    private companion object {
        const val PASSPHRASE = "correct horse"
    }
}
