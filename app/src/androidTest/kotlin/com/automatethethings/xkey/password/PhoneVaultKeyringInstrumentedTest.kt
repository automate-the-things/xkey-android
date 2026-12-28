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
package com.automatethethings.xkey.password

import android.app.KeyguardManager
import android.content.Context
import android.util.Log
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import androidx.test.uiautomator.UiDevice
import com.automatethethings.xkey.crypto.KeystoreAeadCipher
import com.automatethethings.xkey.pin.SystemLockoutClock
import com.automatethethings.xkey.ui.AppSealInstrumentedTest
import com.automatethethings.xkey.ui.awaitCondition
import java.io.File
import java.security.KeyStore
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeFalse
import org.junit.Assume.assumeTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith

/**
 * The phone vault's key in the real Keystore, on an emulator without a screen
 * lock only: the test sets a PIN, locks and unlocks the device, and removes
 * the PIN again. A screen lock that is there already is never replaced; the
 * test is skipped then. The vault is in a directory of the test's own.
 */
@RunWith(AndroidJUnit4::class)
class PhoneVaultKeyringInstrumentedTest {

    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val context: Context = instrumentation.targetContext
    private val device = UiDevice.getInstance(instrumentation)
    private val keyguard = checkNotNull(context.getSystemService(KeyguardManager::class.java))
    private val directory = File(context.noBackupFilesDir, "phone_vault_instrumented_test")
    private val keyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }

    /** Whether the PIN on the device is this test's. */
    private var pinIsOurs = false

    /** Whether the vault's key is this test's: only once [setUp] has found none. */
    private var keyIsOurs = false

    private fun vault(deviceLocked: () -> Boolean = { keyguard.isDeviceLocked }) = PhoneVaultKeyring(
        directory = directory,
        outermost = directory,
        screenLockSet = { keyguard.isDeviceSecure },
        deviceLocked = deviceLocked,
        limits = { VaultUnlockLimits(maxAttempts = 5, lockoutDurationSeconds = 30) },
        clock = SystemLockoutClock(context.contentResolver),
        check = VaultCheck(
            directory = File(context.noBackupFilesDir, "phone_vault_instrumented_test_check"),
            outermost = context.noBackupFilesDir,
            prompt = { _, _ -> error("the check is off") }
        )
    )

    @Before
    fun setUp() {
        assumeTrue("runs on an emulator only", AppSealInstrumentedTest.isEmulator())
        assumeFalse("a screen lock is already set; it is never replaced", keyguard.isDeviceSecure)
        assumeFalse("the app has a phone vault", keyStore.containsAlias(ALIAS))
        directory.deleteRecursively()
        keyIsOurs = true
        setPin()
    }

    @After
    fun tearDown() {
        // Each step runs even when an earlier one fails, so the device is put
        // back as far as it can be.
        if (pinIsOurs) {
            runCatching { unlockDevice() }.onFailure { Log.w(TAG, "could not unlock the device", it) }
            runCatching { clearPin() }.onFailure { Log.w(TAG, "could not remove the test PIN", it) }
        }
        if (!keyIsOurs) return
        runCatching { keyStore.deleteEntry(ALIAS) }.onFailure { Log.w(TAG, "could not delete the test key", it) }
        directory.deleteRecursively()
    }

    /** Sets the test's PIN and unlocks the device with it once: from then on the Keystore knows the lock. */
    private fun setPin() {
        pinIsOurs = true
        device.executeShellCommand("locksettings set-pin ${AppSealInstrumentedTest.PIN}")
        awaitCondition("the test PIN was not set") { keyguard.isDeviceSecure }
        lockDevice()
        unlockDevice()
    }

    private fun clearPin() {
        device.executeShellCommand("locksettings clear --old ${AppSealInstrumentedTest.PIN}")
        awaitCondition("the test PIN was not removed") { !keyguard.isDeviceSecure }
        pinIsOurs = false
    }

    /** Turns the screen off and waits for the lock, which may come some seconds later. */
    private fun lockDevice() {
        device.executeShellCommand("input keyevent KEYCODE_SLEEP")
        awaitCondition("the device did not lock", LOCK_TIMEOUT_MS) { keyguard.isDeviceLocked }
    }

    private fun unlockDevice() {
        device.executeShellCommand("input keyevent KEYCODE_WAKEUP")
        if (!keyguard.isDeviceLocked) return
        device.executeShellCommand("wm dismiss-keyguard")
        device.waitForIdle()
        device.executeShellCommand("input text ${AppSealInstrumentedTest.PIN}")
        device.executeShellCommand("input keyevent KEYCODE_ENTER")
        awaitCondition("the PIN did not unlock the device", LOCK_TIMEOUT_MS) { !keyguard.isDeviceLocked }
    }

    private fun dekOf(vault: PhoneVaultKeyring): ByteArray = vault.dataKey().encoded

    @Test
    fun theVaultOpensUnlockedAndClosesWithTheScreenLock() {
        val vault = vault()
        runBlocking { vault.create() }
        val dek = dekOf(vault)
        vault.close()
        runBlocking { vault.open() }
        assertArrayEquals(dek, dekOf(vault))

        val follower = DeviceLockFollower(
            context = context,
            deviceLocked = { keyguard.isDeviceLocked },
            isOpen = vault::isOpen,
            close = vault::close,
            delayMillis = CHECK_DELAY_MS
        )
        follower.start()
        try {
            lockDevice()
            awaitCondition("the vault stayed open", LOCK_TIMEOUT_MS) { !vault.isOpen() }
        } finally {
            follower.stop()
        }

        // This one is told that the device is unlocked, so the Keystore has to refuse.
        val misled = vault(deviceLocked = { false })
        assertThrows(PhoneVaultKeyRefusedException::class.java) { runBlocking { misled.open() } }
        assertFalse(misled.isOpen())

        unlockDevice()
        runBlocking { vault.open() }
        assertArrayEquals(dek, dekOf(vault))
        vault.close()
    }

    @Test
    fun theVaultOutlivesTheScreenLockThatIsRemoved() {
        val vault = vault()
        val code = runBlocking { vault.create() }
        val dek = dekOf(vault)
        vault.close()

        clearPin()
        assertThrows(PhoneVaultNoScreenLockException::class.java) { runBlocking { vault().open() } }
        setPin()

        // Some versions of Android delete the key with the screen lock, and
        // some keep it. No other end is right.
        val kept = try {
            runBlocking { vault.open() }
            assertArrayEquals(dek, dekOf(vault))
            vault.close()
            true
        } catch (e: PhoneVaultKeyGoneException) {
            false
        }
        Log.i(TAG, "the key outlived its screen lock: $kept")

        keyStore.deleteEntry(ALIAS)
        assertThrows(PhoneVaultKeyGoneException::class.java) { runBlocking { vault().open() } }
        assertThrows(PhoneVaultExistsException::class.java) { runBlocking { vault().create() } }
        assertFalse("no key is made", keyStore.containsAlias(ALIAS))

        val recovered = vault()
        runBlocking { recovered.recover(code) }
        assertArrayEquals(dek, dekOf(recovered))
        recovered.close()
        val again = vault()
        runBlocking { again.open() }
        assertTrue(again.isOpen())
        assertArrayEquals(dek, dekOf(again))
        again.close()
    }

    private companion object {
        const val TAG = "PhoneVaultKeyringTest"
        const val ALIAS = KeystoreAeadCipher.PASSWORD_VAULT_PHONE_ALIAS
        const val LOCK_TIMEOUT_MS = 30_000L
        const val CHECK_DELAY_MS = 500L
    }
}
