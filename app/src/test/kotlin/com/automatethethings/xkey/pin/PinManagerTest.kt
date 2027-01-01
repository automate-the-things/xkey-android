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
package com.automatethethings.xkey.pin

import android.util.Base64
import android.util.Log
import com.automatethethings.xkey.settings.PinSettingsData
import com.automatethethings.xkey.settings.PinSettingsRepository
import io.mockk.Runs
import io.mockk.coEvery
import io.mockk.coVerify
import io.mockk.every
import io.mockk.just
import io.mockk.mockk
import io.mockk.mockkObject
import io.mockk.mockkStatic
import io.mockk.slot
import io.mockk.verify
import com.automatethethings.xkey.audit.AuditLogger
import com.automatethethings.xkey.testing.releaseMocks
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.asCoroutineDispatcher
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.withContext
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.security.NoSuchAlgorithmException
import java.security.ProviderException
import java.util.Collections
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference

/**
 * Unit tests for [PinManager].
 *
 * Uses [mockkObject] to mock the [PinHasher] singleton (a real derivation is
 * slow; [ExistingInstallUpgradeTest] runs them) and a mocked
 * [PinSettingsRepository] for DataStore persistence.
 */
class PinManagerTest {

    private lateinit var pinSettingsRepo: PinSettingsRepository
    private lateinit var pinManager: PinManager

    /** Fixed salt returned by mocked PinHasher.generateSalt(). */
    private val fixedSalt = ByteArray(16) { 0x42 }

    /** Fixed hash returned by mocked PinHasher.hashPin() for any input. */
    private val fixedHash = ByteArray(32) { 0x7F }

    /**
     * Captured settings from updateSettings calls.
     * Re-created per test to avoid cross-test leakage.
     */
    private val settingsSlot = slot<PinSettingsData>()

    /**
     * The mutable settings snapshot returned by getSettings().
     * Each test configures this to its initial state.
     */
    private var currentSettings = PinSettingsData()

    @Before
    fun setUp() {
        // Mock PinHasher (Kotlin object)
        mockkObject(PinHasher)
        every { PinHasher.generateSalt() } returns fixedSalt
        every { PinHasher.hashPin(any(), any()) } returns fixedHash
        every { PinHasher.verifyPin(any(), any(), any()) } answers {
            // Simple mock: compare the pin string with a convention --
            // "correct-pin" always matches; anything else fails.
            val pin = firstArg<String>()
            pin == "correct-pin" || pin == "correct-so-pin" || pin == "correct-user-pin"
        }
        every { PinHasher.validatePinLength(any()) } just Runs

        // PinManager now writes an audit record for every verification, set,
        // change and lockout. AuditLogger drops entries when it has no DAO, but
        // it says so through android.util.Log, which throws off-device.
        mockkStatic(Log::class)
        every { Log.v(any(), any()) } returns 0
        every { Log.d(any(), any()) } returns 0
        every { Log.i(any(), any()) } returns 0
        every { Log.w(any(), any<String>()) } returns 0
        every { Log.w(any(), any<String>(), any()) } returns 0
        every { Log.e(any(), any()) } returns 0
        every { Log.e(any(), any(), any()) } returns 0

        // Mock android.util.Base64 (not available in JVM unit tests)
        mockkStatic(Base64::class)
        every { Base64.encodeToString(any(), any()) } answers {
            java.util.Base64.getEncoder().encodeToString(firstArg())
        }
        every { Base64.decode(any<String>(), any()) } answers {
            java.util.Base64.getDecoder().decode(firstArg<String>())
        }

        // Mock PinSettingsRepository
        pinSettingsRepo = mockk(relaxed = true)
        coEvery { pinSettingsRepo.getSettings() } answers { currentSettings }
        coEvery { pinSettingsRepo.updateSettings(capture(settingsSlot)) } answers {
            currentSettings = settingsSlot.captured
        }

        pinManager = PinManager(pinSettingsRepo, { approvedRequired }, clock)
    }

    /** What the policy in force asks for; only the tests about it set it. */
    private var approvedRequired = false

    /** The lockout's clocks, the only clocks these tests read: the epoch-field deadlines come from [FakeLockoutClock.wall]. */
    private val clock = FakeLockoutClock(wall = 1_700_000_000_000L)

    private val platform = ApprovedPbkdf2.platform

    @After
    fun tearDown() {
        ApprovedPbkdf2.platform = platform
        releaseMocks()
    }

    // -------------------------------------------------------------------------
    // Derivation thread
    // -------------------------------------------------------------------------

    @Test
    fun `PIN hashing and verification run off the calling thread`() {
        // Stands in for the main thread: the PIN screen calls PinManager from it.
        // The thread is compared by identity, not by name: a coroutine debug
        // suffix renames a thread while a coroutine runs on it.
        val callerRef = AtomicReference<Thread>()
        val caller = Executors.newSingleThreadExecutor { r ->
            Thread(r, "pin-screen-main").also { callerRef.set(it) }
        }
        val derivedOn = Collections.synchronizedList(mutableListOf<Pair<String, Thread>>())
        every { PinHasher.hashPin(any(), any()) } answers {
            derivedOn += "hash ${firstArg<String>()}" to Thread.currentThread()
            fixedHash
        }
        every { PinHasher.verifyPin(any(), any(), any()) } answers {
            derivedOn += "verify ${firstArg<String>()}" to Thread.currentThread()
            true
        }

        try {
            runBlocking(caller.asCoroutineDispatcher()) {
                // Every call that derives: the SO set and change, and the User set and change.
                pinManager.setSOPIN(currentSOPIN = null, newSOPIN = "so-pin-1")
                pinManager.changeSOPIN(currentSOPIN = "so-pin-1", newSOPIN = "so-pin-2")
                pinManager.setUserPIN(soPIN = "so-pin-2", newUserPIN = "user-pin-1")
                pinManager.changeUserPIN(currentUserPIN = "user-pin-1", newUserPIN = "user-pin-2")
            }
        } finally {
            caller.shutdownNow()
        }

        val callerThread = callerRef.get()
        assertEquals(
            listOf(
                "hash so-pin-1",
                "verify so-pin-1", "hash so-pin-2",
                "verify so-pin-2", "hash user-pin-1",
                "verify user-pin-1", "hash user-pin-2"
            ),
            derivedOn.map { it.first }
        )
        val onCaller = derivedOn.filter { it.second === callerThread }.map { it.first }
        assertTrue("derivations ran on the caller's thread: $onCaller", onCaller.isEmpty())
    }

    @Test
    fun `a wrong PIN is counted once when the caller is cancelled during derivation`() {
        currentSettings = userPinProvisioned(backoffEnabled = false)
        mockkObject(AuditLogger)
        every { AuditLogger.logPinVerificationFailed(any(), any()) } just Runs
        val deriving = CountDownLatch(1)
        val finish = CountDownLatch(1)
        val callerSaw = AtomicReference<Throwable>()
        every { PinHasher.verifyPin(any(), any(), any()) } answers {
            deriving.countDown()
            // Hold the derivation until the caller has been cancelled, as when a
            // rotated PIN dialog cancels its lifecycle scope mid-derivation.
            finish.await(10, TimeUnit.SECONDS)
            false
        }

        runBlocking {
            val attempt = launch(Dispatchers.Default) {
                try {
                    pinManager.verifyUserPIN("wrong-user-pin")
                } catch (t: Throwable) {
                    callerSaw.set(t)
                    throw t
                }
            }
            assertTrue(withContext(Dispatchers.IO) { deriving.await(10, TimeUnit.SECONDS) })
            attempt.cancel()
            finish.countDown()
            attempt.join()
            assertTrue(attempt.isCancelled)
        }
        // The cancelled caller sees its cancellation, not the outcome it left.
        assertTrue("caller saw ${callerSaw.get()}", callerSaw.get() is CancellationException)

        assertEquals(1, currentSettings.failedUserPinAttempts)
        verify(exactly = 1) { AuditLogger.logPinVerificationFailed(any(), any()) }
        verify(exactly = 1) { AuditLogger.logPinVerificationFailed(PinType.USER_PIN.auditName, 1) }

        // The PIN lock was released and the count goes on from there.
        every { PinHasher.verifyPin(any(), any(), any()) } returns false
        assertTrue(runBlocking { wrongUserPin() } is PinIncorrectException)
        assertEquals(2, currentSettings.failedUserPinAttempts)
    }

    // -------------------------------------------------------------------------
    // Initialization checks
    // -------------------------------------------------------------------------

    @Test
    fun `isInitialized returns false when no PINs set`() = runTest {
        currentSettings = PinSettingsData(soPinSet = false, userPinSet = false)

        assertFalse(pinManager.isInitialized())
    }

    @Test
    fun `isInitialized returns true after SO PIN set`() = runTest {
        currentSettings = PinSettingsData(soPinSet = true)

        assertTrue(pinManager.isInitialized())
    }

    @Test
    fun `soPINSet returns true after SO PIN set`() = runTest {
        currentSettings = PinSettingsData(soPinSet = true)

        assertTrue(pinManager.soPINSet())
    }

    @Test
    fun `userPINSet returns false when not set`() = runTest {
        currentSettings = PinSettingsData(userPinSet = false)

        assertFalse(pinManager.userPINSet())
    }

    // -------------------------------------------------------------------------
    // setSOPIN
    // -------------------------------------------------------------------------

    @Test
    fun `setSOPIN first time succeeds`() = runTest {
        currentSettings = PinSettingsData(soPinSet = false)

        pinManager.setSOPIN(currentSOPIN = null, newSOPIN = "123456")

        coVerify { pinSettingsRepo.updateSettings(any()) }
        assertTrue(settingsSlot.captured.soPinSet)
        assertEquals(0, settingsSlot.captured.failedSoPinAttempts)
    }

    @Test(expected = PinException::class)
    fun `setSOPIN when already set requires current PIN`() = runTest {
        currentSettings = PinSettingsData(
            soPinSet = true,
            soPinHashBase64 = encodedHash(),
            soPinSaltBase64 = encodedSalt(),
            soPinDerivation = record(encodedSalt())
        )

        // Passing null for currentSOPIN when soPinSet=true should throw
        pinManager.setSOPIN(currentSOPIN = null, newSOPIN = "new-pin-123456")
    }

    @Test
    fun `setSOPIN when already set with correct current PIN succeeds`() = runTest {
        currentSettings = PinSettingsData(
            soPinSet = true,
            soPinHashBase64 = encodedHash(),
            soPinSaltBase64 = encodedSalt(),
            soPinDerivation = record(encodedSalt())
        )

        pinManager.setSOPIN(currentSOPIN = "correct-so-pin", newSOPIN = "new-pin-123456")

        coVerify(atLeast = 1) { pinSettingsRepo.updateSettings(any()) }
        assertTrue(settingsSlot.captured.soPinSet)
    }

    // -------------------------------------------------------------------------
    // verifySOPIN
    // -------------------------------------------------------------------------

    @Test
    fun `verifySOPIN returns true for correct PIN`() = runTest {
        currentSettings = PinSettingsData(
            soPinSet = true,
            soPinHashBase64 = encodedHash(),
            soPinSaltBase64 = encodedSalt(),
            soPinDerivation = record(encodedSalt()),
            failedSoPinAttempts = 0,
            soPinLockedUntil = 0
        )

        val result = pinManager.verifySOPIN("correct-so-pin")

        assertTrue(result)
    }

    @Test(expected = PinException::class)
    fun `verifySOPIN throws for wrong PIN and increments failures`() = runTest {
        currentSettings = PinSettingsData(
            soPinSet = true,
            soPinHashBase64 = encodedHash(),
            soPinSaltBase64 = encodedSalt(),
            soPinDerivation = record(encodedSalt()),
            failedSoPinAttempts = 0,
            soPinLockedUntil = 0,
            maxPinAttempts = 5
        )

        try {
            pinManager.verifySOPIN("wrong-pin")
        } catch (e: PinException) {
            assertEquals(1, currentSettings.failedSoPinAttempts)
            throw e
        }
    }

    @Test(expected = PinLockedException::class)
    fun `verifySOPIN throws PinLockedException after max attempts`() = runTest {
        // SO PIN is locked (lockout in the future)
        currentSettings = PinSettingsData(
            soPinSet = true,
            soPinHashBase64 = encodedHash(),
            soPinSaltBase64 = encodedSalt(),
            soPinDerivation = record(encodedSalt()),
            failedSoPinAttempts = 5,
            maxPinAttempts = 5,
            soPinLockedUntil = clock.wall + 300_000L
        )

        pinManager.verifySOPIN("correct-so-pin")
    }

    @Test(expected = PinException::class)
    fun `verifySOPIN throws when SO PIN has not been set`() = runTest {
        currentSettings = PinSettingsData(soPinSet = false)

        pinManager.verifySOPIN("any-pin")
    }

    // -------------------------------------------------------------------------
    // setUserPIN
    // -------------------------------------------------------------------------

    @Test
    fun `setUserPIN requires valid SO PIN`() = runTest {
        currentSettings = PinSettingsData(
            soPinSet = true,
            soPinHashBase64 = encodedHash(),
            soPinSaltBase64 = encodedSalt(),
            soPinDerivation = record(encodedSalt()),
            failedSoPinAttempts = 0,
            soPinLockedUntil = 0
        )

        pinManager.setUserPIN(soPIN = "correct-so-pin", newUserPIN = "user-pin-123456")

        assertTrue(currentSettings.userPinSet)
        assertEquals(0, currentSettings.failedUserPinAttempts)
    }

    @Test(expected = PinException::class)
    fun `setUserPIN throws when SO PIN not set`() = runTest {
        currentSettings = PinSettingsData(soPinSet = false)

        pinManager.setUserPIN(soPIN = "any-pin", newUserPIN = "user-pin-123456")
    }

    @Test(expected = PinException::class)
    fun `setUserPIN throws when SO PIN verification fails`() = runTest {
        currentSettings = PinSettingsData(
            soPinSet = true,
            soPinHashBase64 = encodedHash(),
            soPinSaltBase64 = encodedSalt(),
            soPinDerivation = record(encodedSalt()),
            failedSoPinAttempts = 0,
            soPinLockedUntil = 0
        )

        pinManager.setUserPIN(soPIN = "wrong-so-pin", newUserPIN = "user-pin-123456")
    }

    // -------------------------------------------------------------------------
    // changeUserPIN
    // -------------------------------------------------------------------------

    @Test(expected = PinException::class)
    fun `changeUserPIN with wrong current PIN fails`() = runTest {
        currentSettings = PinSettingsData(
            soPinSet = true,
            userPinSet = true,
            userPinHashBase64 = encodedHash(),
            userPinSaltBase64 = encodedSalt(),
            userPinDerivation = record(encodedSalt()),
            failedUserPinAttempts = 0,
            userPinLockedUntil = 0
        )

        pinManager.changeUserPIN(
            currentUserPIN = "wrong-pin",
            newUserPIN = "new-user-pin-123456"
        )
    }

    @Test(expected = PinException::class)
    fun `changeUserPIN throws when user PIN not set`() = runTest {
        currentSettings = PinSettingsData(
            soPinSet = true,
            userPinSet = false
        )

        pinManager.changeUserPIN(
            currentUserPIN = "correct-user-pin",
            newUserPIN = "new-user-pin-123456"
        )
    }

    @Test
    fun `changeUserPIN succeeds with correct current PIN`() = runTest {
        currentSettings = PinSettingsData(
            soPinSet = true,
            userPinSet = true,
            userPinHashBase64 = encodedHash(),
            userPinSaltBase64 = encodedSalt(),
            userPinDerivation = record(encodedSalt()),
            failedUserPinAttempts = 0,
            userPinLockedUntil = 0
        )

        pinManager.changeUserPIN(
            currentUserPIN = "correct-user-pin",
            newUserPIN = "new-user-pin-123456"
        )

        assertTrue(currentSettings.userPinSet)
        assertEquals(0, currentSettings.failedUserPinAttempts)
    }

    // -------------------------------------------------------------------------
    // resetLockout
    // -------------------------------------------------------------------------

    @Test
    fun `resetLockout with valid SO PIN resets user PIN lockout`() = runTest {
        currentSettings = PinSettingsData(
            soPinSet = true,
            soPinHashBase64 = encodedHash(),
            soPinSaltBase64 = encodedSalt(),
            soPinDerivation = record(encodedSalt()),
            failedSoPinAttempts = 0,
            soPinLockedUntil = 0,
            userPinSet = true,
            failedUserPinAttempts = 5,
            userPinLockedUntil = clock.wall + 300_000L
        )

        pinManager.resetLockout(soPIN = "correct-so-pin")

        assertEquals(0, currentSettings.failedUserPinAttempts)
        assertEquals(0L, currentSettings.userPinLockedUntil)
    }

    @Test(expected = PinException::class)
    fun `resetLockout throws when SO PIN not set`() = runTest {
        currentSettings = PinSettingsData(soPinSet = false)

        pinManager.resetLockout(soPIN = "any-pin")
    }

    @Test(expected = PinException::class)
    fun `resetLockout throws when SO PIN is incorrect`() = runTest {
        currentSettings = PinSettingsData(
            soPinSet = true,
            soPinHashBase64 = encodedHash(),
            soPinSaltBase64 = encodedSalt(),
            soPinDerivation = record(encodedSalt()),
            failedSoPinAttempts = 0,
            soPinLockedUntil = 0
        )

        pinManager.resetLockout(soPIN = "wrong-so-pin")
    }

    // -------------------------------------------------------------------------
    // getLockoutStatus
    // -------------------------------------------------------------------------

    @Test
    fun `getLockoutStatus returns correct status when not locked`() = runTest {
        currentSettings = PinSettingsData(
            failedUserPinAttempts = 2,
            maxPinAttempts = 5,
            userPinLockedUntil = 0
        )

        val status = pinManager.getLockoutStatus(PinType.USER_PIN)

        assertEquals(2, status.failedAttempts)
        assertEquals(5, status.maxAttempts)
        assertFalse(status.isLocked)
        assertEquals(0L, status.lockoutUntil)
        assertEquals(0, status.recoverySeconds)
    }

    @Test
    fun `getLockoutStatus returns locked when lockout in the future`() = runTest {
        val futureTime = clock.wall + 120_000L
        currentSettings = PinSettingsData(
            failedSoPinAttempts = 5,
            maxPinAttempts = 5,
            soPinLockedUntil = futureTime
        )

        val status = pinManager.getLockoutStatus(PinType.SO_PIN)

        assertEquals(5, status.failedAttempts)
        assertEquals(5, status.maxAttempts)
        assertTrue(status.isLocked)
        assertEquals(futureTime, status.lockoutUntil)
        assertTrue(status.recoverySeconds > 0)
    }

    @Test
    fun `getLockoutStatus returns not locked when lockout has expired`() = runTest {
        currentSettings = PinSettingsData(
            failedUserPinAttempts = 5,
            maxPinAttempts = 5,
            userPinLockedUntil = clock.wall - 1000L // in the past
        )

        val status = pinManager.getLockoutStatus(PinType.USER_PIN)

        assertFalse(status.isLocked)
        assertEquals(0, status.recoverySeconds)
    }

    @Test
    fun `getLockoutStatus returns not locked when lockout ends exactly now`() = runTest {
        currentSettings = PinSettingsData(
            failedUserPinAttempts = 5,
            maxPinAttempts = 5,
            userPinLockedUntil = clock.wall
        )

        val status = pinManager.getLockoutStatus(PinType.USER_PIN)

        assertFalse(status.isLocked)
        assertEquals(0, status.recoverySeconds)
    }

    @Test
    fun `getLockoutStatus returns locked one millisecond before the lockout ends`() = runTest {
        currentSettings = PinSettingsData(
            failedUserPinAttempts = 5,
            maxPinAttempts = 5,
            userPinLockedUntil = clock.wall + 1
        )

        val locked = pinManager.getLockoutStatus(PinType.USER_PIN)

        assertTrue(locked.isLocked)
        assertEquals(1, locked.recoverySeconds)

        clock.advance(1)
        val expired = pinManager.getLockoutStatus(PinType.USER_PIN)

        assertFalse(expired.isLocked)
        assertEquals(0, expired.recoverySeconds)
    }

    // -------------------------------------------------------------------------
    // Monotonic lockout, escalation and permanent block
    // -------------------------------------------------------------------------

    @Test
    fun `moving the wall clock forward does not end a User PIN lockout`() = runTest {
        currentSettings = userPinProvisioned(backoffEnabled = false)
        repeat(5) { assertTrue(wrongUserPin() is PinIncorrectException) }

        clock.wall += YEAR_MS

        val e = runCatching { pinManager.verifyUserPIN("correct-user-pin") }.exceptionOrNull()
        assertTrue("still locked after the wall clock jumped: $e", e is PinLockedException)
        assertTrue(pinManager.getLockoutStatus(PinType.USER_PIN).isLocked)
    }

    @Test
    fun `moving the wall clock back does not extend a User PIN lockout`() = runTest {
        currentSettings = userPinProvisioned(backoffEnabled = false)
        repeat(5) { wrongUserPin() }

        clock.wall -= YEAR_MS
        clock.elapsed += 300_000L

        assertTrue(pinManager.verifyUserPIN("correct-user-pin"))
        assertEquals(0, currentSettings.failedUserPinAttempts)
        assertEquals(0L, currentSettings.userPinLockoutRemainingMs)
    }

    @Test
    fun `a User PIN lockout survives a restart on a new boot`() = runTest {
        currentSettings = userPinProvisioned(backoffEnabled = false)
        repeat(5) { wrongUserPin() }
        clock.advance(100_000L)
        assertEquals(200, pinManager.getLockoutStatus(PinType.USER_PIN).recoverySeconds)

        clock.reboot("boot-2")
        val restarted = PinManager(pinSettingsRepo, { false }, clock)

        val status = restarted.getLockoutStatus(PinType.USER_PIN)
        assertTrue(status.isLocked)
        assertEquals(200, status.recoverySeconds)
        val e = runCatching { restarted.verifyUserPIN("correct-user-pin") }.exceptionOrNull()
        assertTrue(e is PinLockedException)
    }

    @Test
    fun `with backoff the next lockout doubles`() = runTest {
        currentSettings = userPinProvisioned(backoffEnabled = true)
        repeat(5) { wrongUserPin() }
        assertEquals(300, pinManager.getLockoutStatus(PinType.USER_PIN).recoverySeconds)

        clock.advance(300_000L)
        assertTrue(wrongUserPin() is PinIncorrectException)

        val status = pinManager.getLockoutStatus(PinType.USER_PIN)
        assertEquals(6, status.failedAttempts)
        assertEquals(600, status.recoverySeconds)
        assertFalse(status.permanent)
    }

    @Test
    fun `without backoff every lockout lasts the configured duration`() = runTest {
        currentSettings = userPinProvisioned(backoffEnabled = false)
        repeat(5) { wrongUserPin() }
        clock.advance(300_000L)

        wrongUserPin()

        assertEquals(300, pinManager.getLockoutStatus(PinType.USER_PIN).recoverySeconds)
    }

    @Test
    fun `the User PIN blocks for good at the ceiling and only resetLockout clears it`() = runTest {
        currentSettings = userPinProvisioned(backoffEnabled = true)
        failUserPinToCeiling()

        val status = pinManager.getLockoutStatus(PinType.USER_PIN)
        assertTrue(status.isLocked)
        assertTrue(status.permanent)
        assertEquals(PinLockout.PERMANENT_BLOCK_ATTEMPTS, status.failedAttempts)
        assertEquals(Long.MAX_VALUE, status.lockoutUntil)

        clock.advance(100L * PinLockout.MAX_LOCKOUT_MS)
        clock.reboot("boot-3")
        val e = runCatching { pinManager.verifyUserPIN("correct-user-pin") }.exceptionOrNull()
        assertTrue(e is PinLockedException)
        assertTrue((e as PinLockedException).lockoutStatus.permanent)

        pinManager.resetLockout(soPIN = "correct-so-pin")

        assertFalse(pinManager.getLockoutStatus(PinType.USER_PIN).isLocked)
        assertTrue(pinManager.verifyUserPIN("correct-user-pin"))
    }

    @Test
    fun `a permanently blocked SO PIN cannot reset itself`() = runTest {
        currentSettings = userPinProvisioned(backoffEnabled = true)
        repeat(PinLockout.PERMANENT_BLOCK_ATTEMPTS) {
            runCatching { pinManager.verifySOPIN("wrong-so-pin") }
            clock.advance(PinLockout.MAX_LOCKOUT_MS)
        }
        assertTrue(pinManager.getLockoutStatus(PinType.SO_PIN).permanent)

        val e = runCatching { pinManager.resetLockout(soPIN = "correct-so-pin") }.exceptionOrNull()

        assertTrue(e is PinLockedException)
        assertTrue((e as PinLockedException).lockoutStatus.permanent)
    }

    @Test
    fun `a success before the ceiling clears the count and the lockout`() = runTest {
        currentSettings = userPinProvisioned(backoffEnabled = true)
        repeat(5) { wrongUserPin() }
        clock.advance(300_000L)

        assertTrue(pinManager.verifyUserPIN("correct-user-pin"))

        val status = pinManager.getLockoutStatus(PinType.USER_PIN)
        assertEquals(0, status.failedAttempts)
        assertFalse(status.isLocked)
        assertEquals(0L, status.lockoutUntil)
    }

    // -------------------------------------------------------------------------
    // Derivation records
    // -------------------------------------------------------------------------

    @Test
    fun `a new PIN stores its derivation`() = runTest {
        val salts = List(4) { n -> ByteArray(32) { (n + 1).toByte() } }
        every { PinHasher.generateSalt() } returnsMany salts
        val writes = mutableListOf<PinSettingsData>()
        coEvery { pinSettingsRepo.updateSettings(any()) } answers {
            currentSettings = firstArg()
            writes += currentSettings
        }
        // Each hash carries its salt, so a hash stored with another salt shows.
        every { PinHasher.hashPin(any(), any()) } answers { secondArg() }

        val changes = listOf<Pair<PinType, suspend () -> Unit>>(
            PinType.SO_PIN to { pinManager.setSOPIN(currentSOPIN = null, newSOPIN = "correct-so-pin") },
            PinType.SO_PIN to { pinManager.changeSOPIN(currentSOPIN = "correct-so-pin", newSOPIN = "correct-so-pin") },
            PinType.USER_PIN to { pinManager.setUserPIN(soPIN = "correct-so-pin", newUserPIN = "correct-user-pin") },
            PinType.USER_PIN to {
                pinManager.changeUserPIN(currentUserPIN = "correct-user-pin", newUserPIN = "correct-user-pin")
            }
        )
        for ((index, change) in changes.withIndex()) {
            writes.clear()
            change.second()

            val salt = java.util.Base64.getEncoder().encodeToString(salts[index])
            val stored = writes.filter { storedPin(it, change.first).first == salt }
            assertEquals("one write stores the new hash of change $index", 1, stored.size)
            assertEquals(Triple(salt, salt, record(salt)), storedPin(stored.single(), change.first))
            assertEquals(stored.single(), currentSettings)
        }
        // The User PIN's changes leave the SO PIN's record alone.
        assertEquals(record(java.util.Base64.getEncoder().encodeToString(salts[1])), currentSettings.soPinDerivation)
    }

    @Test
    fun `a PIN whose record names an unknown derivation is refused and not counted`() = runTest {
        val known = record(encodedSalt())
        val unknown = listOf(
            known.replace("\"version\":1", "\"version\":2"),
            known.replace("\"time\":3", "\"time\":2"),
            known.replace("65536", "1024"),
            "not a record",
            ""
        )
        for (text in unknown) {
            val before = userPinProvisioned(backoffEnabled = true).copy(
                soPinDerivation = text,
                userPinDerivation = text,
                failedSoPinAttempts = 1,
                failedUserPinAttempts = 2
            )
            currentSettings = before

            val refusals = listOf(
                runCatching { pinManager.verifySOPIN("correct-so-pin") },
                runCatching { pinManager.verifyUserPIN("correct-user-pin") },
                runCatching { pinManager.verifyUserPIN("wrong-user-pin") },
                runCatching { pinManager.changeUserPIN("correct-user-pin", "correct-user-pin") }
            )

            for (refusal in refusals) {
                assertTrue("$text: $refusal", refusal.exceptionOrNull() is UnknownDerivationException)
            }
            assertEquals(before, currentSettings)
        }
        coVerify(exactly = 0) { pinSettingsRepo.updateSettings(any()) }
        verify(exactly = 0) { PinHasher.verifyPin(any(), any(), any()) }
        verify(exactly = 0) { PinHasher.hashPin(any(), any()) }
    }

    /** The settings of [userPinProvisioned] with both PINs [VERSION_2_PIN] under a version 2 record. */
    private fun version2Provisioned() = userPinProvisioned(backoffEnabled = true).copy(
        soPinHashBase64 = VERSION_2_HASH,
        soPinDerivation = VERSION_2_RECORD,
        userPinHashBase64 = VERSION_2_HASH,
        userPinDerivation = VERSION_2_RECORD
    )

    @Test
    fun `a PIN with a version 2 record is checked with PBKDF2`() = runTest {
        val derivedOn = Collections.synchronizedList(mutableListOf<Thread>())
        ApprovedPbkdf2.platform = {
            derivedOn += Thread.currentThread()
            platform()
        }
        val pins = listOf<Pair<PinType, suspend (String) -> Boolean>>(
            PinType.SO_PIN to { pinManager.verifySOPIN(it) },
            PinType.USER_PIN to { pinManager.verifyUserPIN(it) }
        )
        val before = version2Provisioned()
        for ((type, check) in pins) {
            derivedOn.clear()
            currentSettings = before

            assertTrue(runCatching { check("123457") }.exceptionOrNull() is PinIncorrectException)
            assertEquals(1, pinManager.getLockoutStatus(type).failedAttempts)
            assertTrue(check(VERSION_2_PIN))

            // The count is cleared, and the hash keeps its record.
            assertEquals(before, currentSettings)
            assertEquals("each check derives once", 2, derivedOn.size)
            assertFalse("a check ran on the caller's thread", Thread.currentThread() in derivedOn)
        }
        verify(exactly = 0) { PinHasher.verifyPin(any(), any(), any()) }
        verify(exactly = 0) { PinHasher.hashPin(any(), any()) }

        // A new PIN gets a version 1 record, also in the place of a version 2 one.
        pinManager.changeUserPIN(VERSION_2_PIN, "correct-user-pin")
        assertEquals(
            Triple(encodedHash(), encodedSalt(), record(encodedSalt())),
            storedPin(currentSettings, PinType.USER_PIN)
        )
    }

    @Test
    fun `a refused derivation counts no attempt`() = runTest {
        val before = version2Provisioned().copy(failedSoPinAttempts = 1, failedUserPinAttempts = 2)
        currentSettings = before
        val failures = listOf(NoSuchAlgorithmException("none"), ProviderException("failed"))
        for (failure in failures) {
            ApprovedPbkdf2.platform = { throw failure }
            val refusals = listOf(
                runCatching { pinManager.verifySOPIN(VERSION_2_PIN) },
                runCatching { pinManager.verifyUserPIN(VERSION_2_PIN) },
                runCatching { pinManager.verifyUserPIN("123457") },
                runCatching { pinManager.changeSOPIN(VERSION_2_PIN, "correct-so-pin") },
                runCatching { pinManager.setUserPIN(VERSION_2_PIN, "correct-user-pin") },
                runCatching { pinManager.changeUserPIN(VERSION_2_PIN, "correct-user-pin") },
                runCatching { pinManager.resetLockout(VERSION_2_PIN) }
            )
            for (refusal in refusals) {
                assertTrue("$failure: $refusal", refusal.exceptionOrNull() is ApprovedDerivationException)
            }
            assertEquals(before, currentSettings)
        }
        coVerify(exactly = 0) { pinSettingsRepo.updateSettings(any()) }
        // Argon2id does not take PBKDF2's place.
        verify(exactly = 0) { PinHasher.verifyPin(any(), any(), any()) }
        verify(exactly = 0) { PinHasher.hashPin(any(), any()) }

        // With the algorithm back, the same PIN is right again.
        ApprovedPbkdf2.platform = platform
        assertTrue(pinManager.verifyUserPIN(VERSION_2_PIN))
        assertEquals(0, currentSettings.failedUserPinAttempts)
    }

    // -------------------------------------------------------------------------
    // A policy that asks for approved algorithms
    // -------------------------------------------------------------------------

    private val version2Salt: String = java.util.Base64.getEncoder().encodeToString(VERSION_2_SALT)

    /** [VERSION_2_PIN] under the version 2 record of [VERSION_2_SALT], as [storedPin] gives it. */
    private val version2Pin = Triple(VERSION_2_HASH, version2Salt, VERSION_2_RECORD)

    /** Every settings write from here on, in order. */
    private fun recordWrites(): List<PinSettingsData> {
        val writes = mutableListOf<PinSettingsData>()
        coEvery { pinSettingsRepo.updateSettings(any()) } answers {
            currentSettings = firstArg()
            writes += currentSettings
        }
        return writes
    }

    /**
     * Puts the policy in force. A new record's salt is [VERSION_2_SALT], and
     * [VERSION_2_PIN] is the right PIN under a version 1 record. Returns the
     * version 1 checks, one entry each.
     */
    private fun requireApproved(): MutableList<String> {
        approvedRequired = true
        every { PinHasher.generateSalt() } returns VERSION_2_SALT
        val argon2idChecks = Collections.synchronizedList(mutableListOf<String>())
        every { PinHasher.verifyPin(any(), any(), any()) } answers {
            argon2idChecks += firstArg<String>()
            firstArg<String>() == VERSION_2_PIN
        }
        return argon2idChecks
    }

    /** Every call that checks a PIN it does not replace, with the PIN it checks. */
    private val checks = listOf<Triple<String, PinType, suspend (String) -> Unit>>(
        Triple("verifySOPIN", PinType.SO_PIN) { pinManager.verifySOPIN(it) },
        Triple("verifyUserPIN", PinType.USER_PIN) { pinManager.verifyUserPIN(it) },
        Triple("setUserPIN", PinType.SO_PIN) { pinManager.setUserPIN(it, VERSION_2_PIN) },
        Triple("resetLockout", PinType.SO_PIN) { pinManager.resetLockout(it) }
    )

    @Test
    fun `under the policy a new SO PIN and User PIN are version 2`() = runTest {
        requireApproved()
        currentSettings = PinSettingsData()

        pinManager.setSOPIN(currentSOPIN = null, newSOPIN = VERSION_2_PIN)
        assertEquals(version2Pin, storedPin(currentSettings, PinType.SO_PIN))
        pinManager.setUserPIN(soPIN = VERSION_2_PIN, newUserPIN = VERSION_2_PIN)
        assertEquals(version2Pin, storedPin(currentSettings, PinType.USER_PIN))

        verify(exactly = 0) { PinHasher.hashPin(any(), any()) }
        verify(exactly = 0) { PinHasher.verifyPin(any(), any(), any()) }
    }

    @Test
    fun `under the policy a changed PIN is version 2, and the old one is not converted first`() = runTest {
        val changes = listOf<Pair<PinType, suspend () -> Unit>>(
            PinType.SO_PIN to { pinManager.changeSOPIN(VERSION_2_PIN, VERSION_2_PIN) },
            PinType.SO_PIN to { pinManager.setSOPIN(VERSION_2_PIN, VERSION_2_PIN) },
            PinType.USER_PIN to { pinManager.changeUserPIN(VERSION_2_PIN, VERSION_2_PIN) }
        )
        val argon2idChecks = requireApproved()
        var derived = 0
        ApprovedPbkdf2.platform = {
            derived++
            platform()
        }
        for ((index, change) in changes.withIndex()) {
            val before = userPinProvisioned(backoffEnabled = false)
            currentSettings = before
            derived = 0
            val writes = recordWrites()

            change.second()

            assertEquals("change $index derives the new PIN only", 1, derived)
            assertEquals(index + 1, argon2idChecks.size)
            assertEquals(2, writes.size)
            assertEquals(before.soPinHashBase64, storedPin(writes.first(), change.first).first)
            assertEquals(version2Pin, storedPin(writes.last(), change.first))
        }
        verify(exactly = 0) { PinHasher.hashPin(any(), any()) }
    }

    @Test
    fun `the first correct entry replaces a version 1 record and the next one verifies against it`() = runTest {
        val argon2idChecks = requireApproved()
        val derivedOn = Collections.synchronizedList(mutableListOf<Thread>())
        ApprovedPbkdf2.platform = {
            derivedOn += Thread.currentThread()
            platform()
        }
        for ((name, type, check) in checks) {
            val before = userPinProvisioned(backoffEnabled = false)
            currentSettings = when (type) {
                PinType.SO_PIN -> before.copy(failedSoPinAttempts = 2)
                PinType.USER_PIN -> before.copy(failedUserPinAttempts = 2)
            }
            val writes = recordWrites()

            check(VERSION_2_PIN)

            // One edit has the new hash, its salt, its record and the cleared count.
            val converted = when (type) {
                PinType.SO_PIN -> before.copy(
                    soPinHashBase64 = VERSION_2_HASH,
                    soPinSaltBase64 = version2Salt,
                    soPinDerivation = VERSION_2_RECORD
                )
                PinType.USER_PIN -> before.copy(
                    userPinHashBase64 = VERSION_2_HASH,
                    userPinSaltBase64 = version2Salt,
                    userPinDerivation = VERSION_2_RECORD
                )
            }
            assertEquals(name, converted, writes.first())
            assertEquals("$name keeps the conversion", version2Pin, storedPin(currentSettings, type))

            argon2idChecks.clear()
            check(VERSION_2_PIN)
            assertEquals(name, version2Pin, storedPin(currentSettings, type))
            assertTrue("$name: $argon2idChecks", argon2idChecks.isEmpty())
        }
        assertFalse("a conversion ran on the caller's thread", Thread.currentThread() in derivedOn)
    }

    @Test
    fun `a converted PIN runs no Argon2id`() = runTest {
        val argon2idChecks = requireApproved()
        currentSettings = userPinProvisioned(backoffEnabled = false)

        assertTrue(pinManager.verifyUserPIN(VERSION_2_PIN))
        assertEquals("the converting entry checks the old hash once", listOf(VERSION_2_PIN), argon2idChecks)

        assertTrue(pinManager.verifyUserPIN(VERSION_2_PIN))
        assertTrue(wrongUserPin() is PinIncorrectException)
        assertEquals(listOf(VERSION_2_PIN), argon2idChecks)
        verify(exactly = 0) { PinHasher.hashPin(any(), any()) }
    }

    @Test
    fun `a wrong entry converts nothing and is counted once`() = runTest {
        requireApproved()
        ApprovedPbkdf2.platform = { error("a wrong entry was converted") }
        for ((name, type, check) in checks) {
            val before = userPinProvisioned(backoffEnabled = false)
            currentSettings = before
            val writes = recordWrites()

            assertTrue(name, runCatching { check("wrong-pin") }.exceptionOrNull() is PinIncorrectException)

            val counted = when (type) {
                PinType.SO_PIN -> before.copy(failedSoPinAttempts = 1)
                PinType.USER_PIN -> before.copy(failedUserPinAttempts = 1)
            }
            assertEquals(name, listOf(counted), writes)
        }
    }

    @Test
    fun `an entry whose conversion fails is refused, uncounted, and the record stays`() = runTest {
        requireApproved()
        val before = userPinProvisioned(backoffEnabled = false)
            .copy(failedSoPinAttempts = 1, failedUserPinAttempts = 2)
        currentSettings = before
        val writes = recordWrites()
        for (failure in listOf(NoSuchAlgorithmException("none"), ProviderException("failed"))) {
            ApprovedPbkdf2.platform = { throw failure }
            for ((name, _, check) in checks) {
                val refusal = runCatching { check(VERSION_2_PIN) }.exceptionOrNull()
                assertTrue("$name: $refusal", refusal is ApprovedDerivationException)
                assertEquals(name, before, currentSettings)
            }
        }
        assertTrue(writes.isEmpty())

        // With the algorithm back, the same entry is converted.
        ApprovedPbkdf2.platform = platform
        assertTrue(pinManager.verifyUserPIN(VERSION_2_PIN))
        assertEquals(version2Pin, storedPin(currentSettings, PinType.USER_PIN))
        assertEquals(0, currentSettings.failedUserPinAttempts)
    }

    @Test
    fun `without the policy a version 2 record still verifies`() = runTest {
        val argon2idChecks = requireApproved()
        currentSettings = userPinProvisioned(backoffEnabled = false)
        assertTrue(pinManager.verifyUserPIN(VERSION_2_PIN))
        val converted = currentSettings
        argon2idChecks.clear()

        approvedRequired = false
        assertTrue(pinManager.verifyUserPIN(VERSION_2_PIN))
        assertEquals("nothing converts back", converted, currentSettings)
        assertTrue(argon2idChecks.isEmpty())
    }

    // -------------------------------------------------------------------------
    // A hash stored before there were records
    // -------------------------------------------------------------------------

    /** The settings of [userPinProvisioned] with [types]' hashes stored as they were before there were records. */
    private fun withoutRecord(vararg types: PinType): PinSettingsData {
        val stored = userPinProvisioned(backoffEnabled = true)
        return stored.copy(
            soPinDerivation = stored.soPinDerivation.takeUnless { PinType.SO_PIN in types },
            userPinDerivation = stored.userPinDerivation.takeUnless { PinType.USER_PIN in types }
        )
    }

    /** Every call that checks a PIN, with the PIN it checks. */
    private val everyCheck = checks + listOf<Triple<String, PinType, suspend (String) -> Unit>>(
        Triple("setSOPIN", PinType.SO_PIN) { pinManager.setSOPIN(it, VERSION_2_PIN) },
        Triple("changeSOPIN", PinType.SO_PIN) { pinManager.changeSOPIN(it, VERSION_2_PIN) },
        Triple("changeUserPIN", PinType.USER_PIN) { pinManager.changeUserPIN(it, VERSION_2_PIN) }
    )

    /**
     * Runs every call that checks a PIN of [type] over [before], with the right
     * and a wrong PIN, with and without the policy. Each is refused for the
     * missing record, derives nothing and writes nothing.
     */
    private suspend fun assertRefusedWithoutRecord(type: PinType, before: PinSettingsData) {
        for (approved in listOf(false, true)) {
            approvedRequired = approved
            ApprovedPbkdf2.platform = { error("PBKDF2 ran for a PIN without a record") }
            for ((name, _, check) in everyCheck.filter { it.second == type }) {
                for (pin in listOf("correct-pin", "wrong-pin")) {
                    currentSettings = before
                    val refusal = runCatching { check(pin) }.exceptionOrNull()
                    assertTrue("$name, $pin, policy $approved: $refusal", refusal is PinWithoutRecordException)
                    assertEquals("$name, $pin", type, (refusal as PinWithoutRecordException).pinType)
                    assertEquals("$name, $pin", before, currentSettings)
                }
            }
        }
        coVerify(exactly = 0) { pinSettingsRepo.updateSettings(any()) }
        verify(exactly = 0) { PinHasher.verifyPin(any(), any(), any()) }
        verify(exactly = 0) { PinHasher.hashPin(any(), any()) }
        verify(exactly = 0) { Base64.decode(any<String>(), any()) }
    }

    @Test
    fun `an SO PIN hash without a record is refused and not used`() = runTest {
        assertRefusedWithoutRecord(PinType.SO_PIN, withoutRecord(PinType.SO_PIN))

        // The User PIN has its record, and stays in use.
        ApprovedPbkdf2.platform = platform
        approvedRequired = false
        assertTrue(pinManager.verifyUserPIN("correct-user-pin"))
        pinManager.changeUserPIN("correct-user-pin", "correct-user-pin")
        assertEquals(record(encodedSalt()), currentSettings.userPinDerivation)
    }

    @Test
    fun `a User PIN hash without a record is refused and not used`() = runTest {
        val before = withoutRecord(PinType.USER_PIN)
        assertRefusedWithoutRecord(PinType.USER_PIN, before)
        // What is stored is not read, so it does not have to be readable.
        assertRefusedWithoutRecord(
            PinType.USER_PIN, before.copy(userPinHashBase64 = "no Base64!", userPinSaltBase64 = "no Base64!")
        )
        assertRefusedWithoutRecord(PinType.USER_PIN, before.copy(userPinSaltBase64 = null))
    }

    @Test
    fun `the refusal of a PIN without a record counts no attempt and changes no setting`() = runTest {
        mockkObject(AuditLogger)
        val before = withoutRecord(PinType.SO_PIN, PinType.USER_PIN)
            .copy(failedSoPinAttempts = 4, failedUserPinAttempts = 4)
        assertRefusedWithoutRecord(PinType.SO_PIN, before)
        assertRefusedWithoutRecord(PinType.USER_PIN, before)
        assertEquals(4, pinManager.getLockoutStatus(PinType.SO_PIN).failedAttempts)
        assertEquals(4, pinManager.getLockoutStatus(PinType.USER_PIN).failedAttempts)
        verify(exactly = 0) { AuditLogger.logPinVerificationFailed(any(), any()) }
        verify(exactly = 0) { AuditLogger.logPinVerificationSuccess(any()) }

        // A locked PIN keeps its answer, one that is blocked for good too.
        currentSettings = before.copy(
            failedSoPinAttempts = PinLockout.PERMANENT_BLOCK_ATTEMPTS,
            failedUserPinAttempts = 5,
            userPinLockedUntil = clock.wall + 300_000L
        )
        val user = runCatching { pinManager.verifyUserPIN("correct-user-pin") }.exceptionOrNull()
        assertTrue("$user", user is PinLockedException && !user.lockoutStatus.permanent)
        val so = runCatching { pinManager.verifySOPIN("correct-so-pin") }.exceptionOrNull()
        assertTrue("$so", so is PinLockedException && so.lockoutStatus.permanent)
    }

    @Test
    fun `the refusal of a PIN without a record names its PIN type and is no PinException`() {
        for ((type, name) in listOf(PinType.SO_PIN to "The SO PIN ", PinType.USER_PIN to "The User PIN ")) {
            val refusal: Exception = PinWithoutRecordException(type)

            assertEquals(type, (refusal as PinWithoutRecordException).pinType)
            assertTrue(refusal.message, refusal.message.orEmpty().startsWith(name))
            // The request handler answers a PinException as a wrong or missing PIN.
            assertFalse(PinException::class.java.isInstance(refusal))

            val settings = withoutRecord(type)
            assertEquals(type == PinType.SO_PIN, settings.soPinWithoutRecord)
            assertEquals(type == PinType.USER_PIN, settings.userPinWithoutRecord)
        }
        for (settings in listOf(PinSettingsData(), userPinProvisioned(backoffEnabled = true))) {
            assertFalse(settings.soPinWithoutRecord || settings.userPinWithoutRecord)
        }
    }

    @Test
    fun `the SO PIN sets a new User PIN in place of one without a record`() = runTest {
        currentSettings = withoutRecord(PinType.USER_PIN)

        pinManager.setUserPIN(soPIN = "correct-so-pin", newUserPIN = "correct-user-pin")

        assertEquals(record(encodedSalt()), currentSettings.userPinDerivation)
        assertFalse(currentSettings.userPinWithoutRecord)
        assertTrue(pinManager.verifyUserPIN("correct-user-pin"))
    }

    // -------------------------------------------------------------------------
    // Helper methods
    // -------------------------------------------------------------------------

    /** The text of a version 1 record with [saltBase64]. */
    private fun record(saltBase64: String): String =
        """{"version":1,"algorithm":"Argon2id","salt":"$saltBase64","time":3,"memory_kib":65536,""" +
            """"threads":4,"key_length":32}"""

    /** The hash, the salt and the derivation record [settings] hold for [type]. */
    private fun storedPin(settings: PinSettingsData, type: PinType): Triple<String?, String?, String?> = when (type) {
        PinType.SO_PIN -> Triple(settings.soPinHashBase64, settings.soPinSaltBase64, settings.soPinDerivation)
        PinType.USER_PIN -> Triple(settings.userPinHashBase64, settings.userPinSaltBase64, settings.userPinDerivation)
    }

    /** SO and User PIN set, each with its record, and the default thresholds (5 attempts, 300 s). */
    private fun userPinProvisioned(backoffEnabled: Boolean) = PinSettingsData(
        soPinSet = true,
        soPinHashBase64 = encodedHash(),
        soPinSaltBase64 = encodedSalt(),
        soPinDerivation = record(encodedSalt()),
        userPinSet = true,
        userPinHashBase64 = encodedHash(),
        userPinSaltBase64 = encodedSalt(),
        userPinDerivation = record(encodedSalt()),
        backoffEnabled = backoffEnabled
    )

    /** One wrong User PIN; returns what it threw. */
    private suspend fun wrongUserPin(): Throwable? =
        runCatching { pinManager.verifyUserPIN("wrong-user-pin") }.exceptionOrNull()

    /** Wrong User PINs, waiting out each lockout, up to the permanent block. */
    private suspend fun failUserPinToCeiling() {
        repeat(PinLockout.PERMANENT_BLOCK_ATTEMPTS) {
            assertTrue(wrongUserPin() is PinIncorrectException)
            clock.advance(PinLockout.MAX_LOCKOUT_MS)
        }
    }

    private companion object {
        const val YEAR_MS = 365L * 24 * 60 * 60 * 1000

        const val VERSION_2_PIN = "123456"

        /**
         * [VERSION_2_PIN]'s key under [VERSION_2_RECORD], computed with
         * Python's hashlib.pbkdf2_hmac; ApprovedPbkdf2Test has it in hex.
         */
        val VERSION_2_HASH: String = java.util.Base64.getEncoder().encodeToString(
            "986a4569fac76c81c60fc7358defd6c97c6aa42a07290058445f44314d1df5b1"
                .chunked(2).map { it.toInt(16).toByte() }.toByteArray()
        )
    }

    /** Returns a Base64-encoded version of [fixedHash] using java.util.Base64. */
    private fun encodedHash(): String =
        java.util.Base64.getEncoder().encodeToString(fixedHash)

    /** Returns a Base64-encoded version of [fixedSalt] using java.util.Base64. */
    private fun encodedSalt(): String =
        java.util.Base64.getEncoder().encodeToString(fixedSalt)
}
