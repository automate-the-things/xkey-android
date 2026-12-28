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

import android.app.Application
import com.automatethethings.xkey.crypto.UserCancelledException
import com.automatethethings.xkey.pin.LockoutClock
import com.automatethethings.xkey.pin.PinHasher
import com.automatethethings.xkey.settings.VaultCheckMode
import com.automatethethings.xkey.settings.VaultCheckMode.BIOMETRIC
import com.automatethethings.xkey.settings.VaultCheckMode.DEVICE_CREDENTIAL
import com.automatethethings.xkey.settings.VaultCheckMode.OFF
import com.automatethethings.xkey.ui.FakeAndroidKeyStore
import java.io.File
import java.io.IOException
import java.security.MessageDigest
import java.util.Base64
import javax.crypto.Cipher
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeoutOrNull
import org.bouncycastle.util.encoders.Hex
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/** Unit tests for the desktop vaults under the second check: [PasswordVault] and [VaultKeyring] with a [VaultCheck]. */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36], application = Application::class)
class CheckedPasswordVaultTest {

    @get:Rule
    val folder = TemporaryFolder()

    private val root: File get() = File(folder.root, "password_vault")

    /** The modes the user was asked for, in order. */
    private val asked = mutableListOf<VaultCheckMode>()
    private var answer: suspend (cipher: () -> Cipher) -> Cipher = { it() }

    private val check by lazy {
        VaultCheck(
            directory = File(folder.root, "check"),
            outermost = folder.root,
            prompt = { mode, cipher ->
                asked += mode
                answer(cipher)
            }
        )
    }
    private val checkState: File get() = File(folder.root, "check/check.json")

    private val attempts by lazy { VaultAttempts(File(folder.root, "attempts")) }
    private val clock = object : LockoutClock {
        override fun elapsedRealtime(): Long = 1_000_000
        override fun bootId(): String = "example-boot"
        override fun currentTimeMillis(): Long = 1_700_000_000_000
    }

    private val realGenerator = PinHasher.generator

    @Before
    fun setUp() {
        FakeAndroidKeyStore.install()
        FakeAndroidKeyStore.clear()
        // Argon2id is not under test: the passphrase itself is the key.
        PinHasher.generator = { _, input, out -> input.copyInto(out) }
    }

    @After
    fun tearDown() {
        PinHasher.generator = realGenerator
        FakeAndroidKeyStore.clear()
    }

    private fun keyring(subject: String) =
        VaultKeyring(root, PasswordVault.TENANT, subject, syncDirectory = VaultFiles::syncDirectory, check = check)

    private fun vault(desktop: ByteArray = DESKTOP) =
        PasswordVault(attempts, { VaultUnlockLimits(MAX_ATTEMPTS, 60) }, clock, ::keyring).apply { bind(desktop) }

    private val vaults by lazy { listOf(PasswordVaults(root, ::keyring).checked) }

    private suspend fun change(mode: VaultCheckMode) = check.change(mode, vaults)

    private fun passphrase(n: Int) = PasswordVaultCredential.Passphrase(fixtureSecret(n, 12).toByteArray())

    private fun subjectOf(desktop: ByteArray) =
        Hex.toHexString(MessageDigest.getInstance("SHA-256").digest(desktop))

    private suspend fun records(desktop: ByteArray = DESKTOP) = keyring(subjectOf(desktop)).list()

    private suspend fun factors(desktop: ByteArray = DESKTOP) = records(desktop).filter { it.unlocks }

    private suspend fun counted() = attempts.read(subjectOf(DESKTOP)).failedAttempts

    private fun fileOf(record: VaultFactorRecord) = File(root, "${subjectOf(DESKTOP)}/${record.id}.json")

    private fun dekOf(vault: PasswordVault): ByteArray? =
        (PasswordVault::class.java.getDeclaredField("dek").apply { isAccessible = true }.get(vault) as ByteArray?)?.copyOf()

    /** Enrolls [passphrase] 1 and returns the vault's data key and its recovery code. */
    private suspend fun enrolled(desktop: ByteArray = DESKTOP): Pair<ByteArray, CharArray> {
        val vault = vault(desktop)
        val code = checkNotNull(vault.enroll(passphrase(1)).recoveryCode)
        return checkNotNull(dekOf(vault)) to code
    }

    private suspend fun openedWith(n: Int, desktop: ByteArray = DESKTOP): ByteArray? =
        vault(desktop).apply { unlock(passphrase(n)) }.let(::dekOf)

    private inline fun <reified T : Throwable> refused(crossinline block: suspend () -> Unit): T =
        assertThrows(T::class.java) { runBlocking { block() } }

    // Opening

    @Test
    fun `a factor stored under the check does not open without it, and a cancelled one is no attempt`() = runBlocking<Unit> {
        change(DEVICE_CREDENTIAL)
        val (dek, _) = enrolled()
        val factor = factors().single()
        assertEquals(120, factor.wrappedDek.size)
        assertNull(records().single { !it.unlocks }.checkedBy)
        assertTrue(asked.isEmpty())
        answer = { throw UserCancelledException() }
        val vault = vault()

        refused<UserCancelledException> { vault.unlock(passphrase(1)) }
        assertTrue(vault.isLocked())
        assertEquals(0, counted())
        refused<IllegalStateException> { keyring(subjectOf(DESKTOP)).unwrap(factor, passphrase(1)) }
        // A keyring that knows of no check cannot get past it either.
        val unaware = VaultKeyring(root, PasswordVault.TENANT, subjectOf(DESKTOP))
        refused<VaultCheckGoneException> { unaware.lift(listOf(factor)) }

        answer = { it() }
        vault.unlock(passphrase(1))
        assertArrayEquals(dek, dekOf(vault))
    }

    @Test
    fun `one check opens a vault with many factors, and a wrong passphrase counts after it`() = runBlocking<Unit> {
        change(BIOMETRIC)
        val vault = vault().apply { enroll(passphrase(1)) }
        for (n in 2..4) vault.enroll(passphrase(n))
        assertTrue(asked.isEmpty())

        openedWith(4)
        assertEquals(listOf(BIOMETRIC), asked)
        refused<VaultCredentialRejectedException> { openedWith(9) }
        assertEquals(1, counted())
        assertEquals(2, asked.size)
    }

    @Test
    fun `nobody is asked for a vault that is locked out, or that has no factor of the type`() = runBlocking<Unit> {
        change(BIOMETRIC)
        enrolled()
        val key = PasswordVaultCredential.Key("piv", "0".repeat(64), ByteArray(32))
        repeat(MAX_ATTEMPTS) { refused<VaultCredentialRejectedException> { vault().unlock(key) } }

        refused<VaultUnlockLockedOutException> { openedWith(1) }
        refused<VaultUnlockLockedOutException> { vault().recover("A".repeat(32).toCharArray(), passphrase(2)) }

        assertTrue(asked.isEmpty())
    }

    @Test
    fun `an open vault adds, rotates and removes factors without a check, each under the layer`() = runBlocking<Unit> {
        change(BIOMETRIC)
        val vault = vault()
        val first = vault.enroll(passphrase(1)).factor
        val second = vault.enroll(passphrase(2)).factor
        vault.rotate(second.id, passphrase(3))
        vault.removeFactor(first.id)

        assertTrue(asked.isEmpty())
        assertEquals(checkNotNull(check.authorize()).generation, factors().single().checkedBy)
        assertArrayEquals(dekOf(vault), openedWith(3))
    }

    @Test
    fun `a layer moved to another factor opens nothing`() = runBlocking<Unit> {
        change(BIOMETRIC)
        val vault = vault().apply { enroll(passphrase(1)) }
        vault.enroll(passphrase(2))
        val (one, other) = factors()
        val moved = one.withWrap(other.wrappedDek, other.checkedBy)

        refused<VaultCheckGoneException> { keyring(subjectOf(DESKTOP)).lift(listOf(moved)) }
    }

    // Changes of the setting

    @Test
    fun `every change rewraps every vault and keeps every data key`() = runBlocking<Unit> {
        val deks = listOf(DESKTOP, OTHER_DESKTOP).associateWith { enrolled(it).first }
        for ((mode, asks) in listOf(DEVICE_CREDENTIAL to 0, BIOMETRIC to 1, OFF to 1, BIOMETRIC to 0)) {
            asked.clear()

            change(mode)

            assertEquals(asks, asked.size)
            for ((desktop, dek) in deks) {
                assertEquals(mode == OFF, factors(desktop).single().checkedBy == null)
                asked.clear()
                assertArrayEquals(dek, openedWith(1, desktop))
                assertEquals(if (mode == OFF) emptyList() else listOf(mode), asked)
            }
        }
    }

    @Test
    fun `a factor the change did not reach needs the check, and gets its layer at the next opening`() = runBlocking<Unit> {
        val (dek, _) = enrolled()
        // Cut short once the check is on, before the first vault.
        check.change(BIOMETRIC, emptyList())
        answer = { throw UserCancelledException() }
        refused<UserCancelledException> { openedWith(1) }
        assertNull(factors().single().checkedBy)

        answer = { it() }
        assertArrayEquals(dek, openedWith(1))

        assertFalse(factors().single().checkedBy == null)
        assertArrayEquals(dek, openedWith(1))
    }

    @Test
    fun `a vault is not rewritten while an unlock waits for the user`() = runBlocking<Unit> {
        change(BIOMETRIC)
        val (dek, _) = enrolled()
        val waiting = CompletableDeferred<Unit>()
        val confirmed = CompletableDeferred<Unit>()
        answer = { cipher ->
            answer = { it() }
            waiting.complete(Unit)
            confirmed.await()
            cipher()
        }
        val opened = async(Dispatchers.IO) { openedWith(1) }
        waiting.await()
        val change = async(Dispatchers.IO) { change(OFF) }
        assertNull(withTimeoutOrNull(300) { change.join() })
        assertFalse(factors().single().checkedBy == null)

        confirmed.complete(Unit)

        assertArrayEquals(dek, opened.await())
        change.await()
        assertNull(factors().single().checkedBy)
        assertArrayEquals(dek, openedWith(1))
    }

    @Test
    fun `a factor is not stored without its layer when the check cannot be read`() = runBlocking<Unit> {
        change(BIOMETRIC)
        val vault = vault().apply { enroll(passphrase(1)) }
        val before = records().map { it.id }
        checkState.writeText(checkState.readText().replace("\"version\":1", "\"version\":2"))

        refused<IOException> { vault.enroll(passphrase(2)) }

        assertEquals(before, records().map { it.id })
    }

    // Recovery

    @Test
    fun `a recovery needs the check, and a cancelled one is no attempt`() = runBlocking<Unit> {
        change(BIOMETRIC)
        val (dek, code) = enrolled()
        answer = { throw UserCancelledException() }

        refused<UserCancelledException> { vault().recover(code, passphrase(2)) }
        assertEquals(0, counted())
        assertEquals(1, factors().size)

        answer = { it() }
        val vault = vault()
        vault.recover(code, passphrase(2))
        assertArrayEquals(dek, dekOf(vault))
        assertEquals(2, asked.size)
        assertArrayEquals(dek, openedWith(2))
    }

    @Test
    fun `with the check's key lost only the code opens the vault, and the new factor is under a new layer`() = runBlocking<Unit> {
        change(BIOMETRIC)
        val (dek, code) = enrolled()
        val old = factors().single()
        FakeAndroidKeyStore.keys.clear()

        refused<VaultCheckGoneException> { openedWith(1) }
        assertEquals(0, counted())
        refused<VaultCredentialRejectedException> { vault().recover("A".repeat(32).toCharArray(), passphrase(2)) }
        assertEquals(1, counted())
        vault().recover(code, passphrase(2))
        assertTrue(asked.isEmpty())

        assertArrayEquals(dek, openedWith(2))
        assertEquals(listOf(BIOMETRIC), asked)
        assertEquals(0, counted())
        assertNotEquals(old.checkedBy, factors().single { it.id != old.id }.checkedBy)
        // The old factor is listed still, and opens nothing until it is rotated.
        refused<VaultCredentialRejectedException> { openedWith(1) }
        vault().apply { unlock(passphrase(2)) }.rotate(old.id, passphrase(1))
        assertArrayEquals(dek, openedWith(1))
    }

    @Test
    fun `a deleted state does not turn the check off`() = runBlocking<Unit> {
        change(BIOMETRIC)
        enrolled()
        assertTrue(checkState.delete())

        refused<VaultCheckGoneException> { openedWith(1) }
        assertTrue(asked.isEmpty())
    }

    // The record

    @Test
    fun `a record that names a check it cannot have is refused`() = runBlocking<Unit> {
        change(BIOMETRIC)
        enrolled()
        val factor = factors().single()
        val recovery = records().single { !it.unlocks }
        val generation = checkNotNull(factor.checkedBy)
        val short = Base64.getEncoder().encodeToString(ByteArray(VaultFactorRecord.WRAPPED_DEK_SIZE))
        VaultFactorRecord.fromJson(factor.toJson())

        for (damaged in listOf(
            recovery.toJson().put("check_key", generation),
            factor.toJson().put("check_key", ""),
            factor.toJson().put("check_key", generation.uppercase() + "0"),
            factor.toJson().put("check_key", 1),
            factor.toJson().put("check_key", JSONObject.NULL),
            factor.toJson().put("wrapped_dek", short),
            factor.toJson().apply { remove("check_key") }
        )) refused<IOException> { VaultFactorRecord.fromJson(damaged) }

        fileOf(factor).writeText(factor.toJson().apply { remove("check_key") }.toString())
        refused<PasswordVaultFactorsUnreadableException> { openedWith(1) }
    }

    private companion object {
        const val MAX_ATTEMPTS = 3
        val DESKTOP = ByteArray(32) { 1 }
        val OTHER_DESKTOP = ByteArray(32) { 2 }
    }
}
