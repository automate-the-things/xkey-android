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
import com.automatethethings.xkey.crypto.KeystoreAeadCipher
import com.automatethethings.xkey.crypto.UserCancelledException
import com.automatethethings.xkey.pin.LockoutClock
import com.automatethethings.xkey.settings.VaultCheckMode
import com.automatethethings.xkey.settings.VaultCheckMode.BIOMETRIC
import com.automatethethings.xkey.settings.VaultCheckMode.DEVICE_CREDENTIAL
import com.automatethethings.xkey.settings.VaultCheckMode.OFF
import com.automatethethings.xkey.ui.FakeAndroidKeyStore
import java.io.File
import java.io.IOException
import java.security.MessageDigest
import javax.crypto.Cipher
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeoutOrNull
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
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

/** Unit tests for the phone's own vault under the second check: [PhoneVaultKeyring] with a [VaultCheck]. */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36], application = Application::class)
class CheckedPhoneVaultTest {

    @get:Rule
    val folder = TemporaryFolder()

    private val directory: File get() = File(folder.root, "phone")
    private val dekFile: File get() = File(directory, "dek")
    private val checkState: File get() = File(folder.root, "check/check.json")

    private var locked = false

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

    private val clock = object : LockoutClock {
        override fun elapsedRealtime(): Long = 1_000_000
        override fun bootId(): String = "example-boot"
        override fun currentTimeMillis(): Long = 1_700_000_000_000
    }

    @Before
    fun setUp() {
        FakeAndroidKeyStore.install()
        FakeAndroidKeyStore.clear()
    }

    @After
    fun tearDown() = FakeAndroidKeyStore.clear()

    private fun vault() = PhoneVaultKeyring(
        directory = directory,
        outermost = folder.root,
        screenLockSet = { true },
        deviceLocked = { locked },
        limits = { VaultUnlockLimits(MAX_ATTEMPTS, 30) },
        clock = clock,
        check = check
    )

    private suspend fun change(mode: VaultCheckMode) = check.change(mode, listOf(vault().checked))

    /** Makes a vault and closes it. Returns its data key and its code. */
    private suspend fun made(): Pair<ByteArray, CharArray> {
        val vault = vault()
        val code = vault.create()
        return vault.dataKey().encoded.also { vault.close() } to code
    }

    private suspend fun opened(): ByteArray = vault().apply { open() }.dataKey().encoded

    private fun layered() = when (val size = dekFile.length().toInt()) {
        PLAIN_SIZE -> false
        LAYERED_SIZE -> true
        else -> throw AssertionError("a file of $size bytes")
    }

    private suspend fun counted() = VaultAttempts(File(directory, "attempts")).read(SUBJECT).failedAttempts

    private inline fun <reified T : Throwable> refused(crossinline block: suspend () -> Unit): T =
        assertThrows(T::class.java) { runBlocking { block() } }

    private val cancels: suspend (() -> Cipher) -> Cipher = { throw UserCancelledException() }

    @Test
    fun `a vault made under the check opens after it only`() = runBlocking<Unit> {
        change(DEVICE_CREDENTIAL)
        val (dek, _) = made()
        assertTrue(layered())
        assertEquals("nobody is asked to make a vault", emptyList<VaultCheckMode>(), asked)
        val before = dekFile.readBytes()
        answer = cancels
        val vault = vault()

        refused<UserCancelledException> { vault.open() }
        assertFalse(vault.isOpen())
        assertArrayEquals(before, dekFile.readBytes())

        answer = { it() }
        vault.open()
        assertArrayEquals(dek, vault.dataKey().encoded)
        assertEquals(listOf(DEVICE_CREDENTIAL, DEVICE_CREDENTIAL), asked)
        vault.open()
        assertEquals("an open vault asks nobody", 2, asked.size)
    }

    @Test
    fun `every change rewraps the file and keeps the data key`() = runBlocking<Unit> {
        val (dek, _) = made()
        for ((mode, asks) in listOf(DEVICE_CREDENTIAL to 0, BIOMETRIC to 1, OFF to 1, BIOMETRIC to 0)) {
            asked.clear()

            change(mode)

            assertEquals(asks, asked.size)
            assertEquals(mode != OFF, layered())
            asked.clear()
            assertArrayEquals(dek, opened())
            assertEquals(if (mode == OFF) emptyList() else listOf(mode), asked)
        }
    }

    @Test
    fun `a change needs neither a vault nor its Keystore key`() = runBlocking<Unit> {
        change(BIOMETRIC)
        assertFalse(directory.exists())
        change(OFF)
        val (dek, code) = made()
        FakeAndroidKeyStore.keys.remove(PHONE_ALIAS)

        change(BIOMETRIC)

        assertTrue(layered())
        asked.clear()
        refused<PhoneVaultKeyGoneException> { vault().open() }
        assertEquals("nobody is asked for a vault that cannot open", 0, asked.size)
        val vault = vault()
        vault.recover(code)
        assertArrayEquals(dek, vault.dataKey().encoded)
    }

    @Test
    fun `a file the change did not reach needs the check, and gets its layer at the next opening`() = runBlocking<Unit> {
        val (dek, _) = made()
        check.change(BIOMETRIC, emptyList())
        answer = cancels
        refused<UserCancelledException> { vault().open() }
        assertFalse(layered())

        answer = { it() }
        assertArrayEquals(dek, opened())

        assertTrue(layered())
        assertArrayEquals(dek, opened())
    }

    @Test
    fun `a damaged file is left as it is by a change, and opens with the code`() = runBlocking<Unit> {
        val (dek, code) = made()
        dekFile.writeBytes(ByteArray(7))

        change(BIOMETRIC)
        assertEquals(7, dekFile.length().toInt())
        change(OFF)
        change(BIOMETRIC)

        refused<PhoneVaultUnreadableException> { vault().open() }
        val vault = vault()
        vault.recover(code)
        assertArrayEquals(dek, vault.dataKey().encoded)
        assertTrue(layered())
    }

    @Test
    fun `a changed layer opens nothing, and the vault opens with the code after one check`() = runBlocking<Unit> {
        change(BIOMETRIC)
        val (dek, code) = made()
        val content = dekFile.readBytes()
        for (at in listOf(1, 9, 50, content.size - 1)) {
            dekFile.writeBytes(content.copyOf().also { it[at] = (it[at].toInt() xor 1).toByte() })
            refused<PhoneVaultKeyGoneException> { vault().open() }
        }
        asked.clear()

        val vault = vault()
        vault.recover(code)

        assertArrayEquals(dek, vault.dataKey().encoded)
        assertEquals(listOf(BIOMETRIC), asked)
        assertArrayEquals(dek, opened())
    }

    @Test
    fun `a cancelled check recovers nothing and is no attempt`() = runBlocking<Unit> {
        change(BIOMETRIC)
        val (dek, code) = made()
        FakeAndroidKeyStore.keys.remove(PHONE_ALIAS)
        val before = dekFile.readBytes()
        answer = cancels

        refused<UserCancelledException> { vault().recover(code) }

        assertEquals(0, counted())
        assertArrayEquals(before, dekFile.readBytes())
        assertNull(FakeAndroidKeyStore.keys[PHONE_ALIAS])
        answer = { it() }
        val vault = vault()
        vault.recover(code)
        assertArrayEquals(dek, vault.dataKey().encoded)
    }

    @Test
    fun `a vault that opens is not recovered, and nothing is counted`() = runBlocking<Unit> {
        change(BIOMETRIC)
        val (_, code) = made()

        refused<PhoneVaultRecoveryNotNeededException> { vault().recover(code) }

        assertEquals(0, counted())
    }

    @Test
    fun `with the check's key lost the code opens the vault, under a new layer`() = runBlocking<Unit> {
        change(BIOMETRIC)
        val (dek, code) = made()
        FakeAndroidKeyStore.keys.keys.removeAll { it != PHONE_ALIAS }

        refused<PhoneVaultKeyGoneException> { vault().open() }
        refused<VaultCredentialRejectedException> { vault().recover(VaultRecoveryCode.generate()) }
        assertEquals(1, counted())
        val vault = vault()
        vault.recover(code)

        assertEquals(emptyList<VaultCheckMode>(), asked)
        assertArrayEquals(dek, vault.dataKey().encoded)
        assertTrue(layered())
        assertArrayEquals(dek, opened())
        assertEquals(listOf(BIOMETRIC), asked)
    }

    @Test
    fun `a check that cannot be read opens, makes and recovers nothing`() = runBlocking<Unit> {
        change(BIOMETRIC)
        val (dek, code) = made()
        val state = checkState.readText()
        checkState.writeText(state.replace("\"version\":1", "\"version\":2"))

        refused<PhoneVaultKeyRefusedException> { vault().open() }
        FakeAndroidKeyStore.keys.remove(PHONE_ALIAS)
        refused<PhoneVaultKeyRefusedException> { vault().recover(code) }
        assertEquals(0, counted())
        assertTrue(directory.deleteRecursively())
        val vault = vault()
        refused<IOException> { vault.create() }
        assertFalse(vault.isOpen())
        assertFalse(dekFile.exists())

        assertEquals(32, dek.size)
    }

    @Test
    fun `a device that locks during the check leaves the vault closed`() = runBlocking<Unit> {
        change(BIOMETRIC)
        made()
        answer = { cipher -> cipher().also { locked = true } }
        val vault = vault()

        refused<PhoneVaultDeviceLockedException> { vault.open() }

        assertFalse(vault.isOpen())
    }

    @Test
    fun `a close during the check leaves the vault closed`() = runBlocking<Unit> {
        change(BIOMETRIC)
        made()
        val vault = vault()
        answer = { cipher -> cipher().also { vault.close() } }

        refused<PasswordStoreLockedException> { vault.open() }

        assertFalse(vault.isOpen())
    }

    @Test
    fun `a caller that gives up ends the wait for the user, also in a recovery`() = runBlocking<Unit> {
        change(BIOMETRIC)
        val (dek, code) = made()
        for (waits in listOf<suspend (PhoneVaultKeyring) -> Unit>({ it.open() }, { it.recover(code) })) {
            val waiting = CompletableDeferred<Unit>()
            answer = {
                waiting.complete(Unit)
                awaitCancellation()
            }
            val call = async(Dispatchers.IO) { waits(vault()) }
            waiting.await()

            assertEquals(Unit, withTimeoutOrNull(10_000) { call.cancelAndJoin() })
        }
        answer = { it() }
        assertArrayEquals(dek, opened())
    }

    private companion object {
        const val PHONE_ALIAS = KeystoreAeadCipher.PASSWORD_VAULT_PHONE_ALIAS
        const val MAX_ATTEMPTS = 3
        const val PLAIN_SIZE = 1 + 12 + 32 + 16

        /** A version, the name of the layer's key, the layer's own 60 bytes and the file under it. */
        const val LAYERED_SIZE = 1 + 8 + 60 + PLAIN_SIZE

        val SUBJECT: String = MessageDigest.getInstance("SHA-256")
            .digest("xkey/password-vault/phone/v1".toByteArray()).joinToString("") { "%02x".format(it) }
    }
}
