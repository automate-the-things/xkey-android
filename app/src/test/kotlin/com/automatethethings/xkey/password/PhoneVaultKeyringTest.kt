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
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import com.automatethethings.xkey.crypto.AppDataKey
import com.automatethethings.xkey.crypto.KeystoreAeadCipher
import com.automatethethings.xkey.pin.LockoutClock
import com.automatethethings.xkey.testing.ReleaseMocks
import com.automatethethings.xkey.ui.FakeAndroidKeyStore
import io.mockk.every
import io.mockk.mockk
import java.io.File
import java.io.IOException
import java.nio.file.Path
import java.security.GeneralSecurityException
import java.security.Key
import java.security.KeyStoreException
import java.security.KeyStoreSpi
import java.security.MessageDigest
import java.security.Provider
import java.security.ProviderException
import java.security.Security
import java.security.UnrecoverableKeyException
import java.util.Collections
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import javax.crypto.Cipher
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/** Unit tests for [PhoneVaultKeyring] over real files and a software Keystore. */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36], application = Application::class)
class PhoneVaultKeyringTest {

    @get:Rule
    val releaseMocks = ReleaseMocks()

    @get:Rule
    val folder = TemporaryFolder()

    private val outermost: File get() = File(folder.root, "password_vault")
    private val directory: File get() = File(outermost, "phone")
    private val dekFile: File get() = File(directory, "dek")
    private val confirmedFile: File get() = File(directory, "confirmed.json")
    private val recoveryDirectory: File get() = File(directory, "recovery/$SUBJECT")

    private var lockSet = true
    private var locked = false

    /** Runs before each answer to whether the device is locked. */
    private var onLockQuestion: () -> Unit = {}

    /** Runs before each sync of a directory. */
    private var onSync: () -> Unit = {}

    /** The lockout's fake clock, in epoch milliseconds: the monotonic and the wall clock, on one boot. */
    private var now = 1_700_000_000_000L

    private val lockoutClock = object : LockoutClock {
        override fun elapsedRealtime(): Long = now
        override fun bootId(): String = "example-boot"
        override fun currentTimeMillis(): Long = now
    }

    private fun sync(directory: Path) {
        onSync()
        VaultFiles.syncDirectory(directory)
    }

    private fun vault() = PhoneVaultKeyring(
        directory = directory,
        outermost = outermost,
        screenLockSet = { lockSet },
        deviceLocked = {
            onLockQuestion()
            locked
        },
        limits = { VaultUnlockLimits(MAX_ATTEMPTS, LOCKOUT_SECONDS) },
        clock = lockoutClock,
        check = VaultCheck(File(folder.root, "check"), folder.root, prompt = { _, _ -> error("the check is off") }),
        syncDirectory = ::sync
    )

    @Before
    fun setUp() {
        FakeAndroidKeyStore.install()
        FakeAndroidKeyStore.clear()
    }

    @After
    fun tearDown() = FakeAndroidKeyStore.clear()

    /** Starts over: no vault, no key, a device that is unlocked and has a screen lock. */
    private fun startOver() {
        outermost.deleteRecursively()
        FakeAndroidKeyStore.clear()
        onSync = {}
        onLockQuestion = {}
        lockSet = true
        locked = false
    }

    private fun loseKey() = assertNotNull(FakeAndroidKeyStore.keys.remove(ALIAS))

    /** A key the platform's cipher refuses: its bytes are no AES key's. */
    private fun refuseKey(encoded: () -> ByteArray = { ByteArray(5) }) {
        FakeAndroidKeyStore.keys[ALIAS] = object : SecretKey {
            override fun getAlgorithm(): String = "AES"
            override fun getFormat(): String? = null
            override fun getEncoded(): ByteArray = encoded()
        }
    }

    private fun recoveryRecords(): List<String> = recoveryDirectory.list().orEmpty().sorted()

    private fun heldBy(vault: PhoneVaultKeyring): AppDataKey? =
        PhoneVaultKeyring::class.java.getDeclaredField("held").apply { isAccessible = true }.get(vault) as AppDataKey?

    private fun dekOf(vault: PhoneVaultKeyring): ByteArray = vault.dataKey().encoded

    private inline fun <reified T : Throwable> refused(what: String = "", crossinline block: suspend () -> Unit): T =
        assertThrows(what, T::class.java) { runBlocking { block() } }

    /** The process dies: nothing after it runs, unlike after an [IOException]. */
    private class Crash : Error()

    /** What a vault was made with: its data key and the code that opens it. */
    private class Made(val dek: ByteArray, val code: CharArray)

    /** Makes a vault and closes it. */
    private suspend fun made(confirmed: Boolean = false): Made {
        val vault = vault()
        val code = vault.create()
        if (confirmed) vault.confirmRecoveryCode()
        return Made(dekOf(vault), code).also { vault.close() }
    }

    private suspend fun failedAttempts(): Int = VaultAttempts(File(directory, "attempts")).read(SUBJECT).failedAttempts

    /** The vault's files but the counter's, by name and content. */
    private fun files(): Map<String, String> = directory.walk()
        .filter { it.isFile && !it.startsWith(File(directory, "attempts")) }
        .associate { it.relativeTo(directory).path to it.readBytes().contentToString() }

    /** Expects a new instance to open with [code] once the Keystore key is lost. Returns the code after it. */
    private suspend fun assertCodeOpens(what: String, code: CharArray, dek: ByteArray): CharArray {
        FakeAndroidKeyStore.keys.remove(ALIAS)
        val vault = vault()
        val next = vault.recover(code)
        assertArrayEquals(what, dek, dekOf(vault))
        return next
    }

    private fun cipher(mode: Int, iv: ByteArray, associated: String = ASSOCIATED_DATA): Cipher =
        Cipher.getInstance("AES/GCM/NoPadding").apply {
            init(mode, FakeAndroidKeyStore.keys.getValue(ALIAS), GCMParameterSpec(128, iv))
            updateAAD(associated.toByteArray())
        }

    // The key and its file

    @Test
    fun `a new vault is open and opens again in a new instance with the same data key`() = runBlocking<Unit> {
        val vault = vault()
        assertFalse(vault.isOpen())

        vault.create()

        assertTrue(vault.isOpen())
        val again = vault()
        assertFalse(again.isOpen())
        refused<PasswordStoreLockedException> { again.dataKey() }
        again.open()
        assertTrue(again.isOpen())
        assertArrayEquals(dekOf(vault), dekOf(again))
        assertEquals(32, dekOf(again).size)
    }

    @Test
    fun `the Keystore key is AES-256-GCM and needs an unlocked device`() = runBlocking<Unit> {
        vault().create()
        assertSpec()
    }

    private fun assertSpec() {
        val spec = FakeAndroidKeyStore.specs.getValue(ALIAS)
        assertTrue(spec.isUnlockedDeviceRequired)
        assertFalse(spec.isUserAuthenticationRequired)
        assertEquals(256, spec.keySize)
        assertArrayEquals(arrayOf(KeyProperties.BLOCK_MODE_GCM), spec.blockModes)
        assertArrayEquals(arrayOf(KeyProperties.ENCRYPTION_PADDING_NONE), spec.encryptionPaddings)
        assertEquals(KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT, spec.purposes)
    }

    @Test
    fun `the file is a version, an IV and the sealed data key`() = runBlocking<Unit> {
        val vault = vault()
        vault.create()

        val content = dekFile.readBytes()

        assertEquals(1 + 12 + 32 + 16, content.size)
        assertEquals(1, content[0].toInt())
        val opened = cipher(Cipher.DECRYPT_MODE, content.copyOfRange(1, 13)).doFinal(content, 13, 48)
        assertArrayEquals(dekOf(vault), opened)
        assertEquals(setOf("dek", "recovery"), directory.list().orEmpty().toSet())
    }

    @Test
    fun `closing zeroes the data key and may be repeated`() = runBlocking<Unit> {
        val vault = vault()
        vault.create()
        val held = checkNotNull(heldBy(vault))

        vault.close()
        vault.close()

        assertFalse(vault.isOpen())
        assertTrue(held.isWiped())
        assertArrayEquals(ByteArray(32), held.copyBytes())
        refused<PasswordStoreLockedException> { vault.dataKey() }
        vault.open()
        assertTrue(vault.isOpen())
    }

    @Test
    fun `opening an open vault changes nothing`() = runBlocking<Unit> {
        val vault = vault()
        vault.create()
        val held = heldBy(vault)

        vault.open()

        assertTrue(held === heldBy(vault))
        assertFalse(checkNotNull(held).isWiped())
    }

    @Test
    fun `a close while the vault opens leaves it closed`() = runBlocking<Unit> {
        made()
        val vault = vault()
        onLockQuestion = {
            onLockQuestion = {}
            vault.close()
        }

        refused<PasswordStoreLockedException> { vault.open() }

        assertFalse(vault.isOpen())
    }

    @Test
    fun `a close while the vault is made leaves it closed`() = runBlocking<Unit> {
        val vault = vault()
        onSync = { vault.close() }

        vault.create()

        assertFalse(vault.isOpen())
        vault.open()
        assertTrue(vault.isOpen())
    }

    // The screen lock and the locked device

    @Test
    fun `without a screen lock no vault is made or opened`() = runBlocking<Unit> {
        lockSet = false
        refused<PhoneVaultNoScreenLockException> { vault().create() }
        assertFalse(outermost.exists())
        assertTrue(FakeAndroidKeyStore.keys.isEmpty())

        startOver()
        made()
        lockSet = false
        val vault = vault()
        refused<PhoneVaultNoScreenLockException> { vault.open() }
        assertFalse(vault.isOpen())
    }

    @Test
    fun `on a locked device no vault is made or opened`() = runBlocking<Unit> {
        locked = true
        refused<PhoneVaultDeviceLockedException> { vault().create() }
        assertFalse(outermost.exists())
        assertTrue(FakeAndroidKeyStore.keys.isEmpty())

        startOver()
        made()
        locked = true
        val vault = vault()
        refused<PhoneVaultDeviceLockedException> { vault.open() }
        assertFalse(vault.isOpen())
    }

    @Test
    fun `a device that locks while the vault opens closes it`() = runBlocking<Unit> {
        made()
        val vault = vault()
        // The first answer is still that it is unlocked.
        onLockQuestion = { onLockQuestion = { locked = true } }

        refused<PhoneVaultDeviceLockedException> { vault.open() }

        assertFalse(vault.isOpen())
    }

    @Test
    fun `taking the data key on a locked device closes the vault and gives nothing`() = runBlocking<Unit> {
        val vault = vault()
        vault.create()
        val held = checkNotNull(heldBy(vault))
        locked = true

        refused<PhoneVaultDeviceLockedException> { vault.dataKey() }

        assertFalse(vault.isOpen())
        assertTrue(held.isWiped())
        locked = false
        refused<PasswordStoreLockedException> { vault.dataKey() }
    }

    // What does not open

    @Test
    fun `no vault, a gone key and a refused key are told apart and change nothing`() = runBlocking<Unit> {
        refused<VaultNotInitializedException> { vault().open() }
        assertFalse(outermost.exists())

        made()
        val content = dekFile.readBytes()
        loseKey()
        refused<PhoneVaultKeyGoneException> { vault().open() }
        assertFalse("no key is made", ALIAS in FakeAndroidKeyStore.keys)
        assertArrayEquals(content, dekFile.readBytes())

        refuseKey()
        val refusal = refused<PhoneVaultKeyRefusedException> { vault().open() }
        assertTrue("$refusal", generateSequence<Throwable>(refusal) { it.cause }.any { it is GeneralSecurityException })
        assertArrayEquals(content, dekFile.readBytes())
    }

    @Test
    fun `a key the cipher calls permanently invalidated is gone`() = runBlocking<Unit> {
        made()
        refuseKey { throw ProviderException(KeyPermanentlyInvalidatedException("example")) }
        refused<PhoneVaultKeyGoneException> { vault().open() }

        refuseKey { throw ProviderException("example") }
        refused<PhoneVaultKeyRefusedException> { vault().open() }
    }

    /** A provider whose Keystore is [store]. */
    private class KeystoreOf(private val store: KeyStoreSpi) : Provider(KEYSTORE, 1.0, "example") {
        init {
            putService(object : Service(this, "KeyStore", KEYSTORE, KeyStoreSpi::class.java.name, null, null) {
                override fun newInstance(constructorParameter: Any?): Any = store
            })
        }
    }

    @Test
    fun `a lookup that fails is a gone key only without a cause of the Keystore's`() = runBlocking<Unit> {
        made()
        var failure = UnrecoverableKeyException("example")
        val failing = mockk<KeyStoreSpi>(relaxed = true) {
            every { engineGetKey(any(), any()) } answers { throw failure }
        }
        Security.removeProvider(KEYSTORE)
        Security.addProvider(KeystoreOf(failing))
        try {
            refused<PhoneVaultKeyGoneException> { vault().open() }

            failure = UnrecoverableKeyException("example").apply { initCause(KeyStoreException("example")) }
            refused<PhoneVaultKeyRefusedException> { vault().open() }
        } finally {
            Security.removeProvider(KEYSTORE)
            FakeAndroidKeyStore.install()
        }
        vault().open()
    }

    @Test
    fun `a file that is not this vault's opens nothing and stays`() = runBlocking<Unit> {
        made()
        val good = dekFile.readBytes()
        val iv = ByteArray(12) { 7 }
        val elsewhere = byteArrayOf(1) + iv + cipher(Cipher.ENCRYPT_MODE, iv, "example").doFinal(ByteArray(32))
        val short = byteArrayOf(1) + iv + cipher(Cipher.ENCRYPT_MODE, iv).doFinal(ByteArray(31))
        val bad = mapOf(
            "other associated data" to elsewhere,
            "a short data key" to short,
            "another version" to good.copyOf().also { it[0] = 2 },
            "empty" to ByteArray(0),
            "a byte missing" to good.copyOf(good.size - 1),
            "a byte too many" to good + 0,
            "a changed IV" to good.copyOf().also { it[1] = (it[1] + 1).toByte() },
            "a changed ciphertext" to good.copyOf().also { it[13] = (it[13] + 1).toByte() },
            "a changed tag" to good.copyOf().also { it[60] = (it[60] + 1).toByte() }
        )
        for ((what, content) in bad) {
            dekFile.writeBytes(content)
            val vault = vault()
            refused<PhoneVaultUnreadableException>(what) { vault.open() }
            assertFalse(what, vault.isOpen())
            assertArrayEquals(what, content, dekFile.readBytes())
        }
        dekFile.writeBytes(good)
        vault().open()
    }

    // Making a vault

    @Test
    fun `a vault is never replaced`() = runBlocking<Unit> {
        val dek = made().dek
        val content = dekFile.readBytes()
        val key = FakeAndroidKeyStore.keys.getValue(ALIAS)
        refused<PhoneVaultExistsException> { vault().create() }

        loseKey()
        refused<PhoneVaultExistsException> { vault().create() }

        dekFile.writeBytes(ByteArray(3))
        refused<PhoneVaultExistsException> { vault().create() }

        dekFile.delete()
        confirmedFile.writeText("{}")
        refused<PhoneVaultExistsException> { vault().create() }
        refused<PhoneVaultUnreadableException> { vault().open() }

        assertFalse("no key is made", ALIAS in FakeAndroidKeyStore.keys)
        assertEquals("the recovery record stays", 1, recoveryRecords().size)
        dekFile.writeBytes(content)
        FakeAndroidKeyStore.keys[ALIAS] = key
        val vault = vault()
        vault.open()
        assertArrayEquals(dek, dekOf(vault))
    }

    @Test
    fun `two instances that create at once make one key and one vault`() = runBlocking<Unit> {
        val questions = AtomicInteger()
        onLockQuestion = { questions.incrementAndGet() }
        val keysSeen = Collections.synchronizedSet(mutableSetOf<Key>())
        val underWay = CountDownLatch(1)
        val goOn = CountDownLatch(1)
        // The first one stops after it found no vault and before it makes a key.
        onSync = {
            FakeAndroidKeyStore.keys[ALIAS]?.let(keysSeen::add)
            underWay.countDown()
            assertTrue(goOn.await(30, TimeUnit.SECONDS))
        }
        val first = vault()
        val second = vault()

        val firstCode = async(Dispatchers.IO) { runCatching { first.create() } }
        assertTrue(underWay.await(30, TimeUnit.SECONDS))
        val askedByFirst = questions.get()
        // Runs here until it has to wait.
        val secondCode = async(start = CoroutineStart.UNDISPATCHED) { runCatching { second.create() } }
        val askedByBoth = questions.get()
        goOn.countDown()

        val code = firstCode.await().getOrThrow()
        val refusal = secondCode.await().exceptionOrNull()
        assertTrue("the second is refused: $refusal", refusal is PhoneVaultExistsException)
        assertEquals("the second waits before it looks at anything", askedByFirst, askedByBoth)
        assertFalse(second.isOpen())
        assertEquals("one key is made", setOf(FakeAndroidKeyStore.keys.getValue(ALIAS)), keysSeen.toSet())
        assertEquals("one recovery record is stored", 1, recoveryRecords().size)
        val dek = dekOf(first)
        second.open()
        assertArrayEquals("the one key opens the one vault", dek, dekOf(second))
        assertCodeOpens("the one code opens it", code, dek)
    }

    @Test
    fun `a write that fails while the vault is made leaves it closed`() = runBlocking<Unit> {
        for (kind in listOf<() -> Throwable>({ IOException("example") }, { Crash() })) {
            var failures = 0
            while (true) {
                startOver()
                var left = failures + 1
                onSync = { if (--left == 0) throw kind() }
                val vault = vault()
                val made = try {
                    vault.create()
                    true
                } catch (e: IOException) {
                    false
                } catch (e: Crash) {
                    false
                }
                if (made) break
                failures++
                val what = "write $failures"
                onSync = {}
                assertFalse(what, vault.isOpen())
                val again = vault()
                if (dekFile.exists()) {
                    again.open()
                    assertFalse(what, again.isRecoveryCodeConfirmed())
                    refused<PhoneVaultExistsException>(what) { again.create() }
                } else {
                    refused<VaultNotInitializedException>(what) { again.open() }
                    again.create()
                    assertEquals("$what: what was left is removed", 1, recoveryRecords().size)
                }
            }
            assertTrue("only $failures writes", failures >= 4)
        }
    }

    // The recovery code

    @Test
    fun `a vault whose key is gone opens with its code, which is replaced`() = runBlocking<Unit> {
        val made = made(confirmed = true)
        loseKey()
        val vault = vault()

        val code = vault.recover(made.code)

        assertTrue(vault.isOpen())
        assertArrayEquals(made.dek, dekOf(vault))
        assertSpec()
        assertFalse(code.contentEquals(made.code))
        assertFalse("a new code is unconfirmed", vault.isRecoveryCodeConfirmed())
        assertEquals(1, recoveryRecords().size)
        assertEquals(0, failedAttempts())
        val again = vault()
        again.open()
        assertArrayEquals(made.dek, dekOf(again))

        loseKey()
        refused<VaultCredentialRejectedException> { vault.recover(made.code) }
        refused<VaultCredentialRejectedException> { vault().recover(made.code) }
        assertCodeOpens("the new code", code, made.dek)
    }

    @Test
    fun `a vault whose file does not open does so with its code`() = runBlocking<Unit> {
        val damages = mapOf<String, () -> Unit>(
            "a damaged file" to { dekFile.writeBytes(ByteArray(3)) },
            "a missing file" to { assertTrue(dekFile.delete()) },
            // What a recovery that ended after it had made the key leaves.
            "a file under the key before" to {
                FakeAndroidKeyStore.keys[ALIAS] = SecretKeySpec(ByteArray(32) { 7 }, "AES")
            }
        )
        for ((what, damage) in damages) {
            startOver()
            val made = made(confirmed = true)
            damage()
            val vault = vault()
            refused<PhoneVaultUnreadableException>(what) { vault.open() }
            vault.recover(made.code)
            assertArrayEquals(what, made.dek, dekOf(vault))
            vault().open()
        }
    }

    @Test
    fun `wrong codes are counted, change nothing and lock the recovery out`() = runBlocking<Unit> {
        val made = made(confirmed = true)
        val wrong = VaultRecoveryCode.generate()
        loseKey()
        val files = files()

        for (failed in 1..MAX_ATTEMPTS) {
            val vault = vault()
            refused<VaultCredentialRejectedException> { vault.recover(wrong) }
            assertEquals("a new instance counts on", failed, failedAttempts())
            assertFalse(vault.isOpen())
        }
        assertEquals(files, files())
        assertFalse("no key is made", ALIAS in FakeAndroidKeyStore.keys)

        refused<VaultUnlockLockedOutException> { vault().recover(made.code) }
        assertEquals("the right code was not tried", MAX_ATTEMPTS, failedAttempts())
        assertEquals(files, files())

        now += LOCKOUT_SECONDS * 1000L
        assertCodeOpens("after the lockout", made.code, made.dek)
        assertEquals(0, failedAttempts())
    }

    @Test
    fun `a recovery that cannot be or is not needed is refused and not counted`() = runBlocking<Unit> {
        refused<VaultNotInitializedException> { vault().recover(VaultRecoveryCode.generate()) }
        assertFalse(outermost.exists())

        val made = made()
        val key = FakeAndroidKeyStore.keys.getValue(ALIAS)
        val files = files()
        for (code in listOf(made.code, VaultRecoveryCode.generate())) {
            refused<PhoneVaultRecoveryNotNeededException> { vault().recover(code) }
            refuseKey()
            refused<PhoneVaultKeyRefusedException> { vault().recover(code) }
            FakeAndroidKeyStore.keys[ALIAS] = key
        }

        loseKey()
        refused<VaultCredentialInvalidException> { vault().recover("example".toCharArray()) }
        lockSet = false
        refused<PhoneVaultNoScreenLockException> { vault().recover(made.code) }
        lockSet = true
        locked = true
        refused<PhoneVaultDeviceLockedException> { vault().recover(made.code) }
        locked = false

        assertEquals(0, failedAttempts())
        assertEquals(files, files())
        assertFalse("no key is made", ALIAS in FakeAndroidKeyStore.keys)
        assertCodeOpens("the code is as good as before", made.code, made.dek)
    }

    @Test
    fun `a close or a lock while the vault is recovered leaves it closed`() = runBlocking<Unit> {
        val made = made()
        loseKey()
        val vault = vault()
        onSync = { vault.close() }

        val code = vault.recover(made.code)

        assertFalse(vault.isOpen())
        onSync = {}
        vault.open()
        vault.close()
        loseKey()
        onLockQuestion = { onLockQuestion = { locked = true } }

        val next = vault.recover(code)

        assertFalse(vault.isOpen())
        locked = false
        onLockQuestion = {}
        assertCodeOpens("the code of a vault that ended closed", next, made.dek)
    }

    @Test
    fun `a recovery whose vault file cannot be written keeps the old code`() = runBlocking<Unit> {
        val made = made(confirmed = true)
        loseKey()
        val files = files()
        // A directory that is not empty is in the way of the temporary file.
        val obstacle = File(directory, "dek.tmp")
        assertTrue(File(obstacle, "example").mkdirs())

        val vault = vault()
        refused<IOException> { vault.recover(made.code) }

        assertFalse(vault.isOpen())
        assertEquals(files, files())
        assertEquals("a right code is no failed attempt", 0, failedAttempts())
        obstacle.deleteRecursively()
        refused<PhoneVaultUnreadableException> { vault.open() }
        assertCodeOpens("the old code", made.code, made.dek)
    }

    @Test
    fun `a recovery cut short at any write is repeated with the old code or has given the vault back`() =
        runBlocking<Unit> {
            for (fault in Fault.entries) {
                var failures = 0
                while (true) {
                    startOver()
                    val made = made(confirmed = true)
                    val used = recoveryRecords().single()
                    loseKey()
                    var syncs = 0
                    var failed = false
                    onSync = {
                        syncs++
                        if (syncs == failures + 1 || syncs > failures && fault.lasts) {
                            failed = true
                            throw fault.failure()
                        }
                    }
                    val vault = vault()
                    val code = try {
                        vault.recover(made.code)
                    } catch (e: IOException) {
                        null
                    } catch (e: Crash) {
                        null
                    }
                    onSync = {}
                    if (!failed) break
                    failures++
                    val what = "$fault at write $failures"
                    if (code != null) {
                        assertArrayEquals(what, made.dek, dekOf(vault))
                        assertCodeOpens(what, code, made.dek)
                        continue
                    }
                    if (fault != Fault.CRASH) assertFalse(what, vault.isOpen())
                    val again = vault()
                    val opened = try {
                        again.open()
                        true
                    } catch (e: PhoneVaultKeyGoneException) {
                        false
                    } catch (e: PhoneVaultUnreadableException) {
                        false
                    }
                    if (used in recoveryRecords()) {
                        assertCodeOpens(what, made.code, made.dek)
                    } else {
                        assertTrue("$what: the used record could be put back", fault.lasts)
                        assertTrue(what, opened)
                        assertArrayEquals(what, made.dek, dekOf(again))
                        assertCodeOpens(what, again.renewRecoveryCode(), made.dek)
                    }
                }
                assertTrue("$fault: only $failures writes", failures >= 5)
            }
        }

    /** How a write fails: once, from then on, or with the process. */
    private enum class Fault(val lasts: Boolean, val failure: () -> Throwable) {
        ONCE(false, { IOException("example") }),
        FROM_THEN_ON(true, { IOException("example") }),
        CRASH(true, { Crash() })
    }

    @Test
    fun `a code is unconfirmed until it is confirmed`() = runBlocking<Unit> {
        val vault = vault()
        refused<PhoneVaultNoCodeToConfirmException> { vault.confirmRecoveryCode() }
        assertFalse(vault.isRecoveryCodeConfirmed())
        assertFalse(outermost.exists())

        vault.create()
        assertFalse(vault.isRecoveryCodeConfirmed())
        refused<PhoneVaultNoCodeToConfirmException>("another instance was told no code") { vault().confirmRecoveryCode() }

        vault.confirmRecoveryCode()
        vault.confirmRecoveryCode()

        assertTrue(vault.isRecoveryCodeConfirmed())
        assertTrue(vault().isRecoveryCodeConfirmed())
        confirmedFile.writeText("{")
        assertFalse("a damaged confirmation is none", vault().isRecoveryCodeConfirmed())
    }

    @Test
    fun `an unconfirmed code is replaced and a confirmed one is not`() = runBlocking<Unit> {
        val made = made()
        val vault = vault()
        refused<PasswordStoreLockedException> { vault.renewRecoveryCode() }
        vault.open()

        val code = vault.renewRecoveryCode()

        assertTrue(vault.isOpen())
        assertFalse(vault.isRecoveryCodeConfirmed())
        assertEquals(1, recoveryRecords().size)
        vault.confirmRecoveryCode()
        refused<PhoneVaultCodeConfirmedException> { vault.renewRecoveryCode() }
        locked = true
        refused<PhoneVaultDeviceLockedException> { vault.renewRecoveryCode() }
        assertFalse(vault.isOpen())
        locked = false

        loseKey()
        refused<VaultCredentialRejectedException> { vault().recover(made.code) }
        assertCodeOpens("the renewed code", code, made.dek)
    }

    @Test
    fun `a code replaced by another instance is not confirmed any more`() = runBlocking<Unit> {
        val vault = vault()
        vault.create()
        val other = vault()
        other.open()
        other.renewRecoveryCode()

        refused<PhoneVaultNoCodeToConfirmException> { vault.confirmRecoveryCode() }

        assertFalse(vault.isRecoveryCodeConfirmed())
    }

    @Test
    fun `a renewal that fails keeps the code and can be repeated`() = runBlocking<Unit> {
        for (lasts in listOf(false, true)) {
            var failures = 0
            while (true) {
                startOver()
                val made = made()
                val vault = vault()
                vault.open()
                var syncs = 0
                var failed = false
                onSync = {
                    syncs++
                    if (syncs == failures + 1 || syncs > failures && lasts) {
                        failed = true
                        throw IOException("example")
                    }
                }
                val renewed = try {
                    vault.renewRecoveryCode()
                } catch (e: IOException) {
                    null
                }
                onSync = {}
                if (!failed) break
                failures++
                val what = "write $failures, lasting: $lasts"
                assertTrue(what, vault.isOpen())
                assertFalse(what, vault.isRecoveryCodeConfirmed())
                if (renewed == null && !lasts) {
                    assertCodeOpens(what, made.code, made.dek)
                }
                val code = vault.renewRecoveryCode()
                assertEquals(what, 1, recoveryRecords().size)
                loseKey()
                refused<VaultCredentialRejectedException>(what) { vault().recover(made.code) }
                assertCodeOpens(what, code, made.dek)
            }
            assertTrue("only $failures writes", failures >= 2)
        }
    }

    @Test
    fun `no refusal tells the code`() = runBlocking<Unit> {
        made()
        loseKey()
        val wrong = VaultRecoveryCode.generate()
        for (code in listOf(wrong, "example".toCharArray())) {
            val refusal = refused<PasswordVaultException> { vault().recover(code) }
            assertFalse(generateSequence<Throwable>(refusal) { it.cause }.any { String(code) in it.message.orEmpty() })
        }
        assertTrue("the caller's code is the caller's to zero", wrong.any { it != '\u0000' })
    }

    private companion object {
        const val KEYSTORE = "AndroidKeyStore"
        const val ALIAS = KeystoreAeadCipher.PASSWORD_VAULT_PHONE_ALIAS
        const val ASSOCIATED_DATA = "xkey/password-vault/phone/v1"
        const val MAX_ATTEMPTS = 3
        const val LOCKOUT_SECONDS = 30

        /** SHA-256 of [ASSOCIATED_DATA]. */
        val SUBJECT: String = MessageDigest.getInstance("SHA-256")
            .digest(ASSOCIATED_DATA.toByteArray()).joinToString("") { "%02x".format(it) }
    }
}
