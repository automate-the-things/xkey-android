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
import android.os.Build
import android.security.keystore.KeyProperties
import com.automatethethings.xkey.crypto.UserCancelledException
import com.automatethethings.xkey.settings.VaultCheckMode
import com.automatethethings.xkey.settings.VaultCheckMode.BIOMETRIC
import com.automatethethings.xkey.settings.VaultCheckMode.DEVICE_CREDENTIAL
import com.automatethethings.xkey.settings.VaultCheckMode.OFF
import com.automatethethings.xkey.ui.FakeAndroidKeyStore
import java.io.File
import java.io.IOException
import java.security.KeyPairGenerator
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import javax.crypto.Cipher
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeoutOrNull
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

/** Unit tests for [VaultCheck] over real files and a software Keystore. */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36], application = Application::class)
class VaultCheckTest {

    @get:Rule
    val folder = TemporaryFolder()

    private val outermost: File get() = File(folder.root, "password_vault")
    private val stateFile: File get() = File(outermost, "check/check.json")

    /** The modes the user was asked for, in order. */
    private val asked = mutableListOf<VaultCheckMode>()

    /** What the user does when asked: confirms, unless a test says otherwise. */
    private var answer: suspend (cipher: () -> Cipher) -> Cipher = { it() }

    private var onSync: () -> Unit = {}

    private fun check(sdkInt: Int = Build.VERSION_CODES.R) = VaultCheck(
        directory = File(outermost, "check"),
        outermost = outermost,
        prompt = { mode, cipher ->
            asked += mode
            answer(cipher)
        },
        sdkInt = sdkInt,
        syncDirectory = {
            onSync()
            VaultFiles.syncDirectory(it)
        }
    )

    /** A vault that keeps [content], with or without the layer. */
    private inner class Vault(private val check: VaultCheck, val content: ByteArray) : CheckedVaults {
        var layer: Pair<String, ByteArray>? = null
        var stored: ByteArray? = content
        var fails = false

        fun put() = check.storing { sealer ->
            layer = sealer?.let { it.generation to it.seal(PLACE, content) }
            stored = content.takeIf { sealer == null }
        }

        override suspend fun relayer(key: VaultCheckKey?) {
            if (fails) throw IOException("example")
            val layer = layer
            if (key == null && layer == null) put()
            if (key != null && layer != null && layer.first == key.generation) {
                assertArrayEquals(content, key.open(PLACE, layer.second))
                put()
            }
        }

        fun openedWith(key: VaultCheckKey): ByteArray = key.open(PLACE, checkNotNull(layer).second)
    }

    @Before
    fun setUp() {
        FakeAndroidKeyStore.install()
        FakeAndroidKeyStore.clear()
    }

    @After
    fun tearDown() = FakeAndroidKeyStore.clear()

    private inline fun <reified T : Throwable> refused(crossinline block: suspend () -> Unit): T =
        assertThrows(T::class.java) { runBlocking { block() } }

    private fun loseKeys() = FakeAndroidKeyStore.keys.clear()

    private fun alias() = FakeAndroidKeyStore.keys.keys.single()

    // The key

    @Test
    fun `off makes no key and asks nobody`() = runBlocking<Unit> {
        val check = check()

        assertEquals(OFF, check.mode())
        assertNull(check.authorize())
        check.storing { assertNull(it) }
        check.change(OFF, emptyList())

        assertTrue(asked.isEmpty())
        assertTrue(FakeAndroidKeyStore.keys.isEmpty())
        assertFalse(stateFile.exists())
    }

    @Test
    fun `each kind has a key that needs its authentication for each use`() = runBlocking<Unit> {
        for ((mode, type) in mapOf(
            DEVICE_CREDENTIAL to KeyProperties.AUTH_DEVICE_CREDENTIAL,
            BIOMETRIC to KeyProperties.AUTH_BIOMETRIC_STRONG
        )) {
            outermost.deleteRecursively()
            FakeAndroidKeyStore.clear()

            check().change(mode, emptyList())

            val spec = FakeAndroidKeyStore.specs.values.single()
            assertTrue(spec.isUserAuthenticationRequired)
            assertEquals(type, spec.userAuthenticationType)
            assertEquals(0, spec.userAuthenticationValidityDurationSeconds)
            assertTrue(spec.isInvalidatedByBiometricEnrollment)
            assertEquals(3072, spec.keySize)
            assertArrayEquals(arrayOf(KeyProperties.ENCRYPTION_PADDING_RSA_OAEP), spec.encryptionPaddings)
        }
    }

    @Test
    fun `before API 30 the credential opens the key for seconds and a biometric for each use`() = runBlocking<Unit> {
        for ((mode, seconds) in mapOf(DEVICE_CREDENTIAL to 5, BIOMETRIC to NEEDED_EACH_USE)) {
            outermost.deleteRecursively()
            FakeAndroidKeyStore.clear()

            check(sdkInt = Build.VERSION_CODES.P).change(mode, emptyList())

            val spec = FakeAndroidKeyStore.specs.values.single()
            assertTrue(spec.isUserAuthenticationRequired)
            assertEquals(seconds, spec.userAuthenticationValidityDurationSeconds)
        }
    }

    // The layer

    @Test
    fun `turning it on asks nobody, and what it covers opens after one check only`() = runBlocking<Unit> {
        val check = check()
        val vaults = List(3) { Vault(check, byteArrayOf(it.toByte())) }

        check.change(DEVICE_CREDENTIAL, vaults)

        assertTrue(asked.isEmpty())
        assertTrue(vaults.all { it.stored == null })
        val key = checkNotNull(check().authorize())
        for (vault in vaults) assertArrayEquals(vault.content, vault.openedWith(key))
        assertEquals(listOf(DEVICE_CREDENTIAL), asked)
        assertEquals(DEVICE_CREDENTIAL, check().mode())
    }

    @Test
    fun `a layer opens in its own place, unchanged and with its own key only`() = runBlocking<Unit> {
        val check = check()
        check.change(BIOMETRIC, emptyList())
        val content = byteArrayOf(1, 2, 3)
        val layer = check.storing { checkNotNull(it).seal(PLACE, content) }
        val key = checkNotNull(check.authorize())
        assertArrayEquals(content, key.open(PLACE, layer))

        refused<VaultCheckGoneException> { key.open("example 2", layer) }
        for (at in listOf(0, 32, layer.lastIndex)) {
            val changed = layer.copyOf().also { it[at] = (it[at].toInt() xor 1).toByte() }
            refused<VaultCheckGoneException> { key.open(PLACE, changed) }
        }
        refused<VaultCheckGoneException> { key.open(PLACE, ByteArray(layer.size)) }
        refused<VaultCheckGoneException> { key.open(PLACE, layer.copyOf(10)) }
        refused<VaultCheckGoneException> { VaultCheckKey(key.generation, ByteArray(32) { 7 }).open(PLACE, layer) }

        key.wipe()
        refused<VaultCheckGoneException> { key.open(PLACE, layer) }
    }

    @Test
    fun `the same content is never sealed the same twice`() = runBlocking<Unit> {
        val check = check()
        check.change(BIOMETRIC, emptyList())
        val layers = List(2) { check.storing { checkNotNull(it).seal(PLACE, ByteArray(4)) } }

        assertNotEquals(layers[0].take(32), layers[1].take(32))
        assertNotEquals(layers[0].drop(44), layers[1].drop(44))
    }

    // Changes

    @Test
    fun `another kind takes one check of the old one and keeps every layer`() = runBlocking<Unit> {
        val check = check()
        val vault = Vault(check, byteArrayOf(5))
        check.change(DEVICE_CREDENTIAL, listOf(vault))
        val before = alias()

        check.change(BIOMETRIC, listOf(vault))

        assertEquals(listOf(DEVICE_CREDENTIAL), asked)
        assertEquals(BIOMETRIC, check.mode())
        assertNotEquals(before, alias())
        assertEquals(KeyProperties.AUTH_BIOMETRIC_STRONG, FakeAndroidKeyStore.specs.getValue(alias()).userAuthenticationType)
        assertArrayEquals(vault.content, vault.openedWith(checkNotNull(check.authorize())))
        assertEquals(listOf(DEVICE_CREDENTIAL, BIOMETRIC), asked)
    }

    @Test
    fun `turning it off takes one check, every layer, the key and the state`() = runBlocking<Unit> {
        val check = check()
        val vaults = List(3) { Vault(check, byteArrayOf(it.toByte())) }
        check.change(BIOMETRIC, vaults)

        check.change(OFF, vaults)

        assertEquals(listOf(BIOMETRIC), asked)
        assertEquals(OFF, check.mode())
        for (vault in vaults) assertArrayEquals(vault.content, vault.stored)
        assertFalse(stateFile.exists())
        assertTrue(FakeAndroidKeyStore.keys.isEmpty())
    }

    @Test
    fun `the mode in force again asks nobody and covers what was left out`() = runBlocking<Unit> {
        val check = check()
        val vault = Vault(check, byteArrayOf(5))
        check.change(BIOMETRIC, emptyList())
        val state = stateFile.readText()

        check.change(BIOMETRIC, listOf(vault))

        assertNull(vault.stored)
        assertTrue(asked.isEmpty())
        assertEquals(state, stateFile.readText())
    }

    @Test
    fun `a check the user cancels changes nothing`() = runBlocking<Unit> {
        val check = check()
        val vault = Vault(check, byteArrayOf(5))
        check.change(BIOMETRIC, listOf(vault))
        val state = stateFile.readText()
        val layer = vault.layer
        answer = { throw UserCancelledException() }

        refused<UserCancelledException> { check.change(OFF, listOf(vault)) }
        refused<UserCancelledException> { check.change(DEVICE_CREDENTIAL, listOf(vault)) }
        refused<UserCancelledException> { check.authorize() }

        assertEquals(state, stateFile.readText())
        assertTrue(layer === vault.layer)
        assertEquals(BIOMETRIC, check.mode())
    }

    @Test
    fun `turning it off that fails halfway leaves it on, and a second call finishes it`() = runBlocking<Unit> {
        val check = check()
        val vaults = List(2) { Vault(check, byteArrayOf(it.toByte())) }
        check.change(BIOMETRIC, vaults)
        vaults[1].fails = true

        refused<IOException> { check.change(OFF, vaults) }

        assertEquals(BIOMETRIC, check.mode())
        assertEquals(1, asked.size)
        assertArrayEquals(vaults[1].content, vaults[1].openedWith(checkNotNull(check.authorize())))
        // What is stored meanwhile must open once the check is gone.
        check.storing { assertNull(it) }

        vaults[1].fails = false
        check.change(OFF, vaults)
        assertEquals(OFF, check.mode())
        for (vault in vaults) assertArrayEquals(vault.content, vault.stored)
    }

    @Test
    fun `turning it off that failed can be taken back, after a check`() = runBlocking<Unit> {
        val check = check()
        val vaults = List(2) { Vault(check, byteArrayOf(it.toByte())) }
        check.change(BIOMETRIC, vaults)
        vaults[1].fails = true
        refused<IOException> { check.change(OFF, vaults) }
        vaults[1].fails = false
        asked.clear()

        check.change(BIOMETRIC, vaults)

        assertEquals(listOf(BIOMETRIC), asked)
        val key = checkNotNull(check.authorize())
        for (vault in vaults) assertArrayEquals(vault.content, vault.openedWith(key))
    }

    @Test
    fun `a new kind that cannot be stored leaves the old one whole`() = runBlocking<Unit> {
        val check = check()
        val vault = Vault(check, byteArrayOf(5))
        check.change(BIOMETRIC, listOf(vault))
        // A directory stands where the temporary file goes.
        val blocked = File(outermost, "check/check.json.tmp/example").apply { assertTrue(mkdirs()) }

        refused<IOException> { check.change(DEVICE_CREDENTIAL, listOf(vault)) }

        assertTrue(blocked.exists())
        assertEquals(BIOMETRIC, check.mode())
        assertArrayEquals(vault.content, vault.openedWith(checkNotNull(check.authorize())))
    }

    @Test
    fun `a kind that changes while the user is asked is asked for again`() = runBlocking<Unit> {
        val check = check()
        val vault = Vault(check, byteArrayOf(5))
        check.change(BIOMETRIC, listOf(vault))
        answer = { cipher ->
            answer = { it() }
            check.change(DEVICE_CREDENTIAL, listOf(vault))
            cipher()
        }

        val key = checkNotNull(check.authorize())

        assertArrayEquals(vault.content, vault.openedWith(key))
        assertEquals(listOf(BIOMETRIC, BIOMETRIC, DEVICE_CREDENTIAL), asked)
    }

    @Test
    fun `nothing is stored while the state is replaced`() = runBlocking<Unit> {
        val check = check()
        val vault = Vault(check, byteArrayOf(5))
        val replacing = CompletableDeferred<Unit>()
        val release = CountDownLatch(1)
        onSync = {
            onSync = {}
            replacing.complete(Unit)
            assertTrue(release.await(30, TimeUnit.SECONDS))
        }
        val change = async(Dispatchers.IO) { check.change(BIOMETRIC, emptyList()) }
        replacing.await()
        val started = CompletableDeferred<Unit>()
        val put = async(Dispatchers.IO) {
            started.complete(Unit)
            vault.put()
        }
        started.await()
        assertNull(withTimeoutOrNull(200) { put.join() })

        release.countDown()
        change.await()
        put.await()

        assertNull(vault.stored)
    }

    // A key or a state that is lost

    @Test
    fun `a key that is gone is told without asking, and nothing goes under it`() = runBlocking<Unit> {
        val check = check()
        val vault = Vault(check, byteArrayOf(5))
        check.change(BIOMETRIC, listOf(vault))
        val old = checkNotNull(vault.layer).first
        loseKeys()

        refused<VaultCheckGoneException> { check.authorize() }
        assertTrue(asked.isEmpty())
        assertEquals(BIOMETRIC, check.mode())

        vault.put()

        assertNotEquals(old, checkNotNull(vault.layer).first)
        assertEquals(BIOMETRIC, check.mode())
        assertArrayEquals(vault.content, vault.openedWith(checkNotNull(check.authorize())))
    }

    @Test
    fun `turning it off with its key gone asks for a new one first`() = runBlocking<Unit> {
        val check = check()
        val vault = Vault(check, byteArrayOf(5))
        check.change(BIOMETRIC, listOf(vault))
        val lost = vault.layer
        loseKeys()
        answer = { throw UserCancelledException() }

        refused<UserCancelledException> { check.change(OFF, listOf(vault)) }
        assertEquals(BIOMETRIC, check.mode())

        answer = { it() }
        check.change(OFF, listOf(vault))
        assertEquals(OFF, check.mode())
        assertEquals(listOf(BIOMETRIC, BIOMETRIC), asked)
        assertTrue(lost === vault.layer)
    }

    @Test
    fun `a key that is only refused is not taken for gone`() = runBlocking<Unit> {
        val check = check()
        val vault = Vault(check, byteArrayOf(5))
        check.change(BIOMETRIC, listOf(vault))
        val state = stateFile.readText()
        val alias = alias()
        val key = FakeAndroidKeyStore.keys.getValue(alias)
        // Too short for the padding: the platform's cipher refuses it.
        FakeAndroidKeyStore.keys[alias] =
            KeyPairGenerator.getInstance("RSA").apply { initialize(512) }.generateKeyPair().private

        refused<VaultCheckRefusedException> { check.authorize() }
        vault.put()

        assertEquals(state, stateFile.readText())
        FakeAndroidKeyStore.keys[alias] = key
        assertArrayEquals(vault.content, vault.openedWith(checkNotNull(check.authorize())))
    }

    @Test
    fun `a damaged state is on, and opens nothing`() = runBlocking<Unit> {
        val check = check()
        check.change(BIOMETRIC, emptyList())
        val whole = stateFile.readText()
        for (damaged in listOf(
            "", "{}", whole.dropLast(1), whole.replace("biometric", "off"), whole.replace("biometric", "example"),
            whole.replace("\"version\":1", "\"version\":0"), whole.replace("password_vault_check", "example")
        )) {
            assertNotEquals(whole, damaged)
            stateFile.writeText(damaged)

            assertEquals(DEVICE_CREDENTIAL, check.mode())
            refused<VaultCheckGoneException> { check.authorize() }
        }
        assertTrue(asked.isEmpty())
    }

    @Test
    fun `a state that cannot be read, or is of a later version, stops everything`() = runBlocking<Unit> {
        val check = check()
        check.change(BIOMETRIC, emptyList())
        val later = stateFile.readText().replace("\"version\":1", "\"version\":2")
        stateFile.writeText(later)
        assertRefusesAll(check)
        assertEquals(later, stateFile.readText())

        assertTrue(stateFile.delete() && stateFile.mkdir())
        assertRefusesAll(check)
    }

    private fun assertRefusesAll(check: VaultCheck) {
        refused<VaultCheckRefusedException> { check.mode() }
        refused<VaultCheckRefusedException> { check.authorize() }
        refused<VaultCheckRefusedException> { check.storing { error("written") } }
        refused<VaultCheckRefusedException> { check.change(OFF, emptyList()) }
        refused<VaultCheckRefusedException> { check.change(DEVICE_CREDENTIAL, emptyList()) }
    }

    private companion object {
        const val PLACE = "example"

        /** What the platform of this test says of a key with no validity in seconds: every use needs the user. */
        const val NEEDED_EACH_USE = 0
    }
}
