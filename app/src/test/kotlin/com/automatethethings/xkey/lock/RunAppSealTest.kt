// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Copyright (c) 2026 Jeremy Hahn
 * Copyright (c) 2026 Automate The Things, LLC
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

package com.automatethethings.xkey.lock

import android.app.Application
import android.app.KeyguardManager
import android.content.Context
import com.automatethethings.xkey.crypto.AppSealKeyring
import com.automatethethings.xkey.crypto.KeystoreAeadCipher
import com.automatethethings.xkey.ui.FakeAndroidKeyStore
import java.io.File
import java.io.IOException
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config

/** What [RunAppSeal] refuses and what it deletes, over files that stand for a keyring. */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36], application = Application::class)
class RunAppSealTest {

    private val app: Application = RuntimeEnvironment.getApplication()
    private val keyring = File(app.noBackupFilesDir, "app_seal")
    private val mark = File(app.noBackupFilesDir, RunAppSeal.MARK_FILE)
    private val workshop = File(app.noBackupFilesDir, RunAppSeal.WORKSHOP_DIR)
    private var rows = mapOf("passwords" to 0)

    private val notes = app.getSharedPreferences("app_seal", Context.MODE_PRIVATE)
    private val credentialAlias = KeystoreAeadCipher.APP_SEAL_CREDENTIAL_ALIAS

    @Before
    fun setUp() = FakeAndroidKeyStore.install()

    @After
    fun tearDown() {
        AppSealKeyring.uninstallForTest()
        KeystoreAeadCipher.clearMigratedForTest()
        AppSeal.resetForTest()
        FakeAndroidKeyStore.clear()
    }

    private fun seal(owner: String = "this run") = RunAppSeal(app, owner) { rows }

    private fun makeKeyring(content: String = "credential") {
        keyring.mkdirs()
        File(keyring, "credential.bin").writeText(content)
    }

    private fun refusal(): String =
        assertThrows(IllegalStateException::class.java) { seal().requireNothingHeld() }.message!!

    @Test
    fun `an app without a keyring and without records is free for a test`() {
        // The app makes the directory at its start; what is no record does not count.
        File(app.filesDir, "software_keys").mkdirs()
        File(app.filesDir, "software_keys/other.lock").writeText("")

        seal().requireNothingHeld()

        assertFalse(keyring.exists())
        assertFalse(mark.exists())
    }

    @Test
    fun `a keyring stops the test, also an unfinished one`() {
        keyring.mkdirs()

        assertTrue(refusal(), "holds a keyring." in refusal())
        assertTrue(keyring.exists())
    }

    @Test
    fun `a keyring that an earlier run left is told apart`() {
        makeKeyring()
        seal("an earlier run").markOwn()

        assertTrue(refusal(), "a keyring that an earlier run of a seal test left" in refusal())
    }

    @Test
    fun `a record in any store stops the test and stays`() {
        for ((directory, name) in listOf("seal_store" to "a.sealed", "software_keys" to "b.key", "pqc_keys" to "c.key")) {
            val record = File(app.filesDir, "$directory/$name").apply { parentFile!!.mkdirs() }
            record.writeText("record")

            assertTrue(refusal(), "1 records in $directory" in refusal())

            assertEquals("record", record.readText())
            assertTrue(record.delete())
        }
        rows = mapOf("passwords" to 2, "OATH credentials" to 0)
        assertTrue(refusal(), "holds 2 passwords." in refusal())
        rows = mapOf("passwords" to 0, "OATH credentials" to 1)
        assertTrue(refusal(), "holds 1 OATH credentials." in refusal())
    }

    @Test
    fun `a keyring is deleted only with the mark of the one who made it`() {
        makeKeyring()
        assertFalse("no mark", seal().remove())

        seal("another run").markOwn()
        assertFalse("the mark of another run", seal().remove())
        assertTrue(File(keyring, "credential.bin").exists())
        assertTrue(mark.exists())

        assertTrue(seal("another run").remove())
        assertFalse(keyring.exists())
        assertFalse(mark.exists())
    }

    @Test
    fun `the mark of a keyring that is gone fits no later one`() {
        makeKeyring("of the test")
        seal().markOwn()
        makeKeyring("of the person")

        assertFalse(seal().isOwn())
        assertFalse(seal().remove())
        assertTrue(keyring.exists())
    }

    @Test
    fun `a keyring of the test that holds records by now stays`() {
        makeKeyring()
        seal().markOwn()
        rows = mapOf("passwords" to 1)

        assertFalse(seal().remove())
        assertTrue(keyring.exists())

        rows = emptyMap()
        assertTrue(seal().remove())
    }

    @Test
    fun `the notes of the move go with the keyring and nothing beside them`() {
        notes.edit().putStringSet("app_seal_migrated_scopes", setOf("a")).putInt("other", 1).commit()
        makeKeyring()
        seal().markOwn()

        assertTrue(seal().remove())

        assertEquals(mapOf("other" to 1), notes.all)
    }

    @Test
    fun `no mark is written where there is no keyring`() {
        seal().markOwn()

        assertFalse(mark.exists())
    }

    private fun noteAllAsMoved() = listOf(
        KeystoreAeadCipher.SEAL_STORE_ALIAS,
        KeystoreAeadCipher.SOFTWARE_KEY_STORE_ALIAS,
        KeystoreAeadCipher.PQC_WRAP_ALIAS_PREFIX,
        KeystoreAeadCipher.PASSWORD_ALIAS,
        KeystoreAeadCipher.OATH_SECRET_ALIAS,
    ).forEach(KeystoreAeadCipher::markMigrated)

    /** Hands [own] to the app, whose move of the stores begins and does not end: no application runs here. */
    private fun startMoving(own: AppSealKeyring, bootCount: Int) {
        AppSeal.resumeAtLaunch(own, bootCount, sealOnReboot = false)
        notes.edit().putStringSet("app_seal_migrated_scopes", setOf("a")).commit()
    }

    /** Hands [own] to the app, which has then noted each store as moved. */
    private fun startMoved(own: AppSealKeyring, bootCount: Int) {
        startMoving(own, bootCount)
        noteAllAsMoved()
    }

    /** A seal test that has asked and may make its keyring. */
    private fun freeSeal(
        make: (AppSealKeyring) -> Unit = { it.create() },
        start: (AppSealKeyring, Int) -> Unit = ::startMoved,
    ) = RunAppSeal(app, "this run", make, start) { rows }.apply { requireNothingHeld() }

    /** The keyring of the app itself, as a start of it makes and finds it. */
    private fun keyringOfTheApp() = AppSealKeyring(keyring, bootCount = { 0 })

    private fun createRefusal(seal: RunAppSeal): String =
        assertThrows(IllegalStateException::class.java) { seal.create() }.message!!

    private fun assertOpens(key: ByteArray) {
        val later = keyringOfTheApp()
        assertArrayEquals("the keyring of the app opens another key", key, later.unsealWith(later.unsealCipher()).copyBytes())
    }

    private fun assertNothingIsLeft() {
        assertNull(AppSealKeyring.installed())
        assertEquals("files are left", emptyList<String>(), app.noBackupFilesDir.list().orEmpty().toList())
        assertEquals("Keystore keys are left", emptySet<String>(), FakeAndroidKeyStore.keys.keys.toSet())
        assertEquals("notes are left", emptyMap<String, Any>(), notes.all)
        assertFalse(KeystoreAeadCipher.isMigrated(KeystoreAeadCipher.PASSWORD_ALIAS))
    }

    /** The keyring the app made stays, and nothing of the one the test made does. */
    private fun assertOnlyTheKeyringOfTheAppIsLeft(seal: RunAppSeal) {
        assertFalse("the keyring of the app has the mark of the test", mark.exists())
        assertFalse(seal.isOwn())
        assertFalse(seal.remove())
        assertEquals("of the app", File(keyring, "credential.bin").readText())
        assertFalse("the keyring of the test is still on disk", workshop.exists())
        assertEquals("a link is left", listOf("app_seal"), app.noBackupFilesDir.list().orEmpty().toList())
        assertNull("the app goes on with a keyring that no file holds", AppSealKeyring.installed())
        assertEquals("notes are left", emptyMap<String, Any>(), notes.all)
        assertTrue("the key that may open the keyring of the app is gone", credentialAlias in FakeAndroidKeyStore.keys)
    }

    @Test
    fun `a keyring of the app stops the test and still opens`() {
        val key = keyringOfTheApp().create().copyBytes()
        val seal = seal()

        val refusal = assertThrows(IllegalStateException::class.java) { seal.requireNothingHeld() }.message!!

        assertTrue(refusal, "holds a keyring." in refusal)
        assertTrue("requireNothingHeld has to find the app free" in createRefusal(seal))
        assertOpens(key)
    }

    @Test
    fun `a keyring the app makes before the test has taken the directory still opens`() {
        val seal = freeSeal(make = { throw AssertionError("the test made a key") })
        val key = keyringOfTheApp().create().copyBytes()

        val refusal = createRefusal(seal)

        assertTrue(refusal, "after the test had looked for one" in refusal)
        assertFalse(seal.remove())
        assertOpens(key)
        assertFalse(mark.exists())
        assertFalse(workshop.exists())
    }

    @Test
    fun `a directory the app has made for a keyring stops the test before a key is made`() {
        val seal = freeSeal(make = { throw AssertionError("the test made a key") })
        assertTrue(keyring.mkdir())

        val refusal = createRefusal(seal)

        assertEquals("the app made a keyring after the test had looked for one", refusal)
        assertFalse(seal.remove())
        assertTrue("the directory of the app is gone", keyring.isDirectory)
    }

    @Test
    fun `a Keystore key of a keyring stops the test and stays`() {
        keyringOfTheApp().create()
        assertTrue(keyring.deleteRecursively())
        val keys = FakeAndroidKeyStore.keys.toMap()

        assertTrue(refusal(), "holds the Keystore key $credentialAlias of a keyring" in refusal())
        assertEquals(keys, FakeAndroidKeyStore.keys.toMap())

        FakeAndroidKeyStore.clear()
        val seal = freeSeal(make = { throw AssertionError("the test made a key") })
        FakeAndroidKeyStore.keys.putAll(keys)

        assertTrue("the app made the Keystore key $credentialAlias" in createRefusal(seal))
        assertEquals(keys, FakeAndroidKeyStore.keys.toMap())
        assertFalse("the test took the directory", keyring.exists())
    }

    @Test
    fun `a screen lock stops the test, because the app may be making a keyring`() {
        val keyguard = shadowOf(app.getSystemService(KeyguardManager::class.java))
        keyguard.setIsDeviceSecure(true)
        val seal = seal()

        val refusal = assertThrows(IllegalStateException::class.java) { seal.requireNothingHeld() }.message!!

        assertTrue(refusal, "The device has a screen lock" in refusal)
        keyguard.setIsDeviceSecure(false)
        assertTrue("requireNothingHeld has to find the app free" in createRefusal(seal))
        assertNothingIsLeft()
    }

    @Test
    fun `a keyring the test makes is its own`() {
        var ownAtStart = false
        lateinit var seal: RunAppSeal
        seal = freeSeal(
            make = { own ->
                assertEquals("the directory of the app is not held", emptyList<String>(), keyring.list()?.toList())
                own.create()
            },
            start = { own, bootCount ->
                ownAtStart = seal.isOwn()
                startMoved(own, bootCount)
            },
        )

        seal.create()

        assertTrue("the move began before the keyring was settled", ownAtStart)
        assertTrue(seal.isOwn())
        val installed = AppSealKeyring.installed()!!
        assertTrue("the keyring in memory does not find its files", installed.exists())
        assertFalse(AppSeal.isSealed)
        assertTrue(installed.seal())
        assertFalse("the seal did not reach the keyring of the app", File(keyring, "resume.bin").exists())
        assertTrue(seal.remove())
        assertFalse(keyring.exists())
        assertFalse(mark.exists())
        assertEquals("a link is left", emptyList<String>(), app.noBackupFilesDir.list().orEmpty().toList())
        assertNothingIsLeft()
    }

    @Test
    fun `a keyring somebody else makes while the test makes its own stays theirs`() {
        val seal = freeSeal(
            make = { own ->
                makeKeyring("of the app")
                own.create()
            },
            start = { _, _ -> throw AssertionError("the move began under a keyring that is not in place") },
        )

        val message = createRefusal(seal)

        assertTrue(message, "the app has another keyring; a keyring was left in $keyring" in message)
        assertOnlyTheKeyringOfTheAppIsLeft(seal)
    }

    @Test
    fun `a credential that another writer puts there after a successful create gets no mark`() {
        val seal = freeSeal(
            make = { own ->
                own.create()
                makeKeyring("of the app")
            },
            start = { _, _ -> throw AssertionError("the move began under a keyring that is not in place") },
        )

        val message = createRefusal(seal)

        assertTrue(message, "the app has another keyring; a keyring was left in $keyring" in message)
        assertOnlyTheKeyringOfTheAppIsLeft(seal)
    }

    @Test
    fun `a credential that replaces the one of the test in its place is not the test's`() {
        val seal = freeSeal(make = { own ->
            own.create()
            // The app has looked and found no keyring, but has written nothing yet.
            assertEquals(emptyList<String>(), keyring.list()?.toList())
        })
        seal.create()
        assertTrue(seal.isOwn())
        val credentialKey = FakeAndroidKeyStore.keys.getValue(credentialAlias)

        makeKeyring("of the app")

        assertFalse(seal.isOwn())
        assertFalse(seal.remove())
        assertEquals("of the app", File(keyring, "credential.bin").readText())
        assertOnlyTheKeyringOfTheAppIsLeft(seal)
        assertSame(credentialKey, FakeAndroidKeyStore.keys[credentialAlias])
    }

    @Test
    fun `a credential that replaces the one of the test while the stores move is named`() {
        val seal = freeSeal(start = { own, bootCount ->
            startMoved(own, bootCount)
            makeKeyring("of the app")
        })

        val message = createRefusal(seal)

        assertTrue(message, "the app replaced the keyring of the test; a keyring was left in $keyring" in message)
        assertOnlyTheKeyringOfTheAppIsLeft(seal)
    }

    @Test
    fun `a later run of the same owner takes the link and the mark from beside a replaced credential`() {
        freeSeal().create()
        makeKeyring("of the app")
        // The process has ended and the next one has the keyring of the app.
        AppSealKeyring.uninstallForTest()
        val ofTheApp = AppSealKeyring.install(keyringOfTheApp())

        assertFalse(seal().remove())

        assertSame("the keyring of the app is not in its memory", ofTheApp, AppSealKeyring.installed())
        assertEquals("of the app", File(keyring, "credential.bin").readText())
        assertEquals(listOf("app_seal"), app.noBackupFilesDir.list().orEmpty().toList())
        assertTrue(credentialAlias in FakeAndroidKeyStore.keys)
    }

    /** Everything the test made is there, and [message] names it. */
    private fun assertAllIsLeft(message: String) {
        assertTrue(message, "did not finish moving its stores under the keyring in time, so nothing was deleted" in message)
        for (left in listOf("$keyring", "$workshop", "$mark", credentialAlias, "the preferences app_seal")) {
            assertTrue("$left is not in: $message", left in message)
        }
        assertTrue(File(keyring, "credential.bin").isFile)
        assertTrue(workshop.exists())
        assertTrue(mark.exists())
        assertTrue(AppSealKeyring.installed()!!.exists())
        assertTrue(credentialAlias in FakeAndroidKeyStore.keys)
        assertEquals(mapOf("app_seal_migrated_scopes" to setOf("a")), notes.all)
    }

    @Test
    fun `nothing is deleted while the app still moves its stores`() {
        val seal = freeSeal(start = ::startMoving)

        assertAllIsLeft(createRefusal(seal))
        assertFalse(seal.remove())
        assertAllIsLeft(lockKept(seal).message!!)

        noteAllAsMoved()
        assertTrue("the move has ended, and the keyring stays", seal.remove())
        assertNothingIsLeft()
    }

    @Test
    fun `a start that fails while the app moves its stores deletes nothing`() {
        val cause = IOException("a listener")
        val seal = freeSeal(start = { own, bootCount ->
            startMoving(own, bootCount)
            throw cause
        })

        assertSame(cause, assertThrows(IOException::class.java) { seal.create() })

        assertAllIsLeft(cause.suppressed.single().message!!)
        noteAllAsMoved()
        assertTrue(seal.remove())
        assertNothingIsLeft()
    }

    @Test
    fun `a keyring that is replaced while the app moves its stores keeps what the move uses`() {
        val seal = freeSeal(start = { own, bootCount ->
            startMoving(own, bootCount)
            makeKeyring("of the app")
        })

        assertAllIsLeft(createRefusal(seal))

        assertFalse(seal.remove())
        assertTrue("the move lost its keyring", AppSealKeyring.installed()!!.exists())
        noteAllAsMoved()
        assertFalse(seal.remove())
        assertOnlyTheKeyringOfTheAppIsLeft(seal)
    }

    @Test
    fun `another keyring in the memory of the app stays there`() {
        val other = AppSealKeyring(File(app.cacheDir, "other"), bootCount = { 0 })
        val seal = freeSeal(start = { own, bootCount ->
            AppSealKeyring.install(other)
            startMoved(own, bootCount)
        })

        assertEquals("the app has another keyring in its memory", createRefusal(seal))

        assertSame(other, AppSealKeyring.installed())
        assertEquals(emptyList<String>(), app.noBackupFilesDir.list().orEmpty().toList())
    }

    @Test
    fun `a call that fails after it wrote the keyring of the test leaves none`() {
        val cause = IOException("a listener")
        val seal = freeSeal(make = { own ->
            own.create()
            throw cause
        })

        val failure = assertThrows(IllegalStateException::class.java) { seal.create() }

        assertEquals("the keyring could not be made", failure.message)
        assertSame(cause, failure.cause)
        assertNull(AppSealKeyring.installed())
        assertEquals(emptyList<String>(), app.noBackupFilesDir.list().orEmpty().toList())
        assertNothingIsLeft()
    }

    @Test
    fun `a keyring that a failed call left stays without a mark and is named`() {
        val cause = IOException("the second copy")
        val seal = freeSeal(make = {
            makeKeyring()
            throw cause
        })

        val failure = assertThrows(IllegalStateException::class.java) { seal.create() }

        assertTrue(failure.message, "could not be made; a keyring was left in $keyring" in failure.message!!)
        assertSame(cause, failure.cause)
        assertFalse(mark.exists())
        assertFalse(seal.remove())
        assertTrue(keyring.exists())
    }

    @Test
    fun `a call that failed before it wrote a keyring claims none`() {
        val seal = freeSeal(make = { throw IOException("no key") })

        val failure = assertThrows(IllegalStateException::class.java) { seal.create() }

        assertEquals("the keyring could not be made", failure.message)
        assertFalse(mark.exists())
        assertFalse("the directory of the app is still held", keyring.exists())
    }

    /** What [RunAppSeal.putBack] says when it keeps both the keyring and the lock. */
    private fun lockKept(seal: RunAppSeal = seal()): IllegalStateException {
        var cleared = false
        val failure = assertThrows(IllegalStateException::class.java) { seal.putBack { cleared = true } }
        assertFalse("the lock went although a keyring is on disk", cleared)
        assertTrue(keyring.exists())
        assertTrue(failure.message, "PIN of the test stays, because the keyring in $keyring stays" in failure.message!!)
        return failure
    }

    @Test
    fun `the lock goes after the keyring of the test, and also when there is none`() {
        makeKeyring()
        seal().markOwn()
        val keyringAtClear = mutableListOf<Boolean>()

        seal().putBack { keyringAtClear += keyring.exists() }
        seal().putBack { keyringAtClear += keyring.exists() }

        assertEquals(listOf(false, false), keyringAtClear)
    }

    @Test
    fun `the lock stays with a keyring that is not the test's`() {
        makeKeyring()

        val message = lockKept().message!!

        assertTrue(message, "does not have the mark of this run" in message)
    }

    @Test
    fun `the lock stays with a part of a keyring`() {
        keyring.mkdirs()
        File(keyring, "resume.bin").writeText("resume copy")

        lockKept()
    }

    @Test
    fun `the lock stays with a keyring that holds records`() {
        makeKeyring()
        seal().markOwn()
        rows = mapOf("passwords" to 1)

        val message = lockKept().message!!

        assertTrue(message, "the app now holds 1 passwords" in message)
    }

    @Test
    fun `the lock stays when the keyring could not be deleted`() {
        makeKeyring()
        seal().markOwn()
        val cause = IOException("the database does not open")

        val failure = lockKept(RunAppSeal(app, "this run") { throw cause })

        assertTrue(failure.message, "the database does not open" in failure.message!!)
        assertSame(cause, failure.cause)
    }

    @Test
    fun `a lock that cannot be taken away fails the call`() {
        val cause = IllegalStateException("locksettings")

        assertSame(cause, assertThrows(IllegalStateException::class.java) { seal().putBack { throw cause } })
    }
}
