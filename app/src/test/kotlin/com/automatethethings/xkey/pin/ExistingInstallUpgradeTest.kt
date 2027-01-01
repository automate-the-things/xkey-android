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

import android.app.Application
import androidx.datastore.core.DataStore
import androidx.datastore.preferences.core.PreferenceDataStoreFactory
import androidx.datastore.preferences.core.Preferences
import androidx.datastore.preferences.core.booleanPreferencesKey
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.core.intPreferencesKey
import androidx.datastore.preferences.core.longPreferencesKey
import androidx.datastore.preferences.core.stringPreferencesKey
import androidx.test.core.app.ApplicationProvider
import com.automatethethings.xkey.password.VaultAttempts
import com.automatethethings.xkey.password.VaultKeyring
import com.automatethethings.xkey.password.VaultUnlockAttempts
import com.automatethethings.xkey.removeRetiredVaultAtStartup
import com.automatethethings.xkey.settings.PinSettingsData
import com.automatethethings.xkey.settings.PinSettingsRepository
import java.io.IOException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.io.File
import java.util.Base64

/**
 * An install made while xKey hashed with Signal's Argon2 library, opened by
 * this build: its PIN settings file is written here with the key names and
 * Base64 those releases used, holding hashes that library produced
 * ([Argon2KatVectors]). Those releases stored no record of the derivation, so
 * [PinManager] refuses both PINs, and nothing that is stored changes. The one
 * vault for every desktop of those releases, its factor file and its counter,
 * is removed at start-up.
 *
 * The names are spelled out rather than taken from the stores, so a rename
 * there fails here as it would on an upgraded phone.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36], application = Application::class)
class ExistingInstallUpgradeTest {

    @get:Rule
    val tmp = TemporaryFolder()

    @Test
    fun `the stored PINs have no record, so the right and a wrong one are refused and not counted`() {
        withInstall { settings, _ ->
            val manager = PinManager(PinSettingsRepository(settings, FakeLockoutClock()), { false })

            assertTrue(manager.isInitialized())
            assertRefused(PinType.SO_PIN) { manager.verifySOPIN(checkNotNull(soPin.input)) }
            assertRefused(PinType.USER_PIN) { manager.verifyUserPIN(checkNotNull(userPin.input)) }
            assertRefused(PinType.USER_PIN) { manager.verifyUserPIN("000000") }

            val after = PinSettingsRepository(settings, FakeLockoutClock()).getSettings()
            assertStoredPinsUnchanged(after)
            assertEquals(0, after.failedSoPinAttempts)
            assertEquals(0, after.failedUserPinAttempts)
        }
    }

    @Test
    fun `a wrong SO PIN is refused for its missing record, uncounted, and the stored PINs stay as they were`() {
        withInstall { settings, _ ->
            val manager = PinManager(PinSettingsRepository(settings, FakeLockoutClock()), { false })
            val before = settings.data.first().asMap()

            assertRefused(PinType.SO_PIN) { manager.verifySOPIN("000000") }

            assertEquals("the refusal changed a setting", before, settings.data.first().asMap())
            val after = PinSettingsRepository(settings, FakeLockoutClock()).getSettings()
            assertEquals(0, after.failedSoPinAttempts)
            assertEquals("a failure was counted against the User PIN", 0, after.failedUserPinAttempts)
            assertStoredPinsUnchanged(after)
        }
    }

    @Test
    fun `start-up removes the one vault's factor file and counter, and nothing else`() {
        withInstall { settings, vaultDir ->
            writeEarlierCounter(settings)
            File(vaultDir, "factors.json.tmp").writeText("[")
            val attempts = VaultAttempts(File(tmp.root, "password_vault_attempts"))
            attempts.write(SUBJECT, VaultUnlockAttempts(failedAttempts = 2))
            VaultKeyring(vaultDir, "xkey", SUBJECT).run { put(wrapRecovery(ByteArray(32), ByteArray(32) { 1 })) }
            val kept = files(tmp.root).filterKeys { !it.startsWith("password_vault/factors.json") } - PIN_SETTINGS
            assertEquals("a record and its counter", 2, kept.size)
            val pins = settings.data.first().asMap().filterKeys { it.name !in COUNTER_KEYS }

            assertTrue(removeRetiredVaultAtStartup(tmp.root) { PinSettingsRepository(settings, FakeLockoutClock()) })

            assertEquals(kept, files(tmp.root) - PIN_SETTINGS)
            assertEquals("only the vault's counter leaves the PIN settings", pins, settings.data.first().asMap())
            val repository = PinSettingsRepository(settings, FakeLockoutClock())
            assertStoredPinsUnchanged(repository.getSettings())
            assertRefused(PinType.USER_PIN) {
                PinManager(repository, { false }).verifyUserPIN(checkNotNull(userPin.input))
            }
            assertEquals(1, VaultKeyring(vaultDir, "xkey", SUBJECT).list().size)
            assertEquals(2, attempts.read(SUBJECT).failedAttempts)

            // Every later start finds nothing to do.
            assertTrue(removeRetiredVaultAtStartup(tmp.root) { PinSettingsRepository(settings, FakeLockoutClock()) })
            assertEquals(kept, files(tmp.root) - PIN_SETTINGS)
        }
    }

    @Test
    fun `a removal that fails at start-up is not thrown, stops no other one, and is tried at the next start`() {
        withInstall { settings, vaultDir ->
            writeEarlierCounter(settings)
            // A directory with a file in it is not deleted as a file is.
            val factors = File(vaultDir, "factors.json")
            assertTrue(factors.delete() && factors.mkdir())
            val blocker = File(factors, "blocker").apply { writeText("x") }

            assertFalse(removeRetiredVaultAtStartup(tmp.root) { PinSettingsRepository(settings, FakeLockoutClock()) })

            assertTrue(factors.exists())
            val left = settings.data.first().asMap().keys.map { it.name }
            assertEquals("the counter went all the same", emptyList<String>(), left.filter { it in COUNTER_KEYS })

            assertTrue(blocker.delete())
            assertTrue(removeRetiredVaultAtStartup(tmp.root) { PinSettingsRepository(settings, FakeLockoutClock()) })
            assertFalse(factors.exists())
        }
    }

    @Test
    fun `settings that cannot be opened at start-up keep the counter for the next start and still remove the file`() {
        withInstall { _, vaultDir ->
            assertFalse(removeRetiredVaultAtStartup(tmp.root) { throw IOException("no settings") })

            assertFalse(File(vaultDir, "factors.json").exists())
        }
    }

    @Test
    fun `start-up on an install that never had a vault creates nothing`() = runBlocking {
        val job = Job()
        try {
            val settings = PreferenceDataStoreFactory.create(scope = CoroutineScope(Dispatchers.IO + job)) {
                File(tmp.root, PIN_SETTINGS)
            }
            assertTrue(removeRetiredVaultAtStartup(tmp.root) { PinSettingsRepository(settings, FakeLockoutClock()) })
        } finally {
            job.cancelAndJoin()
        }
        assertFalse(File(tmp.root, "password_vault").exists())
    }

    /** Every file under [root] by its path from there, with what it holds. */
    private fun files(root: File): Map<String, String> = root.walk().filter { it.isFile }
        .associate { it.relativeTo(root).path to base64(it.readBytes()) }

    /** Stores the one vault's failed unlocks under the key names earlier releases used. */
    private suspend fun writeEarlierCounter(settings: DataStore<Preferences>) {
        settings.edit {
            it[intPreferencesKey("failed_vault_unlock_attempts")] = 4
            it[longPreferencesKey("vault_unlock_locked_until")] = 1_700_000_000_000
            it[longPreferencesKey("vault_unlock_remaining_ms")] = 60_000
            it[longPreferencesKey("vault_unlock_anchor_elapsed_ms")] = 1_000
            it[stringPreferencesKey("vault_unlock_boot_id")] = "boot-1"
        }
        assertTrue(settings.data.first().asMap().keys.map { it.name }.containsAll(COUNTER_KEYS))
    }

    /** Runs [block] on the files an earlier release left, and closes the DataStore after it. */
    private fun withInstall(block: suspend (DataStore<Preferences>, File) -> Unit) = runBlocking {
        val job = Job()
        try {
            val file = File(tmp.root, PIN_SETTINGS)
            val settings = PreferenceDataStoreFactory.create(scope = CoroutineScope(Dispatchers.IO + job)) { file }
            writeEarlierPins(settings)
            val vaultDir = tmp.newFolder("password_vault")
            File(vaultDir, "factors.json").writeText(
                """[{"id":"f1","factor":"passphrase","label":"laptop","created_at":1700000000000,""" +
                    """"salt":"${base64(ByteArray(16))}","verifier":"${base64(ByteArray(32))}"}]"""
            )
            block(settings, vaultDir)
        } finally {
            job.cancelAndJoin()
        }
    }

    private companion object {
        const val PIN_SETTINGS = "pin_settings.preferences_pb"
        val SUBJECT = "ab".repeat(32)
        val COUNTER_KEYS = listOf(
            "failed_vault_unlock_attempts",
            "vault_unlock_locked_until",
            "vault_unlock_remaining_ms",
            "vault_unlock_anchor_elapsed_ms",
            "vault_unlock_boot_id"
        )
    }
}

/**
 * The same install's PIN settings, read from the file the app itself opens:
 * [PinSettingsRepository]'s public constructor picks the file, so a changed
 * DataStore name, which would leave an upgraded phone with no PINs, fails here.
 *
 * That constructor uses one DataStore per process, which stays on the files
 * directory of the first test to open it, and other test classes open it by
 * starting activities. Robolectric shares its class loader between classes
 * with the same configuration, so this class names an instrumented package of
 * its own to get a separate loader, and with it a DataStore nothing has opened.
 * Keep it to one test: a second one would read the first one's directory.
 */
@RunWith(RobolectricTestRunner::class)
@Config(
    sdk = [36],
    application = Application::class,
    instrumentedPackages = ["com.automatethethings.xkey.pin.existinginstallfile"]
)
class ExistingInstallPinFileTest {

    @Test
    fun `the app opens the PIN settings file an earlier release wrote`() = runBlocking {
        val app = ApplicationProvider.getApplicationContext<Application>()
        val file = File(app.filesDir, "datastore/pin_settings.preferences_pb")
        val writer = Job()
        try {
            writeEarlierPins(
                PreferenceDataStoreFactory.create(scope = CoroutineScope(Dispatchers.IO + writer)) { file }
            )
        } finally {
            // Closed before the app's own DataStore opens the file.
            writer.cancelAndJoin()
        }
        assertTrue("the earlier install's file was not written", file.isFile)

        val repository = PinSettingsRepository(app)

        val stored = repository.getSettings()
        assertTrue("the SO PIN is no longer set", stored.soPinSet)
        assertTrue("the User PIN is no longer set", stored.userPinSet)
        assertStoredPinsUnchanged(stored)
        assertRefused(PinType.USER_PIN) {
            PinManager(repository, { false }).verifyUserPIN(checkNotNull(userPin.input))
        }
    }
}

private val soPin = Argon2KatVectors.named("pin-63-utf8")
private val userPin = Argon2KatVectors.named("pin-6-ascii")

/** Stores both PINs under the key names earlier releases used. */
private suspend fun writeEarlierPins(settings: DataStore<Preferences>) {
    settings.edit {
        it[booleanPreferencesKey("so_pin_set")] = true
        it[stringPreferencesKey("so_pin_hash_base64")] = base64(soPin.tag)
        it[stringPreferencesKey("so_pin_salt_base64")] = base64(soPin.salt)
        it[booleanPreferencesKey("user_pin_set")] = true
        it[stringPreferencesKey("user_pin_hash_base64")] = base64(userPin.tag)
        it[stringPreferencesKey("user_pin_salt_base64")] = base64(userPin.salt)
    }
}

/** Runs [verify], which has to refuse the PIN of [pinType] because its hash has no record. */
private suspend fun assertRefused(pinType: PinType, verify: suspend () -> Boolean) {
    try {
        verify()
    } catch (refusal: PinWithoutRecordException) {
        assertEquals(pinType, refusal.pinType)
        return
    }
    fail("a $pinType without a record verified")
}

private fun assertStoredPinsUnchanged(after: PinSettingsData) {
    assertEquals("the stored User PIN hash was rewritten", base64(userPin.tag), after.userPinHashBase64)
    assertEquals("the stored User PIN salt was rewritten", base64(userPin.salt), after.userPinSaltBase64)
    assertEquals("the stored SO PIN hash was rewritten", base64(soPin.tag), after.soPinHashBase64)
    assertEquals("the stored SO PIN salt was rewritten", base64(soPin.salt), after.soPinSaltBase64)
}

private fun base64(bytes: ByteArray): String = Base64.getEncoder().encodeToString(bytes)
