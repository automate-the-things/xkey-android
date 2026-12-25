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
import androidx.datastore.preferences.core.stringPreferencesKey
import androidx.test.core.app.ApplicationProvider
import com.automatethethings.xkey.password.FilePasswordVaultFactorStore
import com.automatethethings.xkey.password.PasswordVault
import com.automatethethings.xkey.password.PasswordVaultCredential
import com.automatethethings.xkey.password.PinSettingsVaultUnlockAttemptStore
import com.automatethethings.xkey.settings.PinSettingsData
import com.automatethethings.xkey.settings.PinSettingsRepository
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertArrayEquals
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
 * this build: its PIN settings file and vault factor file are written here
 * with the key names, JSON fields and Base64 those releases used, holding
 * hashes that library produced ([Argon2KatVectors]). The production stores,
 * [PinManager], [PasswordVault] and the real hashers then read them, with no
 * migration and no re-enrolment.
 *
 * The names are spelled out rather than taken from the stores, so a rename
 * there fails here as it would on an upgraded phone.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36], application = Application::class)
class ExistingInstallUpgradeTest {

    @get:Rule
    val tmp = TemporaryFolder()

    private val passphrase = Argon2KatVectors.named("vault-passphrase")

    @Test
    fun `the stored PINs verify and a wrong PIN is still refused`() {
        withInstall { settings, _ ->
            val manager = PinManager(PinSettingsRepository(settings, FakeLockoutClock()))

            assertTrue(manager.isInitialized())
            assertTrue(manager.verifySOPIN(checkNotNull(soPin.input)))
            assertTrue(manager.verifyUserPIN(checkNotNull(userPin.input)))
            try {
                manager.verifyUserPIN("000000")
                fail("a wrong User PIN verified")
            } catch (expected: PinIncorrectException) {
                // Refused, as before the upgrade.
            }

            val after = PinSettingsRepository(settings, FakeLockoutClock()).getSettings()
            assertStoredPinsUnchanged(after)
            assertEquals(1, after.failedUserPinAttempts)
        }
    }

    @Test
    fun `a wrong SO PIN is refused and counted, and the stored PINs stay as they were`() {
        withInstall { settings, _ ->
            val manager = PinManager(PinSettingsRepository(settings, FakeLockoutClock()))

            try {
                manager.verifySOPIN("000000")
                fail("a wrong SO PIN verified")
            } catch (expected: PinIncorrectException) {
                // Refused, as before the upgrade.
            }

            val after = PinSettingsRepository(settings, FakeLockoutClock()).getSettings()
            assertEquals(1, after.failedSoPinAttempts)
            assertEquals("the failure was counted against the User PIN", 0, after.failedUserPinAttempts)
            assertStoredPinsUnchanged(after)
        }
    }

    @Test
    fun `the stored vault factor opens the vault and its file is not rewritten`() {
        withInstall { settings, vaultDir ->
            val factors = File(vaultDir, "factors.json")
            val before = factors.readBytes()
            val clock = FakeLockoutClock()
            val vault = PasswordVault(
                FilePasswordVaultFactorStore(vaultDir),
                PinSettingsVaultUnlockAttemptStore(PinSettingsRepository(settings, clock)),
                clock = clock
            )

            assertTrue("the vault opened without its passphrase", vault.isLocked())
            vault.unlock(PasswordVaultCredential.Passphrase(checkNotNull(passphrase.input)))

            assertFalse(vault.isLocked())
            assertArrayEquals(before, factors.readBytes())
        }
    }

    /** Runs [block] on the files an earlier release left, and closes the DataStore after it. */
    private fun withInstall(block: suspend (DataStore<Preferences>, File) -> Unit) = runBlocking {
        val job = Job()
        try {
            val file = File(tmp.root, "pin_settings.preferences_pb")
            val settings = PreferenceDataStoreFactory.create(scope = CoroutineScope(Dispatchers.IO + job)) { file }
            writeEarlierPins(settings)
            val vaultDir = tmp.newFolder("password_vault")
            File(vaultDir, "factors.json").writeText(
                """[{"id":"f1","factor":"passphrase","label":"laptop","created_at":1700000000000,""" +
                    """"salt":"${base64(passphrase.salt)}","verifier":"${base64(passphrase.tag)}"}]"""
            )
            block(settings, vaultDir)
        } finally {
            job.cancelAndJoin()
        }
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
        assertTrue(PinManager(repository).verifyUserPIN(checkNotNull(userPin.input)))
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

private fun assertStoredPinsUnchanged(after: PinSettingsData) {
    assertEquals("the stored User PIN hash was rewritten", base64(userPin.tag), after.userPinHashBase64)
    assertEquals("the stored User PIN salt was rewritten", base64(userPin.salt), after.userPinSaltBase64)
    assertEquals("the stored SO PIN hash was rewritten", base64(soPin.tag), after.soPinHashBase64)
    assertEquals("the stored SO PIN salt was rewritten", base64(soPin.salt), after.soPinSaltBase64)
}

private fun base64(bytes: ByteArray): String = Base64.getEncoder().encodeToString(bytes)
