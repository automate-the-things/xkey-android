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

package com.automatethethings.xkey.settings

import android.app.Application
import android.app.Instrumentation
import android.content.Context
import androidx.datastore.core.DataStore
import androidx.datastore.preferences.core.Preferences
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.core.stringPreferencesKey
import androidx.datastore.preferences.preferencesDataStore
import com.automatethethings.xkey.enterprise.enterprisePolicyFlow
import com.automatethethings.xkey.usb.UsbHsmSettingsRepository
import java.io.File
import java.util.UUID
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotSame
import org.junit.Assert.assertSame
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config

/**
 * [RunSettings] and [RunSettingsContext] over stores declared here. The app's own
 * stores are made once in a process, so binding them here would change them for
 * the test classes that run after this one.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36], application = Application::class)
class RunSettingsTest {

    // Members, so each test has stores that nothing has opened.
    private val Context.plain: DataStore<Preferences> by preferencesDataStore(name = "plain")
    private val Context.policed: DataStore<Preferences> by preferencesDataStore(name = "policed")

    private val plainStore = SettingsStore("plain") { it.plain.data.first() }
    private val policedStore = SettingsStore("policed") {
        it.readUnderPolicy { c -> UsbHsmSettingsRepository(c.policed, enterprisePolicyFlow(c)).settingsFlow }
    }

    private val app: Application = RuntimeEnvironment.getApplication()
    private val appStores = File(app.filesDir, "datastore")
    private val run = RunSettings()

    /** Stands in for the app lock settings of a run: a store that holds nothing. */
    private val appLockOfTheRun get() = AppLockSettingsRepository(app.plain)

    private fun write(store: DataStore<Preferences>) = runBlocking { store.edit { it[KEY] = "value" } }

    private fun appCopy() = app.getSharedPreferences(AppSealStartupSettings.PREFS_NAME, Context.MODE_PRIVATE)

    @Test
    fun `a bound store writes into the directory of the run and not into the app's`() {
        run.bind(app, listOf(plainStore, policedStore))

        write(app.plain)
        write(app.policed)

        assertEquals(
            setOf("plain.preferences_pb", "policed.preferences_pb"),
            File(run.directory(app), "datastore").list().orEmpty().toSet()
        )
        assertFalse("the app's directory has ${appStores.list()?.toList()}", appStores.exists())
    }

    @Test
    fun `binding writes nothing and makes nothing else of the app`() {
        val before = app.filesDir.list().orEmpty().toSet()

        run.bind(app, listOf(plainStore, policedStore))

        assertEquals(emptyList<File>(), app.cacheDir.walkTopDown().filter { it.isFile }.toList())
        assertEquals(before, app.filesDir.list().orEmpty().toSet())
    }

    @Test
    fun `a store that was used before is reported by name and keeps what it holds`() {
        write(app.plain)
        write(app.policed)

        val plain = assertThrows(IllegalStateException::class.java) { run.bind(app, listOf(plainStore)) }
        val policed = assertThrows(IllegalStateException::class.java) {
            run.bind(app, listOf(plainStore, policedStore), timeoutMs = 100)
        }

        assertTrue(plain.message, plain.message!!.endsWith(": plain"))
        assertTrue(policed.message, policed.message!!.endsWith(": plain, policed"))
        assertEquals("value", runBlocking { app.plain.data.first()[KEY] })
        assertEquals("value", runBlocking { app.policed.data.first()[KEY] })
    }

    @Test
    fun `the app decides about its seal by its own settings, whoever is first`() {
        appCopy().edit().putLong("seal_timeout_ms", 7L).putInt("seal_timeout_hours", 1)
            .putBoolean("seal_on_reboot", true).commit()
        val before = appCopy().all.toMap()
        val held = AppSealStartupValues(sealTimeoutMs = 7L, sealOnReboot = true)
        val orders = mapOf<String, (write: () -> Unit, read: () -> Unit) -> Unit>(
            "the settings are written first" to { write, read -> write(); read() },
            "the decision is first" to { write, read -> read(); write() },
        )
        for ((order, start) in orders) {
            val ofRun = RunSettings()
            val context = RunSettingsContext(app)
            context.useRun(ofRun)
            fun copy() = AppSealStartupSettings(
                context.getSharedPreferences(AppSealStartupSettings.PREFS_NAME, Context.MODE_PRIVATE)
            )
            // As the app does it: made at the start of onCreate, written by another thread.
            val followed = copy()
            var decidedBy: AppSealStartupValues? = null

            start({ followed.write(AppLockSettingsData().effective(null)) }, { decidedBy = copy().read() })
            assertEquals(order, held, decidedBy)

            context.started(appLockOfTheRun)
            assertEquals(order, AppSealStartupValues(sealTimeoutMs = null, sealOnReboot = false), copy().read())
            assertEquals(order, before, appCopy().all)
            assertTrue(order, ofRun.remove(app))
        }
    }

    @Test
    fun `a run that has written no seal settings has the defaults once the app is started`() {
        appCopy().edit().putBoolean("seal_on_reboot", true).commit()
        val context = RunSettingsContext(app)
        context.useRun(run)
        context.started(appLockOfTheRun)

        val copy = context.getSharedPreferences(AppSealStartupSettings.PREFS_NAME, Context.MODE_PRIVATE)
        assertEquals(null, AppSealStartupSettings(copy).read())
    }

    @Test
    fun `an app that is started in a run reads its own preferences but for the start-up copy`() {
        val context = RunSettingsContext(app.baseContext)
        val started = Instrumentation.newApplication(Application::class.java, context)
        context.useRun(run)

        fun preferences(name: String) = started.getSharedPreferences(name, Context.MODE_PRIVATE)

        assertSame(app.getSharedPreferences("other", Context.MODE_PRIVATE), preferences("other"))
        assertNotSame(appCopy(), preferences(AppSealStartupSettings.PREFS_NAME))
        assertEquals(app.filesDir, started.filesDir)
        assertEquals(app.noBackupFilesDir, started.noBackupFilesDir)
        assertEquals(app.getDatabasePath("x"), started.getDatabasePath("x"))
    }

    @Test
    fun `the app's own start-up copy is used when the app's settings are`() {
        val context = RunSettingsContext(app)
        context.useApp()

        assertSame(appCopy(), context.getSharedPreferences(AppSealStartupSettings.PREFS_NAME, Context.MODE_PRIVATE))
    }

    @Test
    fun `the start-up copy cannot be used before it is known whose it is`() {
        val context = RunSettingsContext(app)

        assertThrows(IllegalStateException::class.java) {
            context.getSharedPreferences(AppSealStartupSettings.PREFS_NAME, Context.MODE_PRIVATE)
        }
        assertThrows(IllegalStateException::class.java) {
            context.deleteSharedPreferences(AppSealStartupSettings.PREFS_NAME)
        }
    }

    private fun writeStartupCopy() {
        val context = RunSettingsContext(app).apply { useRun(run) }
        context.getSharedPreferences(AppSealStartupSettings.PREFS_NAME, Context.MODE_PRIVATE)
            .edit().putInt("written", 1).commit()
        assertEquals(listOf("${run.startupCopyName}.xml"), preferencesFiles())
    }

    @Test
    fun `a run deletes its own files at its end`() {
        writeStartupCopy()
        run.bind(app, listOf(plainStore))
        write(app.plain)
        appCopy().edit().putInt("kept", 1).commit()

        assertTrue(run.remove(app))

        assertFalse(run.directory(app).exists())
        assertEquals(listOf("${AppSealStartupSettings.PREFS_NAME}.xml"), preferencesFiles())
        assertTrue("a second time changes nothing", run.remove(app))
    }

    @Test
    fun `the next start deletes what a killed run left and nothing beside it`() {
        writeStartupCopy()
        run.bind(app, listOf(plainStore))
        write(app.plain)
        val name = run.directory(app).name
        appCopy().edit().putInt("kept", 1).commit()
        val kept = listOf(
            "other",
            "$name-other",
            "x$name",
            name.dropLast(1),
            "run-preferences-${UUID.randomUUID()}"
        )
        for (other in kept) {
            File(app.cacheDir, other).mkdir()
            app.getSharedPreferences(other, Context.MODE_PRIVATE).edit().putInt("kept", 1).commit()
        }
        val files = File(app.filesDir, name).apply { mkdir() }

        assertTrue(RunSettings.removeLeftovers(app))

        assertEquals(kept.toSet(), app.cacheDir.list().orEmpty().toSet())
        assertEquals((kept + AppSealStartupSettings.PREFS_NAME).map { "$it.xml" }.toSet(), preferencesFiles().toSet())
        assertTrue("outside the cache directory", files.exists())
    }

    @Test
    fun `the argument says whose settings a run uses`() {
        assertEquals(SettingsOwner.RUN, SettingsOwner.of(null))
        assertEquals(SettingsOwner.RUN, SettingsOwner.of("run"))
        assertEquals(SettingsOwner.APP, SettingsOwner.of("app"))
        for (other in listOf("", "App", "true")) {
            val refused = assertThrows(IllegalArgumentException::class.java) { SettingsOwner.of(other) }
            assertTrue(refused.message, "settings is \"$other\"" in refused.message!!)
        }
    }

    private fun preferencesFiles() = File(app.dataDir, "shared_prefs").list().orEmpty().toList()

    private companion object {
        val KEY = stringPreferencesKey("key")
    }
}
