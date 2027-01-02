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

import android.content.Context
import android.os.Bundle
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.automatethethings.xkey.audit.NoAuditEntries
import com.automatethethings.xkey.ui.AppSealInstrumentedTest
import java.io.File
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

/**
 * Shows through the real runner that a run of the device tests leaves the settings
 * of the app alone, also when it is killed. What counts is what one run leaves for
 * the next, so each test is a phase with a run of its own, chosen by the argument
 * `settingsIsolationPhase`. Without the argument nothing here runs.
 *
 * `scripts/settings-isolation-test.sh <emulator serial>` runs the phases in order:
 *
 * 1. `seed` (`settings app`) gives some settings of the app values of its own;
 * 2. `write` writes other values to the same settings and finishes;
 * 3. `check` (`settings app`) finds the values of the first phase, and nothing of
 *    the second;
 * 4. `killed` writes as the second and waits for the script to kill the process;
 * 5. `check` again;
 * 6. `restore` (`settings app`) gives the app its defaults back.
 */
@RunWith(AndroidJUnit4::class)
class SettingsIsolationInstrumentedTest {

    /** The values of the seed would otherwise be in the log the app keeps. */
    @get:Rule
    val noAuditEntries = NoAuditEntries()

    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val arguments = InstrumentationRegistry.getArguments()
    private val context: Context = instrumentation.targetContext.applicationContext

    private val appLock by lazy { AppLockSettingsRepository(context) }
    private val mediaSigning by lazy { MediaSigningSettingsRepository(context) }
    private val syncState by lazy { SyncStateRepository(context) }

    /** Says that the app holds values of [SEEDED], so only these are ever taken back. */
    private val mark = File(context.noBackupFilesDir, "xkey-test-settings-isolation")

    /** The settings the phases use, from three stores. The seal timeout is also in the start-up copy. */
    private data class Values(val idleMinutes: Int, val sealHours: Int?, val signingKeyId: String?, val lastSync: Long)

    @Before
    fun onlyAsAPhase() {
        assumeTrue("runs only as a phase, see the class", arguments.getString(PHASE_ARGUMENT) != null)
        check(AppSealInstrumentedTest.isEmulator()) { "This test changes settings of the app, so it needs an emulator" }
    }

    @Test
    fun seed() {
        requirePhase("seed", SettingsOwner.APP)
        check(!mark.exists()) { "The values of an earlier seed are still there. Run the phase restore first" }
        val held = read()
        check(held == DEFAULTS) { "The app has settings of its own: $held. This phase would replace them" }

        mark.writeText("seeded")
        write(SEEDED)

        assertEquals(SEEDED, read())
        // Written in the background, and the process ends with this run.
        val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(WAIT_SECONDS)
        while (!startupCopyOfTheAppHolds(SEEDED) && System.nanoTime() < deadline) Thread.sleep(POLL_MS)
        assertTrue("the start-up copy has no seal timeout", startupCopyOfTheAppHolds(SEEDED))
    }

    @Test
    fun write() {
        requirePhase("write", SettingsOwner.RUN)
        writeAsATestDoes()
    }

    @Test
    fun killed() {
        requirePhase("killed", SettingsOwner.RUN)
        writeAsATestDoes()
        instrumentation.sendStatus(IN_PROGRESS, Bundle().apply { putString(PHASE_ARGUMENT, "written") })
        CountDownLatch(1).await(KILL_WAIT_SECONDS, TimeUnit.SECONDS)
        error("The process was not killed. The script of this test does that")
    }

    @Test
    fun check() {
        requirePhase("check", SettingsOwner.APP)
        assertTrue("there was no phase seed", mark.exists())
        assertEquals("a run changed the settings of the app", SEEDED, read())
        assertEquals("an earlier run left settings", emptyList<String>(), RunSettings.leftovers(context))
    }

    @Test
    fun restore() {
        requirePhase("restore", SettingsOwner.APP)
        // No seed, so nothing in the app is of this test.
        if (!mark.exists()) return
        val held = read()
        write(
            Values(
                idleMinutes = held.unlessOfThisTest { it.idleMinutes },
                sealHours = held.unlessOfThisTest { it.sealHours },
                signingKeyId = held.unlessOfThisTest { it.signingKeyId },
                lastSync = held.unlessOfThisTest { it.lastSync }
            )
        )
        assertEquals(DEFAULTS, read())
        assertTrue("the mark could not be deleted", mark.delete())
    }

    private fun requirePhase(name: String, owner: SettingsOwner) {
        assumeTrue("runs only as the phase $name", arguments.getString(PHASE_ARGUMENT) == name)
        check(SettingsOwner.of(arguments.getString(SettingsOwner.ARGUMENT)) == owner) {
            "The phase $name needs the settings of the ${owner.name.lowercase()}, " +
                "see the argument ${SettingsOwner.ARGUMENT}. Nothing was changed"
        }
    }

    /** What any test may do in a default run. It sees the defaults, not the values of the app. */
    private fun writeAsATestDoes() {
        assertTrue("there was no phase seed", mark.exists())
        assertEquals("a run starts with the defaults", DEFAULTS, read())

        write(WRITTEN)

        assertEquals(WRITTEN, read())
        assertTrue("the start-up copy of the app was changed", startupCopyOfTheAppHolds(SEEDED))
        assertFalse("the run keeps no settings of its own", RunSettings.leftovers(context).isEmpty())
    }

    private fun read(): Values = runBlocking {
        val lock = appLock.getSettings()
        Values(
            idleMinutes = lock.idleTimeoutMinutes,
            sealHours = lock.sealTimeoutHours,
            signingKeyId = mediaSigning.getSettings().signingKeyId,
            lastSync = syncState.getLastSyncMillis()
        )
    }

    private fun write(values: Values) = runBlocking {
        appLock.updateIdleTimeout(values.idleMinutes)
        appLock.updateSealTimeout(values.sealHours)
        mediaSigning.setSigningKeyId(values.signingKeyId)
        syncState.setLastSyncMillis(values.lastSync)
    }

    /** The value held, or the default when it is one this test wrote. */
    private fun <T> Values.unlessOfThisTest(value: (Values) -> T): T =
        value(this).takeUnless { it == value(SEEDED) || it == value(WRITTEN) } ?: value(DEFAULTS)

    /** Reads the file itself: the runner gives a default run another one under this name. */
    private fun startupCopyOfTheAppHolds(values: Values): Boolean {
        val copy = File(context.dataDir, "shared_prefs/${AppSealStartupSettings.PREFS_NAME}.xml")
        val timeout = TimeUnit.HOURS.toMillis(checkNotNull(values.sealHours).toLong())
        return copy.exists() && copy.readText().contains("value=\"$timeout\"")
    }

    private companion object {
        const val PHASE_ARGUMENT = "settingsIsolationPhase"

        /** The status code of a test that is still running. */
        const val IN_PROGRESS = 2
        const val WAIT_SECONDS = 10L
        const val KILL_WAIT_SECONDS = 180L
        const val POLL_MS = 50L

        val DEFAULTS = Values(AppLockSettingsData().idleTimeoutMinutes, null, null, 0L)
        val SEEDED = Values(17, 7, "settings-isolation-seeded", 1_000_000_017L)
        val WRITTEN = Values(23, 5, "settings-isolation-written", 1_000_000_023L)
    }
}
