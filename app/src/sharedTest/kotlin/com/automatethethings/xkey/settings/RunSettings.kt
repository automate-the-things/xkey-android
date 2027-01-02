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
import android.content.ContextWrapper
import android.content.SharedPreferences
import com.automatethethings.xkey.credential.CredentialProviderSettingsRepository
import com.automatethethings.xkey.usb.UsbHsmSettingsRepository
import java.io.File
import java.util.UUID
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking

/**
 * The settings of one run of the device tests.
 *
 * Services and screens under test open the app's settings from their Context, so
 * no test can hand them a store. The store of each kind of setting is made once in
 * a process, at the first use, and keeps the file it was made with. [bind] is that
 * first use: it makes every store over a file in [directory], and from then on
 * everything in the test process reads and writes the settings of this run.
 *
 * The app's other files, its database and its other preferences are reached as
 * before. The one exception is the copy of the seal settings that the app reads
 * at start-up ([AppSealStartupSettings]), which [RunSettingsContext] redirects.
 */
internal class RunSettings {

    private val name = PREFIX + UUID.randomUUID()

    /** The name of this run's start-up copy of the seal settings. */
    val startupCopyName: String get() = name

    /** Where this run keeps the files of its stores, under the cache directory of [app]. */
    fun directory(app: Context) = File(app.cacheDir, name)

    /**
     * Makes each of [stores] over a file of this run.
     *
     * @throws IllegalStateException naming the stores that did not open in this
     *   run's directory. Something used them before, so they keep the app's file.
     */
    fun bind(app: Context, stores: List<SettingsStore> = APP_STORES, timeoutMs: Long = OPEN_TIMEOUT_MS) {
        val directory = directory(app)
        val missed = stores.filterNot { store ->
            val context = StoreContext(app, directory, timeoutMs)
            // Off the caller's thread, which the wait in readUnderPolicy must not block.
            runBlocking(Dispatchers.IO) { store.read(context) }
            context.opened
        }
        check(missed.isEmpty()) {
            "These settings were used before the run could give them a file of its own: " +
                missed.joinToString { it.name }
        }
    }

    /**
     * Deletes the files of this run. A store that is still open may write once
     * more; that makes a file of this run again, and [removeLeftovers] takes it.
     *
     * @return Whether nothing is left.
     */
    fun remove(app: Context): Boolean = remove(app, name)

    companion object {
        private const val PREFIX = "xkey-test-run-settings-"

        /** What a run calls its directory and its preferences; nothing of the app is called so. */
        private val RUN_NAME = Regex(
            Regex.escape(PREFIX) + "[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
        )

        /** Ample for reading a small file, and passed only when a store is not this run's. */
        private const val OPEN_TIMEOUT_MS = 10_000L

        /** Every settings store the app declares. */
        val APP_STORES = listOf(
            SettingsStore("credential_provider_settings") { CredentialProviderSettingsRepository(it).getSettings() },
            SettingsStore("app_lock_settings") { AppLockSettingsRepository(it).settingsFlow.first() },
            SettingsStore("biometric_settings") { it.readUnderPolicy { c -> BiometricSettingsRepository(c).settingsFlow } },
            SettingsStore("bootstrap_settings") { BootstrapSettingsRepository(it).getSettings() },
            SettingsStore("media_signing_settings") { MediaSigningSettingsRepository(it).getSettings() },
            SettingsStore("pin_settings") { PinSettingsRepository(it).getSettings() },
            SettingsStore("sync_state") { SyncStateRepository(it).getLastSyncMillis() },
            SettingsStore("trusted_computing_settings") {
                it.readUnderPolicy { c -> TrustedComputingSettingsRepository(c).settingsFlow }
            },
            SettingsStore("usb_hsm_settings") { it.readUnderPolicy { c -> UsbHsmSettingsRepository(c).settingsFlow } },
        )

        /**
         * Deletes what earlier runs left behind, which is what a run that was
         * killed does. It goes by the name a run gives, so nothing else is deleted.
         *
         * @return Whether nothing is left.
         */
        fun removeLeftovers(app: Context): Boolean = leftovers(app).map { remove(app, it) }.all { it }

        /** The names under which runs, this one too, keep settings at the moment. */
        fun leftovers(app: Context): List<String> {
            val directories = app.cacheDir.list().orEmpty().toList()
            // A write that was cut short leaves the preferences as <name>.xml.bak.
            val preferences = File(app.dataDir, "shared_prefs").list().orEmpty()
                .map { it.removeSuffix(".bak").removeSuffix(".xml") }
            return (directories + preferences).distinct().filter(RUN_NAME::matches)
        }

        private fun remove(app: Context, name: String): Boolean {
            val directory = File(app.cacheDir, name).deleteRecursively()
            return app.deleteSharedPreferences(name) && directory
        }
    }
}

/**
 * One settings store of the app.
 *
 * @property name The name the app gives the store's file.
 * @property read Builds the repository of the store over the given context and
 *   reads it once. It must not write: the store may turn out to be the app's own.
 */
internal class SettingsStore(val name: String, val read: suspend (StoreContext) -> Unit)

/**
 * The application context a store of a run is made with. A store asks it for the
 * files directory once it opens its file, and for nothing else.
 */
internal class StoreContext(
    app: Context,
    private val directory: File,
    private val timeoutMs: Long
) : ContextWrapper(app) {

    private val asked = CountDownLatch(1)

    /** Whether a store has opened its file in the directory of the run. */
    val opened: Boolean get() = asked.count == 0L

    override fun getApplicationContext(): Context = this

    override fun getFilesDir(): File = directory.also { asked.countDown() }

    /**
     * Reads the settings of a repository that also follows the enterprise policy,
     * up to the point where the store is open. The policy store is one for the
     * whole process and belongs to the app, so it must not be built from this
     * context: the policy is refused once the settings store has opened its file.
     */
    suspend fun readUnderPolicy(settings: (Context) -> Flow<*>) {
        val given = PolicyRefusal()
        val flow = settings(given)
        given.refuses = true
        try {
            flow.first()
        } catch (_: PolicyRefused) {
            // The store is open, or the wait for it is over.
        }
    }

    private inner class PolicyRefusal : ContextWrapper(this) {
        @Volatile
        var refuses = false

        override fun getApplicationContext(): Context {
            if (refuses) {
                asked.await(timeoutMs, TimeUnit.MILLISECONDS)
                throw PolicyRefused()
            }
            return this@StoreContext
        }
    }

    /** An Error, because the policy flow takes an Exception for a store that cannot be read. */
    private class PolicyRefused : Error("no policy is read while the settings of a run are bound")
}

/** Whose settings a run of the device tests uses, as the instrumentation argument [ARGUMENT] says. */
internal enum class SettingsOwner(private val value: String) {
    /** Files of the run, which are deleted at its end. */
    RUN("run"),

    /** The app's own files, for a helper that sets a setting for the time after the run. */
    APP("app");

    companion object {
        const val ARGUMENT = "settings"

        /** @throws IllegalArgumentException for a [value] that is neither absent nor known. */
        fun of(value: String?): SettingsOwner {
            if (value == null) return RUN
            return requireNotNull(entries.find { it.value == value }) {
                "The instrumentation argument $ARGUMENT is \"$value\". It takes \"${RUN.value}\", the default, " +
                    "for settings of this run only, or \"${APP.value}\" for the app's own settings"
            }
        }
    }
}

/**
 * Stands between the app and its base context in a run of the device tests. It
 * redirects one preferences file, the start-up copy of the seal settings, because
 * the app writes the settings in force there and obeys them at its next start.
 * Everything else goes to the app's own context.
 */
internal class RunSettingsContext(base: Context) : ContextWrapper(base) {

    @Volatile
    private var startupCopy: String? = null

    @Volatile
    private var starting = false

    /** Leaves the start-up copy the app's own. */
    fun useApp() {
        startupCopy = AppSealStartupSettings.PREFS_NAME
    }

    /**
     * Gives [run] a start-up copy of its own. Until [started] only writes go there,
     * and the app's own copy is what is read. The app decides in its onCreate
     * whether its keyring opens, while another thread already writes the settings of
     * the run, so the decision must not depend on which of the two is first.
     */
    fun useRun(run: RunSettings) {
        starting = true
        startupCopy = run.startupCopyName
    }

    /**
     * Ends the start of the app: from now on the run reads what it wrote, and the
     * seal settings in force are those of the run, which [settings] holds.
     *
     * The app's start puts the values it decides by in force. Its collector puts
     * those of the run there, but only once, so if it was first the app's own would
     * stay. Here the values of the run are put there again. The collector takes them
     * from the same store under the same policy, so it may come before or after this.
     */
    fun started(settings: AppLockSettingsRepository) {
        if (!starting) return
        starting = false
        runBlocking(Dispatchers.IO) { settings.getEffectiveSettings() }.applyToSeal()
    }

    override fun getSharedPreferences(name: String?, mode: Int): SharedPreferences {
        val preferences = super.getSharedPreferences(redirected(name), mode)
        if (!starting || name != AppSealStartupSettings.PREFS_NAME) return preferences
        return StartingCopy(super.getSharedPreferences(name, mode), preferences)
    }

    override fun deleteSharedPreferences(name: String?): Boolean = super.deleteSharedPreferences(redirected(name))

    private fun redirected(name: String?): String? = if (name != AppSealStartupSettings.PREFS_NAME) {
        name
    } else {
        checkNotNull(startupCopy) { "$name was used before the run decided whose settings it uses" }
    }

    /** Reads the copy of the [app] and writes the one of the [run]. */
    private class StartingCopy(app: SharedPreferences, private val run: SharedPreferences) : SharedPreferences by app {
        override fun edit(): SharedPreferences.Editor = run.edit()
    }
}
