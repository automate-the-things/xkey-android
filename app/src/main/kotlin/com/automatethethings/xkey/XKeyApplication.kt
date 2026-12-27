package com.automatethethings.xkey

import android.app.Application
import android.app.KeyguardManager
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Context
import android.os.Build
import android.provider.Settings
import android.util.Log
import androidx.annotation.RequiresApi
import com.automatethethings.xkey.applock.AppLockState
import com.automatethethings.xkey.applock.LockWipeRegistry
import com.automatethethings.xkey.audit.AuditLogger
import com.automatethethings.xkey.ble.XKeyGattService
import com.automatethethings.xkey.crypto.AppSealKeyring
import com.automatethethings.xkey.crypto.AppSealMigration
import com.automatethethings.xkey.crypto.KeystoreAeadCipher
import com.automatethethings.xkey.crypto.KeystorePqcBackend
import com.automatethethings.xkey.crypto.PqcHardware
import com.automatethethings.xkey.crypto.PqcSoftwareKeyStore
import com.automatethethings.xkey.crypto.SoftwareKeyStore
import com.automatethethings.xkey.enterprise.EnterprisePolicyStoreHolder
import com.automatethethings.xkey.enterprise.ManagedConfigPolicySource
import com.automatethethings.xkey.enterprise.ManagedConfigWatcher
import com.automatethethings.xkey.enterprise.PolicyIntake
import com.automatethethings.xkey.lock.AppLock
import com.automatethethings.xkey.lock.AppLockGate
import com.automatethethings.xkey.lock.AppSeal
import com.automatethethings.xkey.oath.OathSecretManager
import com.automatethethings.xkey.password.PasswordRepository
import com.automatethethings.xkey.password.PasswordVault
import com.automatethethings.xkey.settings.AppLockSettingsRepository
import com.automatethethings.xkey.settings.AppSealStartupSettings
import com.automatethethings.xkey.settings.AppSealStartupValues
import com.automatethethings.xkey.settings.PairedDeviceGrantCleanup
import com.automatethethings.xkey.settings.PairedDeviceRepository
import com.automatethethings.xkey.settings.PinSettingsRepository
import com.automatethethings.xkey.storage.KeyPolicyStore
import com.automatethethings.xkey.storage.SealStore
import com.automatethethings.xkey.storage.XKeyDatabase
import com.automatethethings.xkey.ui.ClipboardFocusRetry
import com.automatethethings.xkey.ui.PromptActivityTracker
import com.automatethethings.xkey.ui.SystemBarInsets
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch
import java.io.File
import java.nio.file.Files

/**
 * xKey Application class.
 *
 * Handles application-level initialization including notification channels,
 * audit logging, and dependency injection setup.
 */
class XKeyApplication : Application() {

    /**
     * The start-up's [removeRetiredVaultAtStartup]. A USB session's vault is
     * built after it has ended, whether it could remove everything or not.
     */
    internal var retiredVaultRemoval: Job? = null
        private set

    override fun onCreate() {
        super.onCreate()
        // Pairing and biometric prompts are hosted by whichever screen is in front.
        registerActivityLifecycleCallbacks(PromptActivityTracker)
        // The app opens locked; every screen but the prompt hosts routes to the lock screen.
        registerActivityLifecycleCallbacks(AppLockGate)
        followAppLockSettings()
        AppLockGate.registerScreenOffReceiver(this)
        createNotificationChannels()
        initializeAuditLogger()
        // Before any store is read: their v2 records need the installed keyring.
        startAppSeal()
        // After the audit logger, so the first managed policy refusal is logged.
        startManagedPolicy()
        registerPqcSoftwareStore(this)
        registerPqcHardware()
        registerGrantCleanup()
        // Finish a copied secret's pending clipboard clear from any screen.
        registerActivityLifecycleCallbacks(ClipboardFocusRetry)
        // Keep every screen clear of the system bars, the cutout and the keyboard.
        registerActivityLifecycleCallbacks(SystemBarInsets)
        // Media signatures the app may not write into the file (API 30+).
        com.automatethethings.xkey.media.XmpMetadataHelper.usePrivateStore(this)
        replayOwedKeyDeletions()
        removeRetiredVault()
        wipeSecretsOnLock()
    }

    /**
     * Each time the app locks, every in-memory secret registered with
     * [LockWipeRegistry] is wiped. Collected on the main thread, so the wipes
     * that close a screen's dialog or list run where that UI lives.
     */
    private fun wipeSecretsOnLock() {
        CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate).launch {
            LockWipeRegistry.wipeOnEachLock(AppLockState.locked)
        }
    }

    /**
     * Key material whose delete failed, or whose process died after its key
     * row was deleted, keeps a tombstone; it is deleted here, at start-up
     * (#193 r9).
     */
    private fun replayOwedKeyDeletions() {
        val app = this
        CoroutineScope(SupervisorJob() + Dispatchers.IO).launch {
            replayOwedKeyDeletionsAtStartup(
                openStore = { KeyPolicyStore.of(XKeyDatabase.getInstance(app), com.automatethethings.xkey.crypto.KeystoreManager(app)) },
                replay = { store -> com.automatethethings.xkey.storage.replayKeyDeletions(app, store) }
            )
        }
    }

    private fun removeRetiredVault() {
        val app = this
        retiredVaultRemoval = CoroutineScope(SupervisorJob() + Dispatchers.IO).launch {
            removeRetiredVaultAtStartup(filesDir) { PinSettingsRepository(app) }
        }
    }

    /**
     * Keeps the lock machine's idle timeout and screen-off switch, and the
     * seal's timeout and reboot flag, on the settings in force: the stored
     * [com.automatethethings.xkey.settings.AppLockSettingsData] tightened by
     * the app lock policy, if any. Until the first read the machine keeps its
     * defaults (5 minutes, lock on screen off), which are the stored defaults
     * too. A tighter value takes effect at once: the idle and seal timeouts
     * are checked again after each change.
     */
    private fun followAppLockSettings() {
        val repository = AppLockSettingsRepository(this)
        val startupCopy = AppSealStartupSettings(this)
        CoroutineScope(SupervisorJob() + Dispatchers.IO).launch {
            repository.effectiveSettingsFlow.collect {
                it.applyTo(AppLock.machine)
                it.applyToSeal()
                com.automatethethings.xkey.applock.AppLockState.requestsAllowedWhileLocked =
                    it.requestsAllowedWhileLocked
                AppLock.machine.checkIdle()
                AppSeal.checkTimeout()
                // Keeps the copy start-up reads in step with the values in
                // force, policy included, and fills it for values saved
                // before the copy existed.
                startupCopy.write(it)
            }
        }
    }

    /**
     * Starts the app seal. A keyring on disk is installed now, before any store
     * reads a record, and resumes unsealed unless the device rebooted with seal
     * on reboot on. With none and a screen lock set, one is created in the
     * background; with no screen lock nothing is installed and every store
     * keeps its v1 records. Each unseal moves the stores still on v1 records.
     * The seal timeout and seal on reboot in force, policy included, come
     * from their synchronous copy; with no copy yet the defaults (both off)
     * apply until the settings collector reads the DataStore.
     */
    private fun startAppSeal() {
        val settings = runCatching { AppSealStartupSettings(this).read() }
            .onFailure { Log.w(TAG, "app seal settings: ${it.javaClass.simpleName}") }
            .getOrNull()
            ?: AppSealStartupValues(sealTimeoutMs = null, sealOnReboot = false)
        val bootCount = Settings.Global.getInt(contentResolver, Settings.Global.BOOT_COUNT, 0)
        val keyguard = getSystemService(KeyguardManager::class.java)
        val keyring = AppSealKeyring(
            File(noBackupFilesDir, APP_SEAL_DIR),
            bootCount = { bootCount },
            screenLockSet = { keyguard?.isDeviceSecure == true }
        )
        val migration = AppSealMigration(
            getSharedPreferences(APP_SEAL_PREFS, MODE_PRIVATE),
            appSealStores(),
            onIncomplete = { AuditLogger.logAppSealMoveIncomplete(it.skipped, it.failed) }
        )
        runCatching { migration.loadFlags() }
            .onFailure { Log.w(TAG, "app seal flags: ${it.javaClass.simpleName}") }
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        AppSeal.addListener { sealed, _ ->
            if (!sealed) {
                scope.launch {
                    runCatching { migration.run() }
                        .onFailure { Log.w(TAG, "app seal migration: ${it.javaClass.simpleName}") }
                }
            }
        }
        val installed = runCatching { settings.resumeAtLaunch(keyring, bootCount) }
            .onFailure { Log.w(TAG, "app seal start: ${it.javaClass.simpleName}") }
            .getOrDefault(false)
        if (installed) return
        val secure = keyguard?.isDeviceSecure == true
        if (!secure) return
        scope.launch {
            runCatching { AppSeal.createAtLaunch(keyring) }
                .onFailure { Log.w(TAG, "app seal create: ${it.javaClass.simpleName}") }
        }
    }

    /**
     * Hands the security officer policy from the app's managed configuration
     * to the policy store, now and on each change, off the main thread. The
     * store opens the Android Keystore, so a failure to build it is logged,
     * never thrown.
     */
    private fun startManagedPolicy() {
        val app = this
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        scope.launch {
            try {
                val intake = PolicyIntake.of(EnterprisePolicyStoreHolder.get(app))
                val source = ManagedConfigPolicySource(intake, ManagedConfigPolicySource.prefs(app))
                ManagedConfigWatcher(app, source, scope).start()
            } catch (e: Exception) {
                Log.w(TAG, "managed policy start: ${e.javaClass.simpleName}")
            }
        }
    }

    /** Every store on [com.automatethethings.xkey.crypto.KeystoreAeadCipher], for the v2 move. */
    private fun appSealStores(): List<AppSealMigration.Store> {
        val app = this
        return listOf(
            AppSealMigration.Store(KeystoreAeadCipher.SEAL_STORE_ALIAS) {
                SealStore(File(filesDir, XKeyGattService.SEAL_STORE_DIR)).reencryptAll(it)
            },
            AppSealMigration.Store(KeystoreAeadCipher.SOFTWARE_KEY_STORE_ALIAS) {
                SoftwareKeyStore(app).reencryptAll(it)
            },
            AppSealMigration.Store(KeystoreAeadCipher.PQC_WRAP_ALIAS_PREFIX) {
                PqcSoftwareKeyStore.registerShared(app).reencryptAll(it)
            },
            AppSealMigration.Store(KeystoreAeadCipher.PASSWORD_ALIAS) {
                PasswordRepository(XKeyDatabase.getInstance(app).passwordDao()).reencryptAll(it)
            },
            AppSealMigration.Store(KeystoreAeadCipher.OATH_SECRET_ALIAS) {
                OathSecretManager().reencryptAll(XKeyDatabase.getInstance(app), it)
            },
        )
    }

    /**
     * Initialize the audit logging system.
     */
    private fun initializeAuditLogger() {
        AuditLogger.initialize(this)
    }

    /**
     * Registers the Android Keystore ML-DSA backend and starts its probe on
     * an application-lifetime IO scope. Startup never waits for it: until
     * the probe ends no hardware ML-DSA set is offered.
     */
    private fun registerPqcHardware() {
        val backend = KeystorePqcBackend()
        PqcHardware.backend = backend
        backend.startProbe(CoroutineScope(SupervisorJob() + Dispatchers.IO))
    }

    /**
     * A device that stops being paired loses its per-key sharing grants
     * (#174). Registered here, once per process, because the Activity that
     * unpairs and the services that evict each build their own repository;
     * its removal listeners are process-wide. Revocations a previous process
     * left pending (it died, or the delete failed) are replayed here.
     */
    private fun registerGrantCleanup() {
        val app = this
        val repository by lazy { PairedDeviceRepository(app) }
        val cleanup = PairedDeviceGrantCleanup(
            policyDao = { XKeyDatabase.getInstance(app).keySharingPolicyDao() },
            repository = { repository },
            scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        )
        PairedDeviceRepository.addRemovalListener(cleanup)
        cleanup.replayPending()
    }

    /**
     * Creates notification channels for the app.
     * Required for Android 8.0 (API 26) and above.
     *
     * Two channels are created:
     * - Low-priority channel for the foreground service status
     * - High-priority channel for biometric authentication requests
     */
    private fun createNotificationChannels() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val notificationManager = getSystemService(NotificationManager::class.java)

            // Foreground service channel (low priority)
            val serviceChannel = NotificationChannel(
                NOTIFICATION_CHANNEL_ID,
                getString(R.string.notification_channel_name),
                NotificationManager.IMPORTANCE_LOW
            ).apply {
                description = getString(R.string.notification_channel_description)
                setShowBadge(false)
            }
            notificationManager.createNotificationChannel(serviceChannel)

            notificationManager.createNotificationChannel(biometricChannel(this))
        }
    }

    companion object {
        private const val TAG = "XKeyApplication"

        /** The app seal keyring's directory under no-backup files. */
        const val APP_SEAL_DIR = "app_seal"

        /** The app seal's migration flags. */
        private const val APP_SEAL_PREFS = "app_seal"

        /** Low-priority channel for foreground service status. */
        const val NOTIFICATION_CHANNEL_ID = "xkey_service"

        /** High-priority channel for biometric authentication requests. */
        const val BIOMETRIC_CHANNEL_ID = "xkey_biometric"

        /**
         * The biometric request channel: high priority, so it wakes a locked
         * phone, and private, so the lock screen shows each notification's
         * public version, which names no relying party.
         */
        @RequiresApi(Build.VERSION_CODES.O)
        internal fun biometricChannel(context: Context): NotificationChannel = NotificationChannel(
            BIOMETRIC_CHANNEL_ID,
            context.getString(R.string.biometric_channel_name),
            NotificationManager.IMPORTANCE_HIGH
        ).apply {
            description = context.getString(R.string.biometric_channel_description)
            enableVibration(true)
            vibrationPattern = longArrayOf(0, 250, 250, 250)
            enableLights(true)
            lockscreenVisibility = Notification.VISIBILITY_PRIVATE
            setShowBadge(true)
        }

        /**
         * Registers the app's software ML-DSA store before any screen runs,
         * so a PIV key manager built without one (a PIV slot screen reopened
         * alone after the process died) still finds it.
         */
        internal fun registerPqcSoftwareStore(context: Context) {
            PqcSoftwareKeyStore.registerShared(context)
        }
    }
}

/**
 * The start-up replay of owed key deletes (#193 r9), safe to run on a bare
 * coroutine: opening the store ([openStore]: the database and the Keystore)
 * may throw, and such a failure is logged, never thrown, so it cannot crash
 * the process. Nothing is replayed then, and the owed deletes stay recorded
 * for the next start (Codex round 3 on #270).
 *
 * @return Whether the store opened and [replay] ran.
 */
internal suspend fun replayOwedKeyDeletionsAtStartup(
    openStore: () -> KeyPolicyStore,
    replay: suspend (KeyPolicyStore) -> Unit
): Boolean {
    val store = try {
        openStore()
    } catch (e: kotlinx.coroutines.CancellationException) {
        throw e
    } catch (e: Exception) {
        android.util.Log.e("XKeyApplication", "Opening the key store for the delete replay failed; replayed next start", e)
        return false
    }
    replay(store)
    return true
}

/**
 * Removes what earlier releases kept of their one password vault: its factor
 * file under [filesDir], with the temporary file of an interrupted write, and
 * its failed-unlock counter among the PIN [settings]. The PIN's own settings
 * and the desktops' vaults, which are directories beside that file, stay. A
 * failure is logged, never thrown, and the removal is tried again at the next
 * start. No caller ever enrolled a factor into the retired file, so its removal
 * ungates no entry.
 *
 * @return Whether nothing is left.
 */
internal suspend fun removeRetiredVaultAtStartup(filesDir: File, settings: () -> PinSettingsRepository): Boolean {
    suspend fun removed(what: String, remove: suspend () -> Unit): Boolean = try {
        remove()
        true
    } catch (e: kotlinx.coroutines.CancellationException) {
        throw e
    } catch (e: Exception) {
        android.util.Log.w("XKeyApplication", "removing $what failed; tried again next start: ${e.javaClass.simpleName}")
        false
    }
    val vaults = File(filesDir, PasswordVault.VAULTS_DIR)
    val files = listOf("factors.json", "factors.json.tmp").map { name ->
        removed("the retired vault's $name") { Files.deleteIfExists(File(vaults, name).toPath()) }
    }
    val counter = removed("the retired vault's counter") { settings().removeVaultUnlockCounter() }
    return files.all { it } && counter
}
