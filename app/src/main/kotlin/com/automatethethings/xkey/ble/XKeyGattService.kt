package com.automatethethings.xkey.ble

import android.app.Notification
import android.app.PendingIntent
import android.app.Service
import android.bluetooth.BluetoothAdapter
import android.bluetooth.BluetoothManager
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Binder
import android.os.IBinder
import android.os.PowerManager
import android.util.Log
import androidx.core.app.NotificationCompat
import androidx.fragment.app.FragmentActivity
import com.automatethethings.xkey.XKeyApplication
import com.automatethethings.xkey.R
import com.automatethethings.xkey.applock.LockWipeRegistry
import com.automatethethings.xkey.audit.AuditLogger
import com.automatethethings.xkey.auth.BiometricActivityLauncher
import com.automatethethings.xkey.auth.SessionAuthManager
import com.automatethethings.xkey.crypto.KeystoreManager
import com.automatethethings.xkey.ble.fido.AndroidFidoCredentialBackend
import com.automatethethings.xkey.ble.fido.BiometricFidoUserPrompt
import com.automatethethings.xkey.ble.fido.Ctap2Authenticator
import com.automatethethings.xkey.ble.fido.FidoGattServer
import com.automatethethings.xkey.ble.fido.FilePendingKeyDeletions
import com.automatethethings.xkey.credential.PasskeySignCounter
import com.automatethethings.xkey.enterprise.DesktopPushPolicySource
import com.automatethethings.xkey.enterprise.EnterprisePolicyGate
import com.automatethethings.xkey.enterprise.EnterprisePolicyStoreHolder
import com.automatethethings.xkey.enterprise.enterprisePolicyFlow
import com.automatethethings.xkey.protocol.AttestationHelper
import com.automatethethings.xkey.protocol.MalformedResultException
import com.automatethethings.xkey.protocol.RequestHandler
import com.automatethethings.xkey.protocol.SharePermission
import com.automatethethings.xkey.protocol.SessionBindingProvider
import com.automatethethings.xkey.settings.BiometricSettingsData
import com.automatethethings.xkey.settings.BiometricSettingsRepository
import com.automatethethings.xkey.ui.MainActivity
import com.automatethethings.xkey.ui.PromptActivityTracker
import com.automatethethings.xkey.ui.PromptHost
import com.automatethethings.xkey.ui.awaitHostedAnswer
import androidx.annotation.VisibleForTesting
import com.automatethethings.xkey.remote.BidirectionalMessageRouter
import com.automatethethings.xkey.tcp.AdbDebuggingState
import com.automatethethings.xkey.tcp.SystemAdbDebuggingState
import com.automatethethings.xkey.tcp.TcpHsmServer
import com.automatethethings.xkey.remote.RemoteKeyClient
import com.automatethethings.xkey.remote.DesktopPeerSession
import com.automatethethings.xkey.remote.DesktopSessions
import com.automatethethings.xkey.remote.DesktopTransport
import com.automatethethings.xkey.remote.ShareSession
import com.automatethethings.xkey.remote.RemoteBackupClient
import com.automatethethings.xkey.backup.BackupStore
import com.automatethethings.xkey.usb.PasswordStoreMethods
import com.automatethethings.xkey.usb.SealStoreMethods
import com.automatethethings.xkey.storage.SealStore
import com.automatethethings.xkey.usb.UsbAccessoryServer
import com.automatethethings.xkey.usb.UsbAccessoryServerSlot
import com.automatethethings.xkey.usb.UsbAccessoryState
import com.automatethethings.xkey.password.PasswordRepository
import com.automatethethings.xkey.password.PasswordVault
import com.automatethethings.xkey.password.PasswordVaultException
import com.automatethethings.xkey.usb.UsbHsmSettingsData
import com.automatethethings.xkey.usb.UsbHsmSettingsRepository
import com.automatethethings.xkey.settings.DeviceLookup
import com.automatethethings.xkey.settings.PairedDeviceRepository
import com.automatethethings.xkey.pin.PinManager
import com.automatethethings.xkey.settings.PinSettingsRepository
import com.automatethethings.xkey.piv.PivKeyManager
import com.automatethethings.xkey.storage.XKeyDatabase
import com.automatethethings.xkey.ca.AppAuthority
import com.automatethethings.xkey.ca.EnrolledDeviceRepository
import com.automatethethings.xkey.settings.TrustedComputingSettingsRepository
import com.automatethethings.xkey.truststore.IDevIDVerifier
import com.automatethethings.xkey.truststore.TrustStoreRepository
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlin.coroutines.CoroutineContext
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import com.automatethethings.xkey.lock.AppSeal
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.onEach
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import org.json.JSONObject
import java.util.concurrent.atomic.AtomicLong

/**
 * Foreground service that manages the BLE GATT server for xKey operations.
 *
 * This service:
 * - Manages the BLE GATT server lifecycle
 * - Controls BLE advertising for device discovery
 * - Handles xKey protocol requests via the RequestHandler
 * - Maintains foreground service status for reliable BLE operation
 *
 * Usage:
 * 1. Start the service using startService() or bindService()
 * 2. Call startAdvertising() to begin accepting connections
 * 3. The service will handle incoming requests automatically
 * 4. Call stopAdvertising() to stop accepting new connections
 */
class XKeyGattService : Service(), PairingConfirmationCallback {
    companion object {
        private const val TAG = "XKeyGattService"

        /** The `operation` of a `POLICY_DENIED` entry for a refused BLE start. */
        private const val AUDIT_BLE_ADVERTISING = "bleAdvertising"
        private const val NOTIFICATION_ID = 1001
        internal const val SEAL_STORE_DIR = "seal_store"

        /** How often the service checks the seal timeout. */
        private const val SEAL_TIMEOUT_CHECK_MS = 60_000L

        /** The adapter is off. It ends when the adapter comes on. */
        private val BLUETOOTH_NOT_ENABLED = ServiceState.Error("Bluetooth not enabled")

        // Intent actions
        const val ACTION_START_ADVERTISING = "com.automatethethings.xkey.action.START_ADVERTISING"
        const val ACTION_STOP_ADVERTISING = "com.automatethethings.xkey.action.STOP_ADVERTISING"
    }

    // Service binder
    private val binder = LocalBinder()

    // Coroutine scope for service operations
    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.Default)

    // Bluetooth components
    private var bluetoothManager: BluetoothManager? = null
    private var bluetoothAdapter: BluetoothAdapter? = null

    // BLE components
    private var gattServer: GattServer? = null
    private var advertiser: Advertiser? = null

    /** The standard FIDO BLE authenticator (service 0xFFFD), beside the xkey service. */
    private var fidoGattServer: FidoGattServer? = null

    /** The advertising start job against stopAdvertising() and onDestroy(). */
    private val advertisingGeneration = LifecycleGeneration()

    // Protocol handler
    private var requestHandler: RequestHandler? = null
    private var keystoreManager: KeystoreManager? = null
    private var bleMessageRouter: BidirectionalMessageRouter? = null

    private var tcpMessageRouter: BidirectionalMessageRouter? = null

    // Auth and settings components
    private var biometricLauncher: BiometricActivityLauncher? = null
    private var sessionAuthManager: SessionAuthManager? = null
    private var settingsRepository: BiometricSettingsRepository? = null
    private var currentSettings: BiometricSettingsData = BiometricSettingsData()

    // USB HSM components
    private val usbServerSlot = UsbAccessoryServerSlot()
    private var usbHsmSettingsRepository: UsbHsmSettingsRepository? = null
    private var tcpHsmServer: TcpHsmServer? = null

    /** The trusted computing settings every transport's policy checks read. */
    private val trustedComputingSettingsRepository by lazy { TrustedComputingSettingsRepository(this) }

    /**
     * Refuses first-time pairings when trustNewDevices is off. GattServer asks
     * its own; the TCP and USB transports prompt through [NewDevicePairingGate.guarding].
     */
    private val newDevicePairingGate by lazy {
        NewDevicePairingGate { trustedComputingSettingsRepository.getSettings() }
    }

    /**
     * USB debugging, which gates the TCP pairing server. Set in
     * [initializeComponents] unless a test set a fake first; while null,
     * [startTcpHsmServer] reads the system setting.
     */
    @VisibleForTesting
    internal var adbDebuggingState: AdbDebuggingState? = null

    /**
     * Serializes every start and stop of the TCP pairing server: the watcher
     * runs on [serviceScope]'s pool threads, and a stop must not land while a
     * start is between opening the server and publishing it in [tcpHsmServer].
     */
    private val tcpTransportMutex = Mutex()

    /** The watcher from [observeTcpTransport]; cancelling it stops the TCP pairing server. */
    private var tcpTransportJob: Job? = null

    /** The watcher from [observeBleTransport]; it stops BLE when the policy turns it off. */
    private var bleTransportJob: Job? = null

    /**
     * Whether the phone's Bluetooth is on. Set in [initializeComponents]
     * unless a test set a fake first.
     */
    @VisibleForTesting
    internal var bluetoothAdapterState: BluetoothAdapterState? = null

    /** The watcher from [observeBluetoothAdapter]. */
    private var bluetoothAdapterJob: Job? = null

    /** The watchers of the settings, the connection, the advertising and the desktop sessions. */
    private var componentJobs: List<Job> = emptyList()
    private var pairedDeviceRepository: PairedDeviceRepository? = null
    private var enrolledDeviceRepository: EnrolledDeviceRepository? = null

    /** The later check of a connected desktop, over the stores the ceremony wrote. */
    private val desktopCheck = AttestationHelper(
        pairedDevices = { pairedDeviceRepository ?: PairedDeviceRepository(this) },
        enrolledDevices = { enrolledDeviceRepository ?: EnrolledDeviceRepository(this) },
        serverConfigured = { trustedComputingSettingsRepository.getSettings().xkmsServerConfigured },
        allowedPcrBanks = {
            EnterprisePolicyGate(enterprisePolicyFlow(applicationContext)).allowedPcrBanks()
        }
    )

    // WakeLock for keeping BLE radio active during background operation
    private var wakeLock: PowerManager.WakeLock? = null

    // Guard against concurrent startAdvertising() calls
    @Volatile
    private var isStartingAdvertising = false

    /**
     * Guards [isStartingAdvertising] with the fields below it. Taken before
     * the lock of [advertisingGeneration], never while holding that.
     */
    private val startLock = Any()

    /** The token of the start in progress; null until it has one. */
    private var startingToken: Long? = null

    /** A start asked for after a stop, while the older start had not ended yet. */
    private var startPending = false

    /**
     * Whether advertising is wanted: set by a start that found Bluetooth on,
     * cleared by a stop and by a policy that refuses the start. Bluetooth
     * going off keeps it, so [observeBluetoothAdapter] knows what to resume.
     */
    private var advertisingWanted = false

    /**
     * Where the pairing confirmation is raised: the app-wide record of the
     * resumed screen, never a reference one activity sets and another clears
     * (#320). Tests may pin it with [setActivity].
     */
    @VisibleForTesting
    internal var promptHost: PromptHost = PromptActivityTracker

    // Service state
    private val _serviceState = MutableStateFlow<ServiceState>(ServiceState.Stopped)
    val serviceState: StateFlow<ServiceState> = _serviceState.asStateFlow()

    /** Set by [cleanupComponents] before its Stopped, which is then the last state. */
    @Volatile
    private var cleanedUp = false

    /**
     * The shared desktop client and its ready/lost publication; the client is
     * [desktopSessions]', bound to the connection its peer was confirmed on.
     */
    private val desktopSessionTracker = DesktopSessionTracker { desktopSessions.client() }

    /**
     * The connected desktop's session: the shared [remoteKeyClient] while a
     * desktop session is ready on any transport (BLE, TCP, USB), null once it
     * is lost. A USB accessory counts only once its session is Connected, and
     * stops counting when that session ends, detached or not. Screens that
     * show desktop data follow this to load on connect and clear on disconnect,
     * and [observeDesktopConnections] follows it to check the desktop.
     */
    val desktopSession: StateFlow<RemoteKeyClient?> = desktopSessionTracker.session

    /**
     * Binder for local service binding.
     */
    inner class LocalBinder : Binder() {
        fun getService(): XKeyGattService = this@XKeyGattService
    }

    override fun onCreate() {
        super.onCreate()
        Log.d(TAG, "Service created")

        initializeBluetooth()
        initializeComponents()
        startSealTimeoutCheck()
    }

    /** Drops the session's verified user when the app seals. */
    private val onSeal = AppSeal.Listener { sealed, _ ->
        if (sealed) sessionAuthManager?.invalidateAuth()
    }

    /**
     * Checks the seal timeout once a minute while the service runs, so the app
     * seals on time with no screen open. A seal also drops the session's user.
     */
    private fun startSealTimeoutCheck() {
        AppSeal.addListener(onSeal)
        serviceScope.launch {
            while (isActive) {
                AppSeal.checkTimeout()
                delay(SEAL_TIMEOUT_CHECK_MS)
            }
        }
    }

    override fun onBind(intent: Intent?): IBinder {
        Log.d(TAG, "Service bound")
        return binder
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        Log.d(TAG, "onStartCommand: action=${intent?.action}, flags=$flags")

        startForegroundService()

        // Handle intent actions
        when (intent?.action) {
            ACTION_START_ADVERTISING -> startAdvertising()
            ACTION_STOP_ADVERTISING -> stopAdvertising()
            null -> {
                // Service restarted by system (START_STICKY) after being killed.
                // Auto-resume advertising to ensure BLE connectivity remains available
                // even when the app is not in foreground.
                Log.i(TAG, "Service restarted by system, auto-resuming advertising")
                startAdvertising()
            }
        }

        return START_STICKY
    }

    override fun onDestroy() {
        Log.d(TAG, "Service destroyed")
        AppSeal.removeListener(onSeal)

        AuditLogger.logServiceStopped("service_destroyed")

        releaseWakeLock()
        stopAdvertising()
        cleanupComponents()
        serviceScope.cancel()

        super.onDestroy()
    }

    /**
     * Acquires a partial wake lock to keep the BLE radio active while the phone
     * is locked or sleeping. This ensures reliable connectivity for background
     * cryptographic operations.
     *
     * The wake lock is non-reference-counted and will be released when the
     * service is destroyed or when explicitly released.
     */
    private fun acquireWakeLock() {
        if (wakeLock != null) return

        val powerManager = getSystemService(POWER_SERVICE) as PowerManager
        wakeLock = powerManager.newWakeLock(
            PowerManager.PARTIAL_WAKE_LOCK,
            "xKey:BLEService"
        ).apply {
            setReferenceCounted(false)
            acquire()
        }
        Log.d(TAG, "Acquired partial wake lock for BLE service")
    }

    /**
     * Releases the partial wake lock if held.
     */
    private fun releaseWakeLock() {
        wakeLock?.let {
            if (it.isHeld) {
                it.release()
                Log.d(TAG, "Released partial wake lock")
            }
        }
        wakeLock = null
    }

    /**
     * Initializes Bluetooth components.
     */
    private fun initializeBluetooth() {
        Log.i(TAG, "initializeBluetooth() called")
        try {
            bluetoothManager = getSystemService(BLUETOOTH_SERVICE) as? BluetoothManager
            Log.d(TAG, "BluetoothManager obtained: ${bluetoothManager != null}")
        } catch (e: Exception) {
            Log.e(TAG, "Failed to get BluetoothManager", e)
            _serviceState.value = ServiceState.Error("Failed to get Bluetooth service: ${e.message}")
            return
        }

        try {
            bluetoothAdapter = bluetoothManager?.adapter
            Log.d(TAG, "BluetoothAdapter obtained: ${bluetoothAdapter != null}")
        } catch (e: SecurityException) {
            Log.e(TAG, "SecurityException getting adapter - check Bluetooth permissions", e)
            _serviceState.value = ServiceState.Error("Bluetooth permission denied")
            return
        } catch (e: Exception) {
            Log.e(TAG, "Failed to get BluetoothAdapter", e)
            _serviceState.value = ServiceState.Error("Failed to get Bluetooth adapter: ${e.message}")
            return
        }

        if (bluetoothAdapter == null) {
            Log.e(TAG, "Bluetooth not available (adapter is null)")
            _serviceState.value = ServiceState.Error("Bluetooth not available")
            return
        }

        try {
            val enabled = bluetoothAdapter!!.isEnabled
            Log.d(TAG, "Bluetooth enabled: $enabled")
            if (!enabled) {
                Log.e(TAG, "Bluetooth not enabled")
                _serviceState.value = BLUETOOTH_NOT_ENABLED
                return
            }
        } catch (e: SecurityException) {
            Log.e(TAG, "SecurityException checking Bluetooth state - check permissions", e)
            _serviceState.value = ServiceState.Error("Bluetooth permission denied")
            return
        }

        Log.i(TAG, "Bluetooth initialization successful")
    }

    /**
     * Initializes xKey components.
     */
    private fun initializeComponents() {
        // Initialize keystore manager
        keystoreManager = KeystoreManager(this)

        // Initialize auth components
        biometricLauncher = BiometricActivityLauncher(this).also { it.register() }
        sessionAuthManager = SessionAuthManager()
        settingsRepository = BiometricSettingsRepository(this)

        // Initialize paired device repository first (needed by RequestHandler)
        pairedDeviceRepository = PairedDeviceRepository(this)
        enrolledDeviceRepository = EnrolledDeviceRepository(this)

        // Initialize request handler with auth components
        requestHandler = RequestHandler(
            context = this,
            keystoreManager = keystoreManager!!,
            biometricLauncher = biometricLauncher,
            sessionAuthManager = sessionAuthManager,
            pairedDeviceRepository = pairedDeviceRepository,
            pinManager = PinManager(
                PinSettingsRepository(this),
                com.automatethethings.xkey.enterprise.EnterprisePolicyGate(
                    com.automatethethings.xkey.enterprise.enterprisePolicyFlow(applicationContext)
                )::requiresApprovedAlgorithms
            ),
            pivKeyManager = PivKeyManager(XKeyDatabase.getInstance(this).pivSlotDao()),
            desktopPushPolicySource = DesktopPushPolicySource(EnterprisePolicyStoreHolder.get(this)),
            trustedComputingSettings = { trustedComputingSettingsRepository.getSettings() }
        )

        // Initialize bidirectional message router for remote.* requests
        bleMessageRouter = BidirectionalMessageRouter(requestHandler!!)
        // The enrollment collaborators. Without them GattServer skips
        // post-pairing enrollment outright, so a phone configured as its own
        // Certificate Authority would never issue anything.
        val enrollmentCA = AppAuthority.of(this).apply {
            certificateDao = XKeyDatabase.getInstance(this@XKeyGattService).certificateDao()
        }
        gattServer = GattServer(
            context = this,
            requestHandler = requestHandler!!,
            messageRouter = bleMessageRouter,
            pairingCallback = this,
            pairedDeviceRepository = pairedDeviceRepository,
            trustedComputingSettingsRepository = trustedComputingSettingsRepository,
            androidCA = enrollmentCA,
            enrolledDeviceRepository = enrolledDeviceRepository,
            idevidVerifier = IDevIDVerifier(TrustStoreRepository(this))
        )

        // Initialize advertiser
        advertiser = Advertiser(bluetoothAdapter)

        // The FIDO BLE authenticator: its own GATT server, so the xkey
        // service's table and callbacks are untouched.
        val db = XKeyDatabase.getInstance(this)
        fidoGattServer = FidoGattServer(
            context = this,
            handler = Ctap2Authenticator(
                AndroidFidoCredentialBackend(
                    keyDao = db.keyDao(),
                    credentialDao = db.credentialMetadataDao(),
                    sharePermission = SharePermission(
                        db.keySharingPolicyDao(),
                        pairedDeviceRepository,
                        com.automatethethings.xkey.storage.KeyPolicyStore.of(db, keystoreManager!!)
                    ),
                    signCounter = PasskeySignCounter(db.credentialMetadataDao(), db.keyDao()),
                    keystoreManager = keystoreManager!!,
                    userPrompt = BiometricFidoUserPrompt(this) { biometricLauncher },
                    settings = { currentSettings },
                    pendingKeyDeletions = FilePendingKeyDeletions(java.io.File(noBackupFilesDir, "fido_pending_key_deletions")),
                    policyGate = com.automatethethings.xkey.enterprise.EnterprisePolicyGate(
                        com.automatethethings.xkey.enterprise.enterprisePolicyFlow(applicationContext)
                    )
                )
            )
        )

        // Before the watchers start, so none of them ever finds the Stopped of
        // a new service. An error initializeBluetooth found stays: the
        // components exist, but Bluetooth does not work.
        changeState { now -> ServiceState.Ready.takeIf { now !is ServiceState.Error } }

        // Observe settings changes
        val settingsJob = serviceScope.launch {
            settingsRepository?.settingsFlow?.collect { settings ->
                currentSettings = settings
                requestHandler?.updateSettings(settings)
            }
        }

        // Observe connection state changes
        val connectionJob = serviceScope.launch {
            gattServer?.connectionState?.collectLatest { state ->
                handleConnectionStateChange(state)
            }
        }

        // Observe advertising state changes
        val advertisingJob = serviceScope.launch {
            advertiser?.advertisingState?.collectLatest { state ->
                handleAdvertisingStateChange(state)
            }
        }
        componentJobs = listOf(settingsJob, connectionJob, advertisingJob, observeDesktopConnections())

        // Initialize USB HSM settings
        usbHsmSettingsRepository = UsbHsmSettingsRepository(this)

        // Start/stop the TCP pairing server (loopback :8444, for ADB-forwarded /
        // emulator connections) as its setting and USB debugging change. Both
        // flows emit their current value at once, so this also applies the
        // persisted setting at startup.
        val adbState = adbDebuggingState ?: SystemAdbDebuggingState(this).also { adbDebuggingState = it }
        usbHsmSettingsRepository?.let { repository ->
            tcpTransportJob = observeTcpTransport(repository.settingsFlow, adbState.enabled)
            // The enterprise policy's phone_allow_ble: false stops BLE.
            bleTransportJob = observeBleTransport(repository.bleAllowed)
        }
        val adapterState = bluetoothAdapterState
            ?: SystemBluetoothAdapterState(this).also { bluetoothAdapterState = it }
        bluetoothAdapterJob = observeBluetoothAdapter(adapterState.enabled)

        Log.d(TAG, "Components initialized")
    }

    /**
     * The one way the state changes once the components exist: to what [next]
     * makes of the current state, or not at all when that is null. [next] may
     * run more than once. After [cleanupComponents] nothing changes any more,
     * also not from a handler that was already running: the Stopped it sets
     * makes the compareAndSet of such a handler fail, and one that reads that
     * Stopped finds [cleanedUp] set. It takes no lock, because a collector of
     * the state can run inside the change. Answers whether the state was set.
     */
    private inline fun changeState(next: (ServiceState) -> ServiceState?): Boolean {
        while (true) {
            // The state first: cleanupComponents writes the two the other way round.
            val now = _serviceState.value
            if (cleanedUp) return false
            val wanted = next(now) ?: return false
            if (_serviceState.compareAndSet(now, wanted)) return true
        }
    }

    /**
     * Cleans up components on service destruction.
     */
    private fun cleanupComponents() {
        onUsbAccessoryDetached()
        // The watcher stops the TCP pairing server as it ends, under
        // tcpTransportMutex, so a start in progress finishes first.
        tcpTransportJob?.cancel()
        tcpTransportJob = null
        bleTransportJob?.cancel()
        bleTransportJob = null
        bluetoothAdapterJob?.cancel()
        bluetoothAdapterJob = null
        usbHsmSettingsRepository = null

        advertisingGeneration.end()
        gattServer?.destroy()
        gattServer = null
        fidoGattServer?.destroy()
        fidoGattServer = null
        pairedDeviceRepository = null
        enrolledDeviceRepository = null
        bleMessageRouter = null

        advertiser?.stopAdvertising()
        advertiser = null

        requestHandler = null
        keystoreManager = null

        // Clean up auth components
        biometricLauncher?.unregister()
        biometricLauncher = null
        sessionAuthManager = null

        // A cancel does not end a handler that is already running, so the
        // state is closed as well; see changeState.
        componentJobs.forEach { it.cancel() }
        componentJobs = emptyList()
        cleanedUp = true
        _serviceState.value = ServiceState.Stopped
    }

    /**
     * Starts BLE advertising and GATT server.
     *
     * This also acquires a partial wake lock to keep the BLE radio active
     * even when the phone screen is off or the device is in Doze mode.
     * While the enterprise policy forbids BLE, the start opens nothing and
     * records a `POLICY_DENIED` entry. A start that follows a stop while an
     * older start still waits on the stack runs once that one has ended.
     */
    fun startAdvertising() {
        Log.d(TAG, "Starting advertising")

        val bluetoothOn = bluetoothAdapter?.isEnabled == true
        synchronized(startLock) {
            if (isStartingAdvertising) {
                val running = startingToken
                if (running != null && !advertisingGeneration.isCurrent(running)) {
                    Log.i(TAG, "A stopped start is still ending, starting again after it")
                    startPending = true
                    if (bluetoothOn) advertisingWanted = true
                } else {
                    Log.w(TAG, "Already starting advertising, ignoring duplicate call")
                }
                return
            }
            isStartingAdvertising = true
            startPending = false
        }

        val server = gattServer
        val adv = advertiser

        if (server == null || adv == null) {
            Log.e(TAG, "Components not initialized")
            changeState { ServiceState.Error("Components not initialized") }
            finishStart()
            return
        }

        // Validate Bluetooth state before proceeding
        if (!bluetoothOn) {
            Log.e(TAG, "Bluetooth not enabled, cannot start advertising")
            changeState { BLUETOOTH_NOT_ENABLED }
            finishStart()
            return
        }

        // Acquire wake lock to keep BLE active while advertising
        acquireWakeLock()

        // A stopAdvertising() while this start waits on the stack wins: the
        // start then publishes nothing (no FIDO service, no advertising).
        val token = synchronized(startLock) {
            advertisingGeneration.begin()?.also {
                startingToken = it
                advertisingWanted = true
            }
        } ?: run {
            finishStart()
            return
        }
        val stale = { !advertisingGeneration.isCurrent(token) }

        // Start GATT server on background thread (start() blocks waiting for service to be added)
        serviceScope.launch(Dispatchers.IO) {
            try {
                // The enterprise policy may forbid BLE: refuse before any
                // server opens. A policy change after this check stops BLE
                // through observeBleTransport, which makes this start stale.
                if (!bleAllowedByPolicy()) {
                    refuseBleAdvertising()
                    synchronized(startLock) { if (!stale()) advertisingWanted = false }
                    releaseWakeLock()
                    return@launch
                }

                // Start GATT server
                if (!server.isRunning()) {
                    var started = server.start()
                    if (!started && !stale()) {
                        // Retry once after a short delay for transient Bluetooth failures
                        Log.w(TAG, "GATT server start failed, retrying after 500ms...")
                        kotlinx.coroutines.delay(500)
                        started = server.start()
                    }
                    // Stopped meanwhile: the stop has set the state already.
                    if (!started && stale()) return@launch
                    if (!started) {
                        Log.e(TAG, "Failed to start GATT server")
                        advertisingGeneration.publish(token) {
                            changeState { ServiceState.Error("Failed to start GATT server") }
                            releaseWakeLock()
                        }
                        return@launch
                    }
                }

                // Stopped before or while the server started: a stop that ran
                // before it began found nothing to close, so close it here.
                if (stale()) {
                    server.stop()
                    return@launch
                }

                // The FIDO service is best effort: the xkey service runs without it.
                val fido = fidoGattServer
                if (fido != null && !fido.isRunning() && !fido.start()) Log.w(TAG, "FIDO GATT service did not start")
                if (stale()) {
                    server.stop()
                    fido?.stop()
                    return@launch
                }

                // Start advertising (must be on main thread for BLE APIs), only
                // while no stop has run: a stop after this takes it down.
                launch(Dispatchers.Main) {
                    advertisingGeneration.publish(token) { beginAdvertising(adv) }
                }
            } finally {
                finishStart()
            }
        }
    }

    /** Ends the start in progress and carries out the one that waited for it. */
    private fun finishStart() {
        val again = synchronized(startLock) {
            isStartingAdvertising = false
            startingToken = null
            startPending
        }
        if (!again) return
        serviceScope.launch(Dispatchers.Main) {
            // A stop, or a start that came first, has taken the request back.
            val stillWanted = synchronized(startLock) { startPending.also { startPending = false } }
            if (stillWanted) startAdvertising()
        }
    }

    /**
     * Asks [adv] to advertise and publishes how that went. The GATT server
     * keeps running when it fails, so a connected desktop is not disturbed.
     */
    private fun beginAdvertising(adv: Advertiser) {
        val started = adv.startAdvertising()
        if (started) {
            publishUnlessConnected(ServiceState.Advertising)
            // Read after publishing: a failure the stack reported before that
            // is seen here, a later one by handleAdvertisingStateChange. The
            // error of an earlier start also counts until the stack answers.
            (adv.advertisingState.value as? AdvertisingState.Error)?.let { failAdvertising(it.message) }
        } else {
            Log.e(TAG, "Failed to start advertising")
            val reason = (adv.advertisingState.value as? AdvertisingState.Error)?.message
            publishUnlessConnected(ServiceState.Error(reason ?: "Failed to start advertising"))
        }
        updateNotification()
    }

    /** Publishes [next] unless a desktop is connected or connecting. */
    private fun publishUnlessConnected(next: ServiceState) {
        changeState { now -> next.takeUnless { now is ServiceState.Connected || now is ServiceState.Connecting } }
    }

    /** Turns Advertising into an error; every other state stays as it is. */
    private fun failAdvertising(message: String) {
        val failed = changeState { now -> ServiceState.Error(message).takeIf { now is ServiceState.Advertising } }
        if (failed) updateNotification()
    }

    /**
     * Stops BLE advertising and releases the wake lock.
     */
    fun stopAdvertising() {
        Log.d(TAG, "Stopping advertising")
        tearDownAdvertising(keepWanted = false)
    }

    /**
     * Ends the advertising, both GATT servers and any start in progress or
     * waiting. Only with [keepWanted] does Bluetooth coming on start again.
     */
    private fun tearDownAdvertising(keepWanted: Boolean) {
        // First, so a start still waiting on the stack publishes nothing.
        synchronized(startLock) {
            startPending = false
            if (!keepWanted) advertisingWanted = false
            advertisingGeneration.advance()
        }
        advertiser?.stopAdvertising()
        gattServer?.stop()
        fidoGattServer?.stop()
        releaseWakeLock()

        changeState { ServiceState.Ready }
        updateNotification()
    }

    /**
     * Test hook: pins the pairing confirmation's host to [activity], or to
     * none when null. The app never calls it; the prompt host is
     * [PromptActivityTracker], which follows whichever screen is in front.
     */
    @VisibleForTesting
    fun setActivity(activity: FragmentActivity?) {
        promptHost = PromptHost { activity }
    }

    /**
     * Handles connection state changes.
     */
    private fun handleConnectionStateChange(state: ConnectionState) {
        Log.d(TAG, "Connection state changed: $state")
        refreshDesktopSession()

        when (state) {
            is ConnectionState.Connected -> {
                changeState { ServiceState.Connected(state.deviceName, state.deviceAddress) }
                updateNotification()
                AuditLogger.logConnectionEstablished(
                    deviceId = state.deviceAddress,
                    deviceName = state.deviceName,
                    connectionType = "BLE"
                )
            }
            is ConnectionState.Connecting -> {
                changeState { ServiceState.Connecting }
                updateNotification()
            }
            is ConnectionState.Disconnected -> {
                // Log disconnection before clearing session
                val previousState = _serviceState.value
                if (previousState is ServiceState.Connected) {
                    AuditLogger.logConnectionClosed(
                        deviceId = previousState.deviceAddress,
                        deviceName = previousState.deviceName,
                        reason = "disconnected"
                    )
                }

                // Clear session on disconnect
                sessionAuthManager?.clearSession()

                if (advertiser?.isAdvertising() == true) {
                    changeState { ServiceState.Advertising }
                } else if (previousState !is ServiceState.Error) {
                    // An error stays: the first value of a server that never
                    // had a connection is Disconnected too.
                    changeState { now -> ServiceState.Ready.takeIf { now == previousState } }
                }
                updateNotification()
            }
        }
    }

    /**
     * Handles advertising state changes.
     */
    private fun handleAdvertisingStateChange(state: AdvertisingState) {
        Log.d(TAG, "Advertising state changed: $state")

        when (state) {
            is AdvertisingState.Advertising -> {
                val recovered = _serviceState.value is ServiceState.Error
                publishUnlessConnected(ServiceState.Advertising)
                if (recovered) updateNotification()
            }
            is AdvertisingState.Stopped -> {
                changeState { now -> ServiceState.Ready.takeIf { now is ServiceState.Advertising } }
            }
            is AdvertisingState.Error -> {
                Log.e(TAG, "Advertising error: ${state.error} - ${state.message}")
                failAdvertising(state.message)
            }
        }
    }

    /**
     * Starts the foreground service with notification.
     */
    private fun startForegroundService() {
        val notification = createNotification()
        startForeground(
            NOTIFICATION_ID,
            notification,
            ServiceInfo.FOREGROUND_SERVICE_TYPE_CONNECTED_DEVICE
        )
        AuditLogger.logServiceStarted()
    }

    /**
     * Updates the notification with current state.
     */
    private fun updateNotification() {
        val notificationManager = getSystemService(NOTIFICATION_SERVICE) as android.app.NotificationManager
        notificationManager.notify(NOTIFICATION_ID, createNotification())
    }

    /**
     * Creates the foreground service notification.
     */
    private fun createNotification(): Notification {
        val pendingIntent = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )

        val (title, text) = when (val state = _serviceState.value) {
            is ServiceState.Stopped -> "xKey" to "Service stopped"
            is ServiceState.Ready -> "xKey" to "Ready"
            is ServiceState.Advertising -> "xKey" to "Waiting for connection..."
            is ServiceState.Connecting -> "xKey" to "Connecting..."
            is ServiceState.Connected -> "xKey" to "Connected to ${state.deviceName}"
            is ServiceState.Error -> "xKey" to "Error: ${state.message}"
        }

        return NotificationCompat.Builder(this, XKeyApplication.NOTIFICATION_CHANNEL_ID)
            .setContentTitle(title)
            .setContentText(text)
            .setSmallIcon(R.drawable.ic_launcher_foreground)
            .setContentIntent(pendingIntent)
            .setOngoing(true)
            .setPriority(NotificationCompat.PRIORITY_LOW)
            .build()
    }

    /**
     * Returns whether the service is currently advertising.
     */
    fun isAdvertising(): Boolean = advertiser?.isAdvertising() == true

    /**
     * Returns whether a device is connected.
     */
    fun isConnected(): Boolean = gattServer?.isSessionEstablished() == true

    /**
     * Returns the connection state flow for observing state changes.
     */
    fun getConnectionState(): StateFlow<ConnectionState>? = gattServer?.connectionState

    /**
     * Returns the current session ID based on the connected device address.
     *
     * @return The connected device address as session ID, or null if not connected
     */
    fun getCurrentSessionId(): String? {
        return gattServer?.getConnectedDevice()?.address
    }

    /**
     * Returns the paired device repository for use by Settings UI.
     */
    fun getPairedDeviceRepository(): PairedDeviceRepository? = pairedDeviceRepository

    /**
     * Returns the public key hex of the currently connected device, if any.
     */
    fun getConnectedDevicePublicKeyHex(): String? = requestHandler?.getConnectedDevicePublicKeyHex()

    /**
     * Answers the requests a desktop sends over a session this phone opens with
     * [BleClient], through the same [RequestHandler] that serves every other
     * transport. Null until the handler exists, which [BleClient] treats as
     * "refuse".
     */
    fun phoneInitiatedRequestHandler(): PhoneInitiatedRequestHandler? {
        val handler = requestHandler ?: return null
        return object : PhoneInitiatedRequestHandler {
            override suspend fun handle(
                request: ByteArray,
                binding: SessionBindingProvider,
                peerPublicKeyHex: String?
            ): ByteArray = handler.handleRawRequest(request, binding, peerPublicKeyHex)
        }
    }

    /**
     * Called when a USB accessory is attached and native USB mode is enabled.
     *
     * Creates and starts a [UsbAccessoryServer] with the same [RequestHandler]
     * used by BLE and TCP transports.
     *
     * @param accessory The attached USB accessory.
     */
    fun onUsbAccessoryAttached(accessory: android.hardware.usb.UsbAccessory) {
        if (usbServerSlot.isActive) {
            Log.w(TAG, "USB accessory server already active, ignoring attach")
            return
        }
        val handler = requestHandler ?: run {
            Log.e(TAG, "RequestHandler not initialized, cannot handle USB accessory")
            return
        }
        // One observer of the slot's server for the service's lifetime (#134).
        usbAttachPath.observe()

        // Check if native USB is enabled before accepting the accessory
        serviceScope.launch {
            val settings = usbHsmSettingsRepository?.getSettings()
            if (settings?.nativeUsbEnabled != true) {
                Log.i(TAG, "Native USB mode is disabled, ignoring USB accessory")
                return@launch
            }

            val usbRouter = BidirectionalMessageRouter(handler)
            // The password and seal stores are served over USB only, so their
            // methods go to this session rather than the RequestHandler BLE and
            // TCP share. A vault per session: it becomes the connected
            // desktop's once the handshake proves the desktop's static key,
            // and starts locked, while its failed-unlock counter persists.
            // It is built once the files of an earlier release's vault are gone.
            (application as? XKeyApplication)?.retiredVaultRemoval?.join()
            val passwordVault = PasswordVault(
                filesDir,
                PinSettingsRepository(this@XKeyGattService),
                com.automatethethings.xkey.enterprise.EnterprisePolicyGate(
                    com.automatethethings.xkey.enterprise.enterprisePolicyFlow(applicationContext)
                )::requiresApprovedAlgorithms
            )
            val storeMethods = listOf(
                PasswordStoreMethods(
                    PasswordRepository(XKeyDatabase.getInstance(this@XKeyGattService).passwordDao()),
                    passwordVault
                ),
                SealStoreMethods(SealStore(java.io.File(filesDir, SEAL_STORE_DIR)))
            )
            // Each app lock and each seal locks this session's vault, so the
            // desktop must unlock it again; the vault is closed when the
            // server closes or is never opened.
            // The slot drops a server that closes, so the next attach builds
            // a fresh one without a service restart (#134).
            UsbVaultLockWipe.serve(passwordVault, serviceScope) {
                usbAttachPath.attach {
                    open(
                        context = this@XKeyGattService,
                        accessory = accessory,
                        requestHandler = handler,
                        router = usbRouter,
                        pairingCallback = newDevicePairingGate.guarding(this@XKeyGattService),
                        pairedDeviceRepository = pairedDeviceRepository,
                        storeMethods = storeMethods,
                        checkDesktop = desktopCheck::checkDesktop,
                    )
                }
            } ?: run {
                Log.w(TAG, "USB accessory not served: its open was refused, or a server is already active")
                return@launch
            }
            Log.i(TAG, "USB accessory server started")
            AuditLogger.logConnectionEstablished(
                deviceId = accessory.toString(),
                deviceName = "${accessory.manufacturer} ${accessory.model}",
                connectionType = "USB"
            )
        }
    }

    /**
     * Called when the USB accessory is detached.
     */
    fun onUsbAccessoryDetached() {
        usbServerSlot.clear()
        refreshDesktopSession()
        Log.i(TAG, "USB accessory server stopped")
    }

    /**
     * Starts the TCP pairing server (loopback :8444) for ADB-forwarded and
     * emulator connections. Idempotent, except that a server that failed is
     * replaced by a new one. Shares the [RequestHandler] and pairing protocol
     * with the BLE and USB transports.
     */
    private fun startTcpHsmServer() {
        tcpHsmServer?.let { held ->
            // Only an error says the server is gone: a new one reports Stopped
            // until its loop has bound the port.
            if (held.state.value !is com.automatethethings.xkey.tcp.TcpHsmState.Error) return
            Log.w(TAG, "TCP HSM server failed earlier, replacing it")
            tearDownTcpHsmServer()
        }
        if (!usbDebuggingOn()) {
            Log.i(TAG, "USB debugging is off, TCP HSM server not started")
            return
        }
        val handler = requestHandler ?: run {
            Log.e(TAG, "RequestHandler not initialized, cannot start TCP server")
            return
        }
        val tcpRouter = BidirectionalMessageRouter(handler)
        tcpMessageRouter = tcpRouter
        tcpHsmServer = TcpHsmServer(
            handler, tcpRouter, newDevicePairingGate.guarding(this), pairedDeviceRepository, desktopCheck::checkDesktop
        ).also { server ->
            server.start(this)
            // A TCP desktop connecting or dropping changes the desktop session.
            tcpStateJob = desktopSessionTracker.follow(serviceScope, server.state)
        }
        Log.i(TAG, "TCP HSM server started on loopback:${TcpHsmServer.DEFAULT_PORT}")
    }

    /**
     * Stops the TCP pairing server if running.
     */
    private fun stopTcpHsmServer() {
        tearDownTcpHsmServer()
        refreshDesktopSession()
    }

    /** Stops and drops the held TCP pairing server with its router and state job. */
    private fun tearDownTcpHsmServer() {
        tcpStateJob?.cancel()
        tcpStateJob = null
        tcpHsmServer?.stop()
        tcpHsmServer = null
        tcpMessageRouter = null
    }

    /**
     * USB debugging now, from [adbDebuggingState], or from the system setting
     * when the service was built without [initializeComponents].
     */
    private fun usbDebuggingOn(): Boolean =
        (adbDebuggingState ?: SystemAdbDebuggingState(this)).isEnabled()

    /**
     * Starts or stops the TCP pairing server under [tcpTransportMutex], the
     * one production entry to [startTcpHsmServer] and [stopTcpHsmServer].
     */
    @VisibleForTesting
    internal suspend fun applyTcpTransport(wanted: Boolean) = tcpTransportMutex.withLock {
        if (wanted) startTcpHsmServer() else stopTcpHsmServer()
    }

    /**
     * Runs the TCP pairing server only while the "TCP Pairing (ADB)" setting
     * and USB debugging are both on: USB debugging off stops a running server
     * whatever the setting says, and turning it back on restarts the server
     * when the setting is on. The setting stays the user's choice; the gate
     * writes no audit entry. When the returned job ends (cancelled with the
     * service), the server is stopped.
     */
    @VisibleForTesting
    internal fun observeTcpTransport(
        settings: Flow<UsbHsmSettingsData>,
        adbEnabled: Flow<Boolean>,
        scope: CoroutineScope = serviceScope
    ): Job = scope.launch {
        try {
            combine(settings, adbEnabled) { current, adb -> current.tcpHsmEnabled to adb }
                .distinctUntilChanged()
                .onEach { (setting, adb) ->
                    if (setting && !adb) {
                        Log.i(TAG, "TCP pairing is on but USB debugging is off: TCP HSM server stopped")
                    }
                }
                .map { (setting, adb) -> setting && adb }
                .distinctUntilChanged()
                .collect { wanted -> applyTcpTransport(wanted) }
        } finally {
            withContext(NonCancellable) { applyTcpTransport(false) }
        }
    }

    /**
     * Stops BLE advertising and the GATT servers each time the enterprise
     * policy turns BLE off (`phone_allow_ble` false, or a policy that cannot
     * be read). Turning it back on starts nothing: the next
     * [startAdvertising] does. [mainContext] is where the stop runs, since
     * the BLE APIs want the main thread.
     */
    @VisibleForTesting
    internal fun observeBleTransport(
        allowed: Flow<Boolean>,
        scope: CoroutineScope = serviceScope,
        mainContext: CoroutineContext = Dispatchers.Main
    ): Job = scope.launch {
        allowed.distinctUntilChanged().collect { bleAllowed ->
            if (!bleAllowed) {
                Log.i(TAG, "Enterprise policy forbids BLE: advertising stopped")
                withContext(mainContext) { stopAdvertising() }
            }
        }
    }

    /**
     * Follows the phone's Bluetooth. Turning it off ends the GATT servers and
     * the advertising in the stack, so it runs the teardown of a stop; turning
     * it on starts them again if they were wanted before. [mainContext] is
     * where both run, as in [observeBleTransport].
     */
    @VisibleForTesting
    internal fun observeBluetoothAdapter(
        enabled: Flow<Boolean>,
        scope: CoroutineScope = serviceScope,
        mainContext: CoroutineContext = Dispatchers.Main
    ): Job = scope.launch {
        var before: Boolean? = null
        enabled.distinctUntilChanged().collect { on ->
            val was = before
            before = on
            withContext(mainContext) {
                if (on) onBluetoothOn(turnedOn = was == false) else onBluetoothOff(turnedOff = was == true)
            }
        }
    }

    /**
     * Runs the teardown of a stop and keeps what was wanted. An adapter found
     * off at the start, with nothing wanted, has nothing to end.
     */
    private fun onBluetoothOff(turnedOff: Boolean) {
        if (!turnedOff && !synchronized(startLock) { advertisingWanted }) return
        Log.i(TAG, "Bluetooth turned off")
        tearDownAdvertising(keepWanted = true)
    }

    /** Ends the service's own "Bluetooth not enabled" and starts again what an off ended. */
    private fun onBluetoothOn(turnedOn: Boolean) {
        val ended = changeState { now -> ServiceState.Ready.takeIf { now == BLUETOOTH_NOT_ENABLED } }
        if (ended) updateNotification()
        if (turnedOn && synchronized(startLock) { advertisingWanted }) {
            Log.i(TAG, "Bluetooth turned on again, resuming advertising")
            startAdvertising()
        }
    }

    /**
     * Whether the enterprise policy lets BLE run now. With no settings
     * repository (before the components exist or after they are cleaned up)
     * the policy cannot be read, so this answers false: a missing repository
     * refuses BLE (fail closed), never lets it run past a policy lock.
     */
    private suspend fun bleAllowedByPolicy(): Boolean =
        usbHsmSettingsRepository?.bleAllowed?.first() ?: false

    /** Records one refused start of BLE advertising. */
    private fun refuseBleAdvertising() {
        Log.w(TAG, "Enterprise policy forbids BLE: advertising refused")
        AuditLogger.logPolicyDenied(
            reason = "enterprise policy sets phone_allow_ble to false or cannot be read",
            operation = AUDIT_BLE_ADVERTISING
        )
    }

    /**
     * The desktop with an established session (BLE, then TCP, then USB), with
     * the static key its Noise handshake authenticated, or null if none. Each
     * server answers only for a session it reports established: a USB server
     * that is handshaking, failed to open or has ended is no desktop.
     *
     * The single source for outbound `remote.*` clients: each is built from
     * the returned desktop, whose sender is bound to the connection that
     * authenticated its key, so a desktop that disconnects and is replaced
     * mid-operation receives nothing meant for the other.
     */
    fun connectedDesktop(): com.automatethethings.xkey.remote.ConnectedDesktop? =
        gattServer?.connectedDesktop(bleMessageRouter)
            ?: tcpHsmServer?.connectedDesktop(tcpMessageRouter)
            ?: usbConnectedDesktop()

    /**
     * The USB desktop from one slot snapshot: the server and router of a
     * single attach generation, so the bound sender and the router are that
     * connection's own.
     */
    private fun usbConnectedDesktop(): com.automatethethings.xkey.remote.ConnectedDesktop? =
        usbServerSlot.current()?.let { (server, router) -> server.connectedDesktop(router) }

    /**
     * Every transport with an established desktop session, in the priority
     * order of [connectedDesktop], each with the [ConnectedDesktop] its own
     * session authenticated, so every client [desktopSessions] builds sends
     * through that connection's bound sender. A transport still handshaking
     * has no bound sender, and no client goes out on it.
     */
    private fun desktopTransports(): List<DesktopTransport> = buildList {
        gattServer?.connectedDesktop(bleMessageRouter)?.let { desktop ->
            add(DesktopTransport(desktop, true, gattServer?.confirmedPeerKeyHex()))
        }
        tcpHsmServer?.let { server ->
            server.connectedDesktop(tcpMessageRouter)?.let { add(DesktopTransport(it, true, server.confirmedPeerKeyHex())) }
        }
        // One slot snapshot: the server and router of a single attach
        // generation, so the confirmed peer is that connection's own.
        usbServerSlot.current()?.let { (server, router) ->
            server.connectedDesktop(router)?.let { add(DesktopTransport(it, true, server.confirmedPeerKeyHex())) }
        }
    }

    /** The key clients per router, and which desktop each reaches; every `remote.*` key call goes through it. */
    private val desktopSessions = DesktopSessions(::desktopTransports)

    /**
     * The `remote.*` key client for the active desktop session, or null when
     * no desktop is connected. One client is kept per router, so every key
     * call on a router numbers its requests from one counter.
     */
    fun remoteKeyClient(): RemoteKeyClient? = desktopSessions.client()

    /**
     * The confirmed desktop and the key client of its own transport, read in
     * one snapshot, or null while the active session is not up and
     * confirmed. Use this, never [getConnectedDevicePublicKeyHex] beside
     * [remoteKeyClient]: with two transports up those can name two desktops.
     */
    fun desktopSession(): DesktopPeerSession? = desktopSessions.session()

    /**
     * The confirmed peer public key hex of the desktop session that is up, or
     * null while the active session is not up or its peer is not yet confirmed.
     */
    fun desktopSessionPeer(): String? = desktopSession()?.peerPublicKeyHex

    /**
     * The desktop session a key share would go out on, with the peer
     * confirmed on it, or null when no desktop is connected. Transports are
     * taken in [connectedDesktop]'s order. The peer is the one confirmed on
     * that transport's own connection, never the handler-wide peer key.
     * [ShareSession.isCurrent] re-reads this snapshot.
     */
    fun shareSession(): ShareSession? =
        ShareSession.of(liveShareTransports()) { snapshot ->
            snapshot.sameAs(shareSession())
        }

    /** The established desktops as share transports, each on its own connection's bound sender. */
    private fun liveShareTransports(): List<ShareSession.Transport> =
        listOfNotNull(
            gattServer?.connectedDesktop(bleMessageRouter),
            tcpHsmServer?.connectedDesktop(tcpMessageRouter),
            usbConnectedDesktop(),
        ).map { ShareSession.Transport(it.sender, it.router) }

    /** Collects the TCP server's state into [desktopSession] while it runs. */
    private var tcpStateJob: Job? = null

    /**
     * The USB attach path: opens through [usbServerSlot] and keeps one
     * observer of its server's state on [desktopSession] until [serviceScope]
     * ends.
     */
    private val usbAttachPath by lazy {
        UsbAttachPath(usbServerSlot, desktopSessionTracker, serviceScope)
    }

    /**
     * Recomputes [desktopSession] from the active transport. Called on every
     * BLE connection change, TCP state change, USB session state change and
     * USB attach/detach.
     */
    private fun refreshDesktopSession() = desktopSessionTracker.refresh()

    /**
     * Runs a phone-initiated bidirectional sync (trust store, OATH, passwords)
     * with the connected desktop over the active transport.
     *
     * @throws IllegalStateException if no desktop is currently connected.
     */
    suspend fun syncNow(): com.automatethethings.xkey.remote.RemoteSyncClient.SyncResult {
        val desktop = connectedDesktop()
            ?: throw IllegalStateException("No desktop connected; pair and connect before syncing")
        val client = com.automatethethings.xkey.remote.RemoteSyncClient(applicationContext, desktop)
        Log.i(TAG, "Starting phone-initiated sync")
        return client.syncAll()
    }

    /**
     * Asks the connected desktop for its own sync status
     * (`remote.syncStatus`) over the active transport.
     *
     * @throws IllegalStateException if no desktop is currently connected.
     * @throws com.automatethethings.xkey.protocol.ProtocolException on an
     *   error reply or a timeout.
     */
    suspend fun desktopSyncStatus(): com.automatethethings.xkey.remote.RemoteSyncClient.DesktopSyncStatus {
        val desktop = connectedDesktop()
            ?: throw IllegalStateException("No desktop connected; pair and connect first")
        return com.automatethethings.xkey.remote.RemoteSyncClient(applicationContext, desktop).syncStatus()
    }

    /**
     * Asks the connected desktop for an encrypted backup of the stores in
     * [include] under [password] (`remote.createBackup`) over the active
     * transport, and keeps the returned envelope in [BackupStore] under the
     * desktop's backup id. The result carries the id the envelope was stored
     * under: a generated one when the desktop sent none.
     *
     * [password] is zeroed before this returns, whatever the outcome.
     *
     * @throws IllegalStateException if no desktop is currently connected.
     * @throws com.automatethethings.xkey.remote.RemoteBackupException if the
     *   desktop refuses or fails the backup.
     * @throws java.io.IOException if the send fails or the envelope cannot be
     *   stored.
     */
    suspend fun createDesktopBackup(
        password: CharArray,
        include: RemoteBackupClient.Include
    ): RemoteBackupClient.CreateResult {
        var peer: String? = null
        var id = ""
        var size = 0
        var audited = false
        fun audit(error: String?) {
            audited = true
            if (!AuditLogger.isInitialized()) return
            AuditLogger.logBackupCreated(
                id, size, peer, null, startedOnPhone = true, success = error == null, errorMessage = error
            )
        }
        try {
            val desktop = connectedDesktop()
                ?: throw IllegalStateException("No desktop connected; pair and connect before a backup")
            peer = desktop.peerKeyHex
            Log.i(TAG, "Starting phone-initiated backup")
            val policy = com.automatethethings.xkey.enterprise.enterprisePolicyFlow(applicationContext)
            val result = RemoteBackupClient(desktop, enterprisePolicy = policy)
                .createBackup(password, include, "phone-${System.currentTimeMillis()}")
            // A reply with no backup_id is stored under a generated id: hand
            // back that id, the one a restore can find.
            // The store checks the policy again: one that forbids backups
            // since createBackup's check refuses here and writes that row
            // (createBackup wrote none, it passed).
            // The entry is written inside the block: a cancel that arrives
            // once the envelope is stored makes withContext throw.
            val storedId = withContext(Dispatchers.IO) {
                BackupStore(applicationContext, policy).store(result.backupId, result.backupData).also {
                    id = it
                    size = result.backupData.size
                    audit(null)
                }
            }
            if (storedId == result.backupId) return result
            return RemoteBackupClient.CreateResult(result.backupData, storedId, result.itemCount)
        } catch (e: com.automatethethings.xkey.enterprise.PolicyLockedException) {
            throw e // the check that refused has written its entry
        } catch (e: Throwable) {
            if (!audited) audit(auditError(e))
            throw e
        } finally {
            password.fill('\u0000')
        }
    }

    /**
     * Id of the most recently stored backup envelope, or null if none.
     *
     * @throws java.io.IOException if the stored backups cannot be read, or a
     *   legacy record cannot be migrated (for example, the disk is full).
     */
    suspend fun latestStoredBackupId(): String? =
        withContext(Dispatchers.IO) { BackupStore(applicationContext).latestId() }

    /**
     * Asks the connected desktop which backups it holds
     * (`remote.listBackups`) over the active transport.
     *
     * @throws IllegalStateException if no desktop is currently connected.
     * @throws com.automatethethings.xkey.remote.RemoteBackupException on an
     *   error reply, a timeout or an unreadable reply.
     */
    suspend fun listDesktopBackups(): List<RemoteBackupClient.BackupInfo> {
        val desktop = connectedDesktop()
            ?: throw IllegalStateException("No desktop connected; pair and connect first")
        return RemoteBackupClient(desktop).listBackups()
    }

    /**
     * Asks the connected desktop to restore the stored backup [backupId] under
     * [password] (`remote.restoreBackup`) over the active transport.
     *
     * [password] is zeroed before this returns, whatever the outcome.
     *
     * @throws IllegalStateException if no desktop is connected or no backup
     *   is stored under [backupId].
     * @throws com.automatethethings.xkey.remote.RemoteBackupException if the
     *   desktop refuses or fails the restore.
     * @throws java.io.IOException if the stored backup cannot be read or the
     *   send fails.
     */
    suspend fun restoreDesktopBackup(backupId: String, password: CharArray): RemoteBackupClient.RestoreResult {
        var peer: String? = null
        var size = 0
        fun audit(error: String?) {
            if (!AuditLogger.isInitialized()) return
            AuditLogger.logBackupRestored(
                backupId, size, peer, null, startedOnPhone = true, success = error == null, errorMessage = error
            )
        }
        try {
            val desktop = connectedDesktop()
                ?: throw IllegalStateException("No desktop connected; pair and connect before a restore")
            peer = desktop.peerKeyHex
            val envelope = withContext(Dispatchers.IO) { BackupStore(applicationContext).load(backupId) }
                ?: throw IllegalStateException("No stored backup $backupId")
            size = envelope.size
            Log.i(TAG, "Starting phone-initiated restore")
            val result = RemoteBackupClient(desktop).restoreBackup(envelope, password)
            audit(if (result.success) null else "the desktop did not complete the restore")
            return result
        } catch (e: Throwable) {
            audit(auditError(e))
            throw e
        } finally {
            password.fill('\u0000')
        }
    }

    /** What the audit log says about [e]: never its message, which can be the desktop's text. */
    private fun auditError(e: Throwable): String =
        if (e is CancellationException) "cancelled" else e.javaClass.simpleName

    /**
     * Checks the connected desktop [publicKeyHex] over its own session, as
     * [AttestationHelper.checkDesktop] describes. When a check of that desktop
     * already runs, for an operation on any transport or because the desktop
     * connected ([observeDesktopConnections]), this waits for it
     * instead ([RequestHandler.checkDesktopNow]). A desktop that is not
     * connected is a [AttestationHelper.AttestationResult.Failure];
     * cancellation is passed on.
     */
    suspend fun requestDeviceAttestation(publicKeyHex: String): AttestationHelper.AttestationResult {
        val handler = requestHandler
        val connectedKey = handler?.getConnectedDevicePublicKeyHex()
        if (handler == null || connectedKey != publicKeyHex) {
            Log.w(TAG, "Cannot attest device $publicKeyHex - not connected (connected: $connectedKey)")
            return AttestationHelper.AttestationResult.Failure("The desktop is not connected")
        }

        return try {
            // The confirmed peer and its own transport's client, read together;
            // that router's one client, since a second would reuse its request ids.
            val session = desktopSessions.session()?.takeIf { it.peerPublicKeyHex == publicKeyHex } ?: run {
                Log.e(TAG, "No single confirmed session with $publicKeyHex for device attestation")
                return AttestationHelper.AttestationResult.Failure("No confirmed session with the desktop")
            }
            check(session.peerPublicKeyHex == publicKeyHex)
            val check = suspend { checkDesktopOn(session) }
            // With no record to share a check under, the check says itself what is wrong.
            val device = (pairedDeviceRepository?.lookupDevice(publicKeyHex) as? DeviceLookup.Paired)?.device
            if (device == null) check() else handler.checkDesktopNow(device, check)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            // A client can wrap a cancelled wait in its own exception.
            currentCoroutineContext().ensureActive()
            Log.e(TAG, "Device attestation failed", e)
            AttestationHelper.AttestationResult.Failure(e.message ?: "Unknown error")
        }
    }

    /** Asks [session]'s own desktop for a quote, on that session, and records what comes of it. */
    private suspend fun checkDesktopOn(session: DesktopPeerSession): AttestationHelper.AttestationResult =
        desktopCheck.checkDesktop(session.peerPublicKeyHex, EnrollmentRequester { method, params ->
            try {
                session.client.requestResult(method, params)
            } catch (_: MalformedResultException) {
                // An answer with nothing in it: the check says what is missing.
                JSONObject()
            }
        })

    /**
     * Follows [desktopSession] and checks a paired desktop once when its
     * session becomes the active one and its recorded check is too old, as
     * [DesktopConnectionCheck] describes. An operation or a
     * [requestDeviceAttestation] that comes meanwhile waits for that check.
     */
    @VisibleForTesting
    internal fun observeDesktopConnections(scope: CoroutineScope = serviceScope): Job = scope.launch {
        DesktopConnectionCheck(
            published = desktopSession,
            currentSession = { desktopSessions.session() },
            lookup = { peer -> pairedDeviceRepository?.lookupDevice(peer) ?: DeviceLookup.NotPaired },
            checkNow = { device, check ->
                requestHandler?.checkDesktopNow(device, check)
                    ?: AttestationHelper.AttestationResult.Failure("The service has stopped")
            },
            ask = { session -> checkDesktopOn(session) }
        ).run()
    }

    /**
     * Shows a Material dialog for pairing confirmation.
     *
     * If no activity is resumed, or it goes away before the dialog is shown,
     * nobody is asked and it throws
     * [PairingPromptUnavailableException], which its callers refuse
     * (security: no unattended pairing).
     */
    override suspend fun onPairingConfirmationRequired(
        deviceName: String,
        publicKeyFingerprint: String
    ): Boolean = showPairingDialog(
        getString(R.string.pairing_dialog_message, deviceName, publicKeyFingerprint)
    )

    /**
     * Shows the pairing dialog with the SAS, so the user can check it against
     * the code `xkey device pair` printed on the desktop before allowing.
     */
    override suspend fun onPairingConfirmationRequired(
        deviceName: String,
        publicKeyFingerprint: String,
        shortAuthString: String
    ): Boolean = showPairingDialog(
        getString(R.string.pairing_dialog_message_sas, deviceName, publicKeyFingerprint, shortAuthString)
    )

    private suspend fun showPairingDialog(message: String): Boolean {
        val activity = promptHost.current() ?: run {
            Log.w(TAG, "No activity available for pairing dialog, rejecting")
            throw PairingPromptUnavailableException()
        }

        // Bound to the host: a host destroyed under the dialog is a refusal.
        var shown = false
        val allowed = awaitHostedAnswer(activity) { dialog, answer ->
            // Built and shown in one run of the main thread, and only on a
            // host that is still there.
            shown = true
            dialog
                .setTitle(getString(R.string.pairing_dialog_title))
                .setMessage(message)
                .setPositiveButton(getString(R.string.pairing_dialog_allow)) { _, _ -> answer(true) }
                .setNegativeButton(getString(R.string.pairing_dialog_deny)) { _, _ -> answer(false) }
                .setCancelable(false)
        }
        if (!shown) {
            Log.w(TAG, "The activity went away before the pairing dialog was shown, rejecting")
            throw PairingPromptUnavailableException()
        }
        return allowed
    }
}

/**
 * Locks a USB session's [PasswordVault] on each app lock, through
 * [LockWipeRegistry], and on each app seal, through [AppSeal]: a seal of an
 * app that is locked already is no app lock. Every session registers under
 * its own name, from its attach until its server closes; the vault is then
 * closed for good, so its data key does not outlive the session.
 *
 * The data key is wiped before the lock or the seal returns. The rest of
 * [PasswordVault.lock] runs on the given scope, because it waits for a call
 * under way and wipes what that call opened; until it lands, the session's
 * store methods are already refused for the app lock.
 */
internal object UsbVaultLockWipe {

    private const val TAG = "UsbVaultLockWipe"
    private val sessions = AtomicLong()

    /** A session's registration: its [name] with [LockWipeRegistry], and its listener for the app seal. */
    class Session internal constructor(
        val name: String,
        private val vault: PasswordVault,
        private val scope: CoroutineScope
    ) {
        private val onSeal = AppSeal.Listener { sealed, _ -> if (sealed) wipe() }

        internal fun start() {
            LockWipeRegistry.register(name) { wipe() }
            AppSeal.addListener(onSeal)
        }

        /** Drops both registrations and closes the vault for good. */
        fun end() {
            LockWipeRegistry.unregister(name)
            AppSeal.removeListener(onSeal)
            vault.close()
        }

        // Undispatched: the data key is wiped before the first wait.
        private fun wipe() {
            scope.launch(start = CoroutineStart.UNDISPATCHED) {
                try {
                    vault.lock()
                } catch (e: PasswordVaultException) {
                    // Locked regardless: no factor enrolled, or factors unreadable.
                    Log.d(TAG, "Session vault locked: ${e.javaClass.simpleName}")
                }
            }
        }
    }

    /** Registers the wipe of [vault] and returns its session. */
    fun register(vault: PasswordVault, scope: CoroutineScope): Session =
        Session("usb-session-vault-${sessions.incrementAndGet()}", vault, scope).apply { start() }

    /**
     * Registers the wipe of [vault], opens its session's server with [attach]
     * and returns that server without waiting for its end. The session ends,
     * and [vault] is closed, when the server closes or [scope] is cancelled,
     * and at once when [attach] throws, is cancelled or returns no server.
     */
    suspend fun serve(
        vault: PasswordVault,
        scope: CoroutineScope,
        attach: suspend () -> UsbAccessoryServer?
    ): UsbAccessoryServer? {
        val session = register(vault, scope)
        val server = try {
            attach()
        } catch (e: Throwable) {
            session.end()
            throw e
        }
        if (server == null) {
            session.end()
            return null
        }
        // Undispatched: a scope that is cancelled already must still end the session.
        scope.launch(start = CoroutineStart.UNDISPATCHED) { endOnClose(session, server) }
        return server
    }

    /**
     * Waits until [server] closes (disconnected, or failed to open), then ends
     * [session]. A cancelled wait ends it too.
     */
    private suspend fun endOnClose(session: Session, server: UsbAccessoryServer) {
        try {
            server.state.first { it is UsbAccessoryState.Disconnected || it is UsbAccessoryState.Error }
        } finally {
            session.end()
        }
    }
}

/**
 * Represents the state of the xKey service.
 */
sealed class ServiceState {
    /** Service is stopped */
    data object Stopped : ServiceState()

    /** Service is ready but not advertising */
    data object Ready : ServiceState()

    /** Service is advertising and waiting for connections */
    data object Advertising : ServiceState()

    /** A device is connecting (handshake in progress) */
    data object Connecting : ServiceState()

    /** A device is connected */
    data class Connected(
        val deviceName: String,
        val deviceAddress: String
    ) : ServiceState()

    /** An error occurred */
    data class Error(val message: String) : ServiceState()
}

/**
 * The shared `remote.*` client for whichever desktop transport is ready, and
 * its publication as [session]: a client while a desktop session is ready,
 * null once it is lost. [source] gives the ready desktop's client, or null.
 *
 * The service's source is its [DesktopSessions], so the published client is
 * the one bound to the connection its peer was confirmed on. [ofDesktop]
 * builds a tracker from the ready [ConnectedDesktop][com.automatethethings.xkey.remote.ConnectedDesktop]
 * instead: callers on one desktop session share a single client, so their
 * request ids never collide, and its sender stays bound to the connection
 * that authenticated the key; when the desktop is lost the client is
 * dropped, so the next session gets a fresh one.
 */
class DesktopSessionTracker(
    private val source: () -> RemoteKeyClient?
) {
    private val _session = MutableStateFlow<RemoteKeyClient?>(null)

    /** The ready desktop's client, or null when no desktop session is ready. */
    val session: StateFlow<RemoteKeyClient?> = _session.asStateFlow()

    /** The client for the ready desktop, or null if none. */
    @Synchronized
    fun client(): RemoteKeyClient? = source()

    /** Recomputes [session] from the ready transport. */
    @Synchronized
    fun refresh() {
        val client = client()
        if (_session.value !== client) {
            Log.d(TRACKER_TAG, "Desktop session ${if (client == null) "lost" else "ready"}")
            _session.value = client
        }
    }

    /** Refreshes [session] on every value of [states] until the job is cancelled. */
    fun follow(scope: CoroutineScope, states: Flow<*>): Job =
        scope.launch { states.collect { refresh() } }

    companion object {
        private const val TRACKER_TAG = "DesktopSessionTracker"

        /**
         * A tracker whose client is built from [connectedDesktop]'s ready
         * desktop: one client per router and authenticated key, dropped when
         * no desktop is ready.
         */
        fun ofDesktop(
            connectedDesktop: () -> com.automatethethings.xkey.remote.ConnectedDesktop?
        ): DesktopSessionTracker {
            var cache: Triple<BidirectionalMessageRouter, String, RemoteKeyClient>? = null
            return DesktopSessionTracker {
                val desktop = connectedDesktop() ?: run {
                    cache = null
                    return@DesktopSessionTracker null
                }
                cache?.takeIf { (router, peer, _) -> router === desktop.router && peer == desktop.peerKeyHex }?.third
                    ?: RemoteKeyClient(desktop).also { cache = Triple(desktop.router, desktop.peerKeyHex, it) }
            }
        }
    }
}

