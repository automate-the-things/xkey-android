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
package com.automatethethings.xkey.ui

import android.content.Intent
import android.graphics.drawable.GradientDrawable
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import android.util.Log
import android.view.MenuItem
import android.text.SpannableStringBuilder
import android.text.Spanned
import android.text.style.ForegroundColorSpan
import android.text.style.RelativeSizeSpan
import android.view.View
import android.view.ViewGroup
import android.widget.AdapterView
import android.widget.ArrayAdapter
import android.widget.Button
import android.widget.CheckBox
import android.widget.EditText
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.RadioButton
import android.widget.RadioGroup
import android.widget.Spinner
import com.automatethethings.xkey.settings.CertificateAuthoritySource
import android.widget.TextView
import android.widget.Toast
import androidx.activity.result.contract.ActivityResultContracts
import androidx.annotation.VisibleForTesting
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.repeatOnLifecycle
import android.graphics.Typeface
import com.automatethethings.xkey.R
import com.automatethethings.xkey.ca.AndroidCA
import com.automatethethings.xkey.ca.AppAuthority
import com.automatethethings.xkey.ca.CAInitResult
import com.automatethethings.xkey.ca.CASubject
import com.automatethethings.xkey.ca.CertificateProfile
import com.automatethethings.xkey.storage.XKeyDatabase
import com.automatethethings.xkey.storage.entity.KeyEntity
import com.automatethethings.xkey.bootstrap.BootstrapClient
import com.automatethethings.xkey.bootstrap.BootstrapFailedException
import com.automatethethings.xkey.bootstrap.NoMethodsConfiguredException
import com.automatethethings.xkey.credential.CredentialProviderSettingsRepository
import com.automatethethings.xkey.crypto.KeystoreManager
import com.automatethethings.xkey.databinding.ActivitySettingsBinding
import com.automatethethings.xkey.enterprise.EffectivePolicy
import com.automatethethings.xkey.enterprise.PolicyLockedException
import com.automatethethings.xkey.lock.AppLockMachine
import com.automatethethings.xkey.settings.AppLockSettingsData
import com.automatethethings.xkey.settings.AppLockSettingsRepository
import com.automatethethings.xkey.settings.AttestationBiometricPolicy
import com.automatethethings.xkey.settings.AuthTimeWindow
import com.automatethethings.xkey.settings.BiometricAuthMode
import com.automatethethings.xkey.settings.BiometricSettingsData
import com.automatethethings.xkey.settings.BiometricSettingsRepository
import com.automatethethings.xkey.settings.BootstrapSettingsData
import com.automatethethings.xkey.settings.BootstrapSettingsRepository
import com.automatethethings.xkey.settings.BootstrapTimeout
import com.automatethethings.xkey.settings.NameLookupChoice
import com.automatethethings.xkey.settings.TrustedComputingSettingsData
import com.automatethethings.xkey.settings.TrustedComputingSettingsRepository
import com.automatethethings.xkey.settings.UserVerificationPolicy
import com.automatethethings.xkey.settings.forcesAttestation
import com.automatethethings.xkey.truststore.TrustStoreRepository
import com.automatethethings.xkey.media.CaptureType
import com.automatethethings.xkey.media.MediaAccess
import com.automatethethings.xkey.media.MediaSigningService
import com.automatethethings.xkey.settings.MediaSigningSettingsData
import com.automatethethings.xkey.settings.MediaSigningSettingsRepository
import com.automatethethings.xkey.settings.PinSettingsRepository
import com.automatethethings.xkey.settings.SessionLength
import com.automatethethings.xkey.usb.UsbHsmSettingsData
import com.automatethethings.xkey.usb.UsbHsmSettingsRepository
import com.google.android.material.card.MaterialCardView
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import com.google.android.material.materialswitch.MaterialSwitch
import com.google.android.material.progressindicator.CircularProgressIndicator
import com.google.android.material.snackbar.Snackbar
import java.io.IOException
import java.security.cert.X509Certificate
import java.text.DateFormat
import java.util.Date
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext

/** What the line under the Auto-Sign Media switch tells the user. */
internal sealed interface MediaSigningStatus {
    /** A type that is on cannot be read, or only in part. */
    data object AccessMissing : MediaSigningStatus

    /** Captures added since [sinceMillis] may be unsigned. */
    data class Paused(val sinceMillis: Long) : MediaSigningStatus

    /** The app cannot say when signing is paused. */
    data object NotificationsOff : MediaSigningStatus
}

/** The first thing that keeps auto-signing from working fully, or null: also when it is switched off. */
internal fun mediaSigningStatus(
    settings: MediaSigningSettingsData,
    pausedSince: Long?,
    notificationsOn: Boolean,
    access: (CaptureType) -> MediaAccess.Level
): MediaSigningStatus? = when {
    !settings.autoSignEnabled -> null
    CaptureType.entries.any { it.isOn(settings) && access(it) != MediaAccess.Level.FULL } ->
        MediaSigningStatus.AccessMissing
    pausedSince != null -> MediaSigningStatus.Paused(pausedSince)
    !notificationsOn -> MediaSigningStatus.NotificationsOff
    else -> null
}

/**
 * Activity for configuring application settings with premium UI design.
 *
 * Settings are organized into logical groups:
 * - Authentication & Passkeys: Biometric settings, authentication modes, attestation policy
 * - Certificate Authority: CA management, certificate generation, bootstrap methods
 * - Device Trust: TPM-based device identity verification
 * - Connectivity: USB HSM configuration
 *
 * All settings are persisted immediately and take effect for subsequent operations.
 */
class SettingsActivity : AppCompatActivity() {

    private val messages = HeldMessages()
    private lateinit var binding: ActivitySettingsBinding
    private lateinit var settingsRepository: BiometricSettingsRepository
    private lateinit var credentialProviderSettingsRepository: CredentialProviderSettingsRepository
    private lateinit var usbHsmSettingsRepository: UsbHsmSettingsRepository
    private lateinit var trustedComputingSettingsRepository: TrustedComputingSettingsRepository
    private lateinit var trustStoreRepository: TrustStoreRepository
    private lateinit var bootstrapSettingsRepository: BootstrapSettingsRepository
    private lateinit var pinSettingsRepository: PinSettingsRepository

    /**
     * Flag to prevent triggering save operations while the UI is populated.
     *
     * Every listener on this screen returns early while this is true, because
     * populating a control programmatically fires its listener and would write
     * back the value that was just read. The flag therefore has to cover the
     * *whole* of a population pass, and three independent passes populate this
     * screen: the one-shot repositories read in [loadOneShotSettings], every
     * emission of [BiometricSettingsRepository.settingsFlow], and every value
     * [followPolicySwitches] shows. They overlap, so the flag is driven by
     * [populateUi] rather than assigned at any of these sites.
     *
     * A dropped input must not look accepted, so the [guardedControls] are
     * disabled until the initial load ends.
     */
    private var isInitializing: Boolean = true

    /**
     * The most recent user-verification policy write launched by the biometric
     * switch, or null if none was. Main thread only. Lets a test wait for a
     * write-back to finish instead of sleeping; nothing in the app reads it.
     */
    @VisibleForTesting
    internal var uvPolicyWriteJob: Job? = null
        private set

    /** Population passes currently in flight; see [populateUi]. */
    private var populationPasses: Int = 0

    /** True once the one-shot repositories have been applied to the UI. */
    private var oneShotSettingsLoaded: Boolean = false

    /** True once a biometric settings emission has been applied to the UI. */
    private var biometricSettingsLoaded: Boolean = false

    /** True once the stored values are shown and the [guardedControls] take input. */
    private var initialLoadEnded: Boolean = false

    /** True once [followPolicySwitches] has shown values: the initial load must not put older ones back. */
    private var policySwitchesFollowed: Boolean = false

    /** Cached time window values for spinner selection mapping. */
    private val timeWindowValues: List<AuthTimeWindow> = listOf(
        AuthTimeWindow.SECONDS_30,
        AuthTimeWindow.MINUTES_1,
        AuthTimeWindow.MINUTES_2,
        AuthTimeWindow.MINUTES_5,
        AuthTimeWindow.MINUTES_10
    )

    /** Cached bootstrap timeout values for spinner selection mapping. */
    private val bootstrapTimeoutValues: List<BootstrapTimeout> = listOf(
        BootstrapTimeout.SECONDS_10,
        BootstrapTimeout.SECONDS_15,
        BootstrapTimeout.SECONDS_30,
        BootstrapTimeout.SECONDS_60
    )

    // FIDO2 & Passkeys UI elements
    private var switchBiometricAuth: MaterialSwitch? = null
    private var authModeRadioGroup: RadioGroup? = null
    private var radioPerOperation: RadioButton? = null
    private var radioTimeWindow: RadioButton? = null
    private var radioPerSession: RadioButton? = null
    private var authModeContainer: LinearLayout? = null
    private var spinnerTimeWindow: Spinner? = null
    private var timeWindowContainer: LinearLayout? = null
    private var spinnerSessionLength: Spinner? = null
    private var sessionLengthContainer: LinearLayout? = null

    /** The length in seconds behind each entry of the session length list; null is until the disconnect. */
    private var sessionLengthValues: List<Int?> = emptyList()

    /** The entry of the session length list that needs no write: the one last shown or last chosen. */
    private var shownSessionLength: Int? = null

    /** True while [showSessionLength] fills the list, which can report a selection nobody made. */
    private var fillingSessionLengths: Boolean = false

    private var attestationPolicyRadioGroup: RadioGroup? = null
    private var switchCredentialProvider: MaterialSwitch? = null
    private var buttonOpenSystemSettings: Button? = null
    private var credentialProviderContainer: LinearLayout? = null

    // Trusted Computing UI elements
    private var switchTrustedComputing: MaterialSwitch? = null
    private var trustedComputingConditionalContainer: LinearLayout? = null
    private var radioCAxkms: RadioButton? = null
    private var radioCAThisDevice: RadioButton? = null
    private var radioCANone: RadioButton? = null
    private var caUrlContainer: LinearLayout? = null
    private var editTextCAUrl: EditText? = null
    private var buttonFetchCA: Button? = null
    private var switchRequireIDevID: MaterialSwitch? = null
    private var switchFullAttestation: MaterialSwitch? = null
    private var switchTrustNewDevices: MaterialSwitch? = null

    // CA Subject fields
    private var caSubjectContainer: LinearLayout? = null
    private var editTextCAOrg: EditText? = null
    private var editTextCAOU: EditText? = null
    private var editTextCALocality: EditText? = null
    private var editTextCAProvince: EditText? = null
    private var editTextCACountry: EditText? = null
    private var editTextCACN: EditText? = null

    /** The subject the store holds: the one last loaded or stored. Null before the load. */
    private var caSubjectStored: CASubject? = null

    /** The subject last given to the store, whose write may still be under way; [caSubjectStored] once it failed. */
    private var caSubjectEntered: CASubject? = null

    // How long the certificates of a desktop's TPM keys are valid
    private var editTextTpmCertificateDays: EditText? = null
    private var tpmCertificateDaysError: TextView? = null

    /** The number of days the field stands for: the last one accepted, its write possibly still under way. */
    private var tpmCertificateDaysInForce = CertificateProfile.DEFAULT_TPM_CERTIFICATE_DAYS

    /** The number of days as the settings last reported or stored it: what a failed write leaves in force. */
    private var tpmCertificateDaysStored = CertificateProfile.DEFAULT_TPM_CERTIFICATE_DAYS

    // CA Status/Generation
    private var caGenerationContainer: LinearLayout? = null
    private var caStatusContainer: LinearLayout? = null
    private var rootCAStatusText: TextView? = null
    private var intermediateCAStatusText: TextView? = null
    private var buttonGenerateRoot: Button? = null
    private var buttonGenerateIntermediate: Button? = null
    private var platformCARadioGroup: RadioGroup? = null

    private lateinit var androidCA: AndroidCA

    // Native USB UI elements
    private var switchUsbNative: MaterialSwitch? = null
    private var switchTcpHsm: MaterialSwitch? = null

    /** The column every settings card is added to; the policy banner goes first. */
    private var settingsRoot: LinearLayout? = null
    /** Shown while the enterprise policy cannot be read. */
    private var policyUnreadableBanner: View? = null
    /** The "Set by your organisation" line under each locked control. */
    private val policyLockSummaries = mutableMapOf<View, TextView>()
    /** The controls the enterprise policy locks now; see [updateControlEnabled]. */
    private val policyLockedViews = mutableSetOf<View>()

    // Bootstrap Configuration UI elements
    private var bootstrapMethodsContainer: LinearLayout? = null
    private var switchAutoBootstrap: MaterialSwitch? = null
    private var checkboxDane: CheckBox? = null
    private var daneConfigContainer: LinearLayout? = null
    private var editTextDaneServerUrl: EditText? = null
    private var switchDaneDnssec: MaterialSwitch? = null
    private var checkboxNoise: CheckBox? = null
    private var noiseConfigContainer: LinearLayout? = null
    private var editTextNoiseServerAddress: EditText? = null
    private var editTextNoiseStaticKey: EditText? = null
    private var checkboxSpki: CheckBox? = null
    private var spkiConfigContainer: LinearLayout? = null
    private var editTextSpkiServerUrl: EditText? = null
    private var editTextSpkiPinSha256: EditText? = null
    private var checkboxDirect: CheckBox? = null
    private var directConfigContainer: LinearLayout? = null
    private var editTextDirectServerUrl: EditText? = null
    private var spinnerBootstrapTimeout: Spinner? = null
    private var spinnerNameLookup: Spinner? = null
    private var nameLookupText: TextView? = null
    private var shownNameLookup = NameLookupChoice.TLS
    private var dnsServersContainer: LinearLayout? = null
    private var editTextDnsServers: EditText? = null

    // PIN Management UI elements
    private var soPinStatusText: TextView? = null
    private var userPinStatusText: TextView? = null

    // Media Signing
    private val mediaSigningSettingsRepository by lazy { MediaSigningSettingsRepository(this) }
    private var mediaSigningViews: MediaSigningViews? = null

    /** Registered as a field, so an answer that comes after a recreation still arrives. */
    private val mediaAccessRequest = registerForActivityResult(
        ActivityResultContracts.RequestMultiplePermissions()
    ) { answers ->
        lifecycleScope.launch { onMediaAccessAnswered(interrupted = answers.isEmpty()) }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = ActivitySettingsBinding.inflate(layoutInflater)
        setContentView(binding.root)

        settingsRepository = BiometricSettingsRepository(this)
        credentialProviderSettingsRepository = CredentialProviderSettingsRepository(this)
        usbHsmSettingsRepository = UsbHsmSettingsRepository(this)
        trustedComputingSettingsRepository = TrustedComputingSettingsRepository(this)
        trustStoreRepository = TrustStoreRepository(this)
        bootstrapSettingsRepository = BootstrapSettingsRepository(this)
        pinSettingsRepository = PinSettingsRepository(this)
        androidCA = AppAuthority.of(this)
        androidCA.certificateDao = XKeyDatabase.getInstance(this).certificateDao()

        setupActionBar()
        buildSettingsUI()
        guardedControls().forEach { updateControlEnabled(it) }
        loadSettings()
    }

    /**
     * Configures the action bar with back navigation support.
     */
    private fun setupActionBar() {
        setSupportActionBar(binding.toolbar)
        supportActionBar?.apply {
            setDisplayHomeAsUpEnabled(true)
            setDisplayShowHomeEnabled(true)
            title = getString(R.string.settings_title)
        }
    }

    /**
     * Builds the complete settings UI with premium styling and logical grouping.
     *
     * Settings are organized into 4 sections:
     * 1. Authentication & Passkeys - Biometric, auth modes, credential provider
     * 2. Certificate Authority - CA config, certificate generation, bootstrap methods
     * 3. Device Trust - Trusted Computing toggles, trust store
     * 4. Connectivity - USB HSM
     */
    private fun buildSettingsUI() {
        val scrollView = binding.root.getChildAt(2) as? androidx.core.widget.NestedScrollView
            ?: return
        val rootLinearLayout = scrollView.getChildAt(0) as? LinearLayout ?: return
        settingsRoot = rootLinearLayout

        // The XML layout still declares an older, superseded copy of the
        // authentication cards. They are detached rather than merely hidden: a
        // GONE view is still in the hierarchy, so those duplicates keep a second
        // switch titled "Require Biometric Authentication", a second
        // "Per operation" radio and a second credential-provider switch in the
        // tree — none of which is wired to anything. Anything walking the tree
        // by label (accessibility services, automation) reaches the dead copy
        // first, because the XML cards precede the programmatic ones.
        detachFromParent(binding.cardBiometricRequired)
        detachFromParent(binding.cardAuthMode)
        detachFromParent(binding.cardTimeWindow)
        detachFromParent(binding.cardSecurityInfo)
        detachFromParent(binding.cardCredentialProvider)

        FormatChangeNotice(this).showIn(rootLinearLayout)

        // Build all section cards
        buildAuthPasskeysSection(rootLinearLayout)
        buildCertificateAuthoritySection(rootLinearLayout)
        buildDeviceTrustSection(rootLinearLayout)
        buildMediaSigningSection(rootLinearLayout)
        buildConnectivitySection(rootLinearLayout)
        buildPinManagementSection(rootLinearLayout)
        buildAppLockSection(rootLinearLayout)
        buildEnterprisePolicySection(rootLinearLayout, messages)
        buildLicencesSection(rootLinearLayout)
    }

    /** Removes [view] from its parent, if it still has one. */
    private fun detachFromParent(view: View) {
        (view.parent as? ViewGroup)?.removeView(view)
    }

    // -------------------------------------------------------------------------
    // Authentication & Passkeys Section
    // -------------------------------------------------------------------------

    /**
     * Builds the Authentication & Passkeys settings section with gradient header.
     */
    private fun buildAuthPasskeysSection(parent: LinearLayout) {
        val card = PremiumCardFactory.createElevatedCard(this).apply {
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
            ).apply {
                setMargins(dp(4), dp(6), dp(4), dp(6))
            }
        }
        PremiumCardFactory.setNonInteractive(card)

        val cardContent = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
        }

        // Gradient header
        cardContent.addView(createSectionHeader(
            iconRes = R.drawable.ic_fingerprint,
            title = getString(R.string.settings_section_auth),
            description = getString(R.string.settings_section_auth_desc)
        ))

        val contentPadding = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(16), dp(12), dp(16), dp(16))
        }

        // Explanation
        contentPadding.addView(createExplanationText(getString(R.string.explain_biometric_auth)))

        // Biometric Authentication toggle
        contentPadding.addView(createSettingRowWithSwitch(
            title = getString(R.string.settings_biometric_required_title),
            description = getString(R.string.settings_biometric_required_description)
        ).also { (row, switch) ->
            switchBiometricAuth = switch
            switch.setOnCheckedChangeListener { _, isChecked ->
                if (isInitializing) return@setOnCheckedChangeListener
                updateAuthModeVisibility(isChecked)
                uvPolicyWriteJob = lifecycleScope.launch {
                    val policy = if (isChecked) {
                        UserVerificationPolicy.REQUIRED
                    } else {
                        UserVerificationPolicy.DISABLED
                    }
                    try {
                        settingsRepository.updateUserVerificationPolicy(policy)
                    } catch (e: PolicyLockedException) {
                        showEnforcedBiometricSettings()
                    }
                }
            }
        }.first)

        // Authentication Mode (conditional)
        val authModeSection = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            visibility = View.GONE
            setPadding(0, dp(16), 0, 0)
        }
        authModeContainer = authModeSection

        authModeSection.addView(createSubsectionLabel("Authentication Mode"))

        val radioGroup = RadioGroup(this).apply {
            orientation = RadioGroup.VERTICAL
            setPadding(0, dp(8), 0, 0)
        }
        authModeRadioGroup = radioGroup

        val perOpRadio = createRadioOption(
            text = getString(R.string.settings_auth_mode_per_operation),
            description = getString(R.string.settings_auth_mode_per_operation_description),
            isChecked = true
        )
        radioPerOperation = perOpRadio
        radioGroup.addView(perOpRadio)

        val timeWindowRadio = createRadioOption(
            text = getString(R.string.settings_auth_mode_time_window),
            description = getString(R.string.settings_auth_mode_time_window_description)
        )
        radioTimeWindow = timeWindowRadio
        radioGroup.addView(timeWindowRadio)

        val perSessionRadio = createRadioOption(
            text = getString(R.string.settings_auth_mode_per_session),
            description = getString(R.string.settings_auth_mode_per_session_description)
        )
        radioPerSession = perSessionRadio
        radioGroup.addView(perSessionRadio)

        radioGroup.setOnCheckedChangeListener { _, checkedId ->
            if (isInitializing) return@setOnCheckedChangeListener
            val authMode = when (checkedId) {
                radioPerOperation?.id -> BiometricAuthMode.PER_OPERATION
                radioTimeWindow?.id -> BiometricAuthMode.TIME_WINDOW
                radioPerSession?.id -> BiometricAuthMode.PER_SESSION
                else -> BiometricAuthMode.PER_OPERATION
            }
            updateTimeWindowVisibility(authMode)
            lifecycleScope.launch {
                settingsRepository.updateAuthMode(authMode)
            }
        }

        authModeSection.addView(radioGroup)

        // Time Window Duration (conditional)
        val timeWindowSection = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            visibility = View.GONE
            setPadding(0, dp(12), 0, 0)
        }
        timeWindowContainer = timeWindowSection

        timeWindowSection.addView(createSubsectionLabel(getString(R.string.settings_time_window_title)))
        timeWindowSection.addView(TextView(this).apply {
            text = getString(R.string.settings_time_window_description)
            setTextAppearance(com.google.android.material.R.style.TextAppearance_Material3_BodySmall)
            setTextColor(UIHelpers.resolveThemeColor(this@SettingsActivity, com.google.android.material.R.attr.colorOnSurfaceVariant))
        })

        val timeSpinner = CountedSpinner(this).apply {
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
            ).apply { topMargin = dp(8) }
            background = ContextCompat.getDrawable(this@SettingsActivity, R.drawable.spinner_background)
            setPadding(dp(12), dp(12), dp(12), dp(12))
        }
        val timeAdapter = ArrayAdapter.createFromResource(
            this,
            R.array.time_window_options,
            android.R.layout.simple_spinner_item
        )
        timeAdapter.setDropDownViewResource(android.R.layout.simple_spinner_dropdown_item)
        timeSpinner.adapter = timeAdapter
        spinnerTimeWindow = timeSpinner

        timeSpinner.onItemSelectedListener = object : AdapterView.OnItemSelectedListener {
            override fun onItemSelected(parent: AdapterView<*>?, view: View?, position: Int, id: Long) {
                if (isInitializing) return
                val selectedTimeWindow = timeWindowValues.getOrNull(position) ?: AuthTimeWindow.MINUTES_2
                lifecycleScope.launch {
                    try {
                        settingsRepository.updateTimeWindow(selectedTimeWindow)
                    } catch (e: PolicyLockedException) {
                        showEnforcedBiometricSettings()
                    }
                }
            }
            override fun onNothingSelected(parent: AdapterView<*>?) {}
        }

        timeWindowSection.addView(timeSpinner)
        authModeSection.addView(timeWindowSection)
        authModeSection.addView(createSessionLengthSection())
        contentPadding.addView(authModeSection)

        // Divider
        contentPadding.addView(createDivider())

        // Attestation Authentication Policy
        contentPadding.addView(createSubsectionLabel(getString(R.string.settings_attestation_policy_title)))
        contentPadding.addView(createExplanationText(getString(R.string.explain_attestation_policy)))
        contentPadding.addView(TextView(this).apply {
            text = getString(R.string.settings_attestation_policy_description)
            setTextAppearance(com.google.android.material.R.style.TextAppearance_Material3_BodySmall)
            setTextColor(UIHelpers.resolveThemeColor(this@SettingsActivity, com.google.android.material.R.attr.colorOnSurfaceVariant))
            setPadding(0, 0, 0, dp(8))
        })

        val attestRadioGroup = RadioGroup(this).apply {
            orientation = RadioGroup.VERTICAL
        }
        attestationPolicyRadioGroup = attestRadioGroup

        val alwaysRadio = createRadioOption(
            text = getString(R.string.settings_attestation_policy_always),
            description = getString(R.string.settings_attestation_policy_always_desc),
            isChecked = true
        )
        attestRadioGroup.addView(alwaysRadio)

        val pairedSkipRadio = createRadioOption(
            text = getString(R.string.settings_attestation_policy_paired_skip),
            description = getString(R.string.settings_attestation_policy_paired_skip_desc)
        )
        attestRadioGroup.addView(pairedSkipRadio)

        val neverRadio = createRadioOption(
            text = getString(R.string.settings_attestation_policy_never),
            description = getString(R.string.settings_attestation_policy_never_desc)
        )
        attestRadioGroup.addView(neverRadio)

        attestRadioGroup.setOnCheckedChangeListener { _, checkedId ->
            if (isInitializing) return@setOnCheckedChangeListener
            val policy = when (checkedId) {
                alwaysRadio.id -> AttestationBiometricPolicy.ALWAYS
                pairedSkipRadio.id -> AttestationBiometricPolicy.PAIRED_DEVICES_SKIP
                neverRadio.id -> AttestationBiometricPolicy.NEVER
                else -> AttestationBiometricPolicy.ALWAYS
            }
            lifecycleScope.launch {
                try {
                    settingsRepository.updateAttestationBiometricPolicy(policy)
                } catch (e: PolicyLockedException) {
                    showEnforcedBiometricSettings()
                }
            }
        }

        contentPadding.addView(attestRadioGroup)

        // Credential Provider (Android 14+)
        if (credentialProviderSettingsRepository.isFeatureAvailable()) {
            contentPadding.addView(createDivider())

            val credProviderSection = LinearLayout(this).apply {
                orientation = LinearLayout.VERTICAL
            }
            credentialProviderContainer = credProviderSection

            credProviderSection.addView(createExplanationText(getString(R.string.explain_credential_provider)))
            credProviderSection.addView(createSettingRowWithSwitch(
                title = getString(R.string.settings_credential_provider_title),
                description = getString(R.string.settings_credential_provider_description)
            ).also { (_, switch) ->
                switchCredentialProvider = switch
                switch.setOnCheckedChangeListener { _, isChecked ->
                    if (isInitializing) return@setOnCheckedChangeListener
                    lifecycleScope.launch {
                        credentialProviderSettingsRepository.setEnabled(isChecked)
                    }
                    buttonOpenSystemSettings?.visibility = if (isChecked) View.VISIBLE else View.GONE
                    if (isChecked && Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                        credentialProviderSettingsRepository.openSystemCredentialSettings()
                    }
                }
            }.first)

            val systemSettingsButton = Button(this, null, com.google.android.material.R.attr.materialButtonOutlinedStyle).apply {
                text = getString(R.string.settings_credential_provider_system_settings)
                visibility = View.GONE
                layoutParams = LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.WRAP_CONTENT,
                    ViewGroup.LayoutParams.WRAP_CONTENT
                ).apply { topMargin = dp(8) }
                setOnClickListener {
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                        credentialProviderSettingsRepository.openSystemCredentialSettings()
                    }
                }
            }
            buttonOpenSystemSettings = systemSettingsButton
            credProviderSection.addView(systemSettingsButton)

            contentPadding.addView(credProviderSection)
        }

        cardContent.addView(contentPadding)
        card.addView(cardContent)
        parent.addView(card)
    }

    // -------------------------------------------------------------------------
    // Certificate Authority Section
    // -------------------------------------------------------------------------

    /**
     * Builds the Certificate Authority settings section.
     * Contains CA configuration, certificate generation, and bootstrap methods.
     */
    private fun buildCertificateAuthoritySection(parent: LinearLayout) {
        val card = PremiumCardFactory.createElevatedCard(this).apply {
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
            ).apply {
                setMargins(dp(4), dp(6), dp(4), dp(6))
            }
        }
        PremiumCardFactory.setNonInteractive(card)

        val cardContent = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
        }

        // Gradient header
        cardContent.addView(createSectionHeader(
            iconRes = R.drawable.ic_shield,
            title = getString(R.string.settings_section_ca),
            description = getString(R.string.settings_section_ca_desc)
        ))

        val contentPadding = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(16), dp(12), dp(16), dp(16))
        }

        // Who signs device identity certificates. Three answers, so a radio
        // group rather than the switch this used to be: a boolean could say
        // "this phone" or "not this phone", never "the xkms server".
        contentPadding.addView(createSubsectionLabel(getString(R.string.settings_ca_source_title)))
        val caSourceGroup = RadioGroup(this).apply {
            orientation = RadioGroup.VERTICAL
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
            )
        }
        radioCAxkms = createRadioOption(
            text = getString(R.string.settings_ca_source_xkms),
            description = getString(R.string.settings_ca_source_xkms_desc)
        ).also { caSourceGroup.addView(it) }
        radioCAThisDevice = createRadioOption(
            text = getString(R.string.settings_ca_source_this_device),
            description = getString(R.string.settings_ca_source_this_device_desc)
        ).also { caSourceGroup.addView(it) }
        radioCANone = createRadioOption(
            text = getString(R.string.settings_ca_source_none),
            description = getString(R.string.settings_ca_source_none_desc),
            isChecked = true
        ).also { caSourceGroup.addView(it) }

        caSourceGroup.setOnCheckedChangeListener { _, checkedId ->
            if (isInitializing) return@setOnCheckedChangeListener
            val source = when (checkedId) {
                radioCAxkms?.id -> CertificateAuthoritySource.XKMS
                radioCAThisDevice?.id -> CertificateAuthoritySource.THIS_DEVICE
                else -> CertificateAuthoritySource.NONE
            }
            applyCASourceVisibility(source)
            lifecycleScope.launch {
                trustedComputingSettingsRepository.updateCASource(source)
            }
        }
        contentPadding.addView(caSourceGroup)
        contentPadding.addView(createExplanationText(getString(R.string.explain_act_as_ca)))

        // CA URL container (shown when NOT acting as CA)
        val urlContainer = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(0, dp(12), 0, 0)
        }
        caUrlContainer = urlContainer

        urlContainer.addView(createSubsectionLabel(getString(R.string.settings_trusted_computing_ca_url)))
        urlContainer.addView(createExplanationText(getString(R.string.ca_url_description)))

        val caUrlEdit = EditText(this).apply {
            hint = getString(R.string.settings_trusted_computing_ca_url_hint)
            inputType = android.text.InputType.TYPE_TEXT_VARIATION_URI
            setSingleLine(true)
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
            )
            // Every other text field on this screen saves on focus loss. This
            // one used to be persisted only as a side effect of "Fetch CA
            // Bundle", so a user who typed a URL and left the screen lost it.
            setOnFocusChangeListener { _, hasFocus ->
                if (!hasFocus && !isInitializing) saveCurrentCAServerUrl()
            }
        }
        editTextCAUrl = caUrlEdit
        urlContainer.addView(caUrlEdit)

        val fetchButton = Button(this, null, com.google.android.material.R.attr.materialButtonOutlinedStyle).apply {
            text = getString(R.string.settings_trusted_computing_fetch_ca)
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
            ).apply { topMargin = dp(8) }
        }
        buttonFetchCA = fetchButton
        setupFetchCAButtonListener(fetchButton, card)
        urlContainer.addView(fetchButton)

        contentPadding.addView(urlContainer)

        // ---- CA Subject Configuration (shown when acting as CA) ----
        val subjectContainer = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            visibility = View.GONE
            setPadding(0, dp(12), 0, 0)
        }
        caSubjectContainer = subjectContainer

        subjectContainer.addView(createSubsectionLabel(getString(R.string.ca_subject_title)))
        subjectContainer.addView(createExplanationText(getString(R.string.ca_subject_explanation)))

        editTextCAOrg = createCASubjectField(getString(R.string.ca_subject_org), getString(R.string.ca_subject_org_hint))
        subjectContainer.addView(editTextCAOrg!!)

        editTextCAOU = createCASubjectField(getString(R.string.ca_subject_ou), getString(R.string.ca_subject_ou_hint))
        subjectContainer.addView(editTextCAOU!!)

        editTextCALocality = createCASubjectField(getString(R.string.ca_subject_locality), getString(R.string.ca_subject_locality_hint))
        subjectContainer.addView(editTextCALocality!!)

        editTextCAProvince = createCASubjectField(getString(R.string.ca_subject_province), getString(R.string.ca_subject_province_hint))
        subjectContainer.addView(editTextCAProvince!!)

        editTextCACountry = createCASubjectField(getString(R.string.ca_subject_country), getString(R.string.ca_subject_country_hint))
        subjectContainer.addView(editTextCACountry!!)

        editTextCACN = createCASubjectField(getString(R.string.ca_subject_cn), getString(R.string.ca_subject_cn_hint))
        subjectContainer.addView(editTextCACN!!)

        subjectContainer.addView(createTpmCertificateDaysSection())

        contentPadding.addView(subjectContainer)

        // ---- CA Generation / Status (shown when acting as CA) ----
        val generationContainer = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            visibility = View.GONE
            setPadding(0, dp(12), 0, 0)
        }
        caGenerationContainer = generationContainer

        // CA Status
        generationContainer.addView(createSubsectionLabel(getString(R.string.ca_status_title)))

        val statusContainer = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(0, dp(4), 0, dp(8))
        }
        caStatusContainer = statusContainer

        rootCAStatusText = TextView(this).apply {
            text = "Root CA: ${getString(R.string.ca_status_not_generated)}"
            setTextAppearance(com.google.android.material.R.style.TextAppearance_Material3_BodySmall)
            setTextColor(UIHelpers.resolveThemeColor(this@SettingsActivity, com.google.android.material.R.attr.colorOnSurfaceVariant))
            setPadding(0, dp(2), 0, dp(2))
        }
        statusContainer.addView(rootCAStatusText!!)

        intermediateCAStatusText = TextView(this).apply {
            text = "Intermediate CA: ${getString(R.string.ca_status_not_generated)}"
            setTextAppearance(com.google.android.material.R.style.TextAppearance_Material3_BodySmall)
            setTextColor(UIHelpers.resolveThemeColor(this@SettingsActivity, com.google.android.material.R.attr.colorOnSurfaceVariant))
            setPadding(0, dp(2), 0, dp(2))
        }
        statusContainer.addView(intermediateCAStatusText!!)

        generationContainer.addView(statusContainer)

        // Generate buttons
        val buttonRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            setPadding(0, dp(4), 0, dp(4))
        }

        val genRootButton = Button(this, null, com.google.android.material.R.attr.materialButtonOutlinedStyle).apply {
            text = getString(R.string.ca_generate_root)
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
            ).apply { marginEnd = dp(8) }
            setOnClickListener { onGenerateRootCA() }
        }
        buttonGenerateRoot = genRootButton
        buttonRow.addView(genRootButton)

        val genIntermediateButton = Button(this, null, com.google.android.material.R.attr.materialButtonOutlinedStyle).apply {
            text = getString(R.string.ca_generate_intermediate)
            isEnabled = false
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
            )
            setOnClickListener { onGenerateIntermediateCA() }
        }
        buttonGenerateIntermediate = genIntermediateButton
        buttonRow.addView(genIntermediateButton)

        generationContainer.addView(buttonRow)

        // Reset CA button
        val resetButton = Button(this, null, com.google.android.material.R.attr.materialButtonOutlinedStyle).apply {
            text = getString(R.string.ca_reset)
            setTextColor(UIHelpers.resolveThemeColor(this@SettingsActivity, androidx.appcompat.R.attr.colorError))
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
            ).apply { topMargin = dp(4) }
            setOnClickListener { onResetCA() }
        }
        generationContainer.addView(resetButton)

        // Platform CA Selection
        generationContainer.addView(createDivider())
        generationContainer.addView(createSubsectionLabel(getString(R.string.ca_platform_ca_title)))
        generationContainer.addView(createExplanationText(getString(R.string.ca_platform_ca_explanation)))

        val platformRadioGroup = RadioGroup(this).apply {
            orientation = RadioGroup.VERTICAL
            setPadding(0, dp(4), 0, 0)
        }
        platformCARadioGroup = platformRadioGroup

        val rootRadio = RadioButton(this).apply {
            id = View.generateViewId()
            text = getString(R.string.ca_platform_root)
        }
        platformRadioGroup.addView(rootRadio)

        val intermediateRadio = RadioButton(this).apply {
            id = View.generateViewId()
            text = getString(R.string.ca_platform_intermediate)
            isChecked = true
        }
        platformRadioGroup.addView(intermediateRadio)

        platformRadioGroup.setOnCheckedChangeListener { _, checkedId ->
            if (isInitializing) return@setOnCheckedChangeListener
            val alias = if (checkedId == rootRadio.id)
                AndroidCA.ROOT_CA_ALIAS else AndroidCA.INTERMEDIATE_CA_ALIAS
            lifecycleScope.launch {
                trustedComputingSettingsRepository.updatePlatformCAAlias(alias)
            }
        }
        generationContainer.addView(platformRadioGroup)

        contentPadding.addView(generationContainer)

        // ---- Bootstrap Methods sub-section ----
        contentPadding.addView(createDivider())
        contentPadding.addView(createSubsectionLabel(getString(R.string.settings_bootstrap_methods)))
        contentPadding.addView(createExplanationText(getString(R.string.explain_bootstrap)))

        // Auto-Bootstrap toggle
        contentPadding.addView(createSettingRowWithSwitch(
            title = getString(R.string.bootstrap_auto_enabled),
            description = getString(R.string.bootstrap_auto_desc)
        ).also { (_, switch) ->
            switchAutoBootstrap = switch
            switch.setOnCheckedChangeListener { _, isChecked ->
                if (isInitializing) return@setOnCheckedChangeListener
                bootstrapMethodsContainer?.visibility = if (isChecked) View.VISIBLE else View.GONE
                lifecycleScope.launch {
                    bootstrapSettingsRepository.updateAutoBootstrapEnabled(isChecked)
                }
            }
        }.first)

        // Bootstrap methods container (visible only when auto-bootstrap is ON)
        val methodsContainer = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            visibility = View.GONE
        }
        bootstrapMethodsContainer = methodsContainer

        methodsContainer.addView(createDivider())

        // DANE Method
        createMethodSection(
            methodName = "DANE",
            description = getString(R.string.bootstrap_dane_desc),
            onCheckedChange = { isChecked ->
                daneConfigContainer?.visibility = if (isChecked) View.VISIBLE else View.GONE
                if (!isInitializing) {
                    lifecycleScope.launch {
                        bootstrapSettingsRepository.updateDaneSettings(enabled = isChecked)
                    }
                }
            }
        ).also { (section, checkbox, container) ->
            checkboxDane = checkbox
            daneConfigContainer = container

            container.addView(createLabeledEditText(
                label = getString(R.string.bootstrap_server_url_hint),
                hint = "https://ca.example.com"
            ).also { edit ->
                editTextDaneServerUrl = edit
                edit.setOnFocusChangeListener { _, hasFocus ->
                    if (!hasFocus && !isInitializing) saveCurrentDaneConfig()
                }
            })

            container.addView(createSettingRowWithSwitch(
                title = getString(R.string.bootstrap_dane_dnssec),
                description = null,
                compact = true
            ).also { (_, switch) ->
                switchDaneDnssec = switch
                switch.setOnCheckedChangeListener { _, _ ->
                    if (!isInitializing) saveCurrentDaneConfig()
                }
            }.first)

            methodsContainer.addView(section)
        }

        // Noise Method
        createMethodSection(
            methodName = "Noise Protocol",
            description = getString(R.string.bootstrap_noise_desc),
            onCheckedChange = { isChecked ->
                noiseConfigContainer?.visibility = if (isChecked) View.VISIBLE else View.GONE
                if (!isInitializing) {
                    lifecycleScope.launch {
                        bootstrapSettingsRepository.updateNoiseSettings(enabled = isChecked)
                    }
                }
            }
        ).also { (section, checkbox, container) ->
            checkboxNoise = checkbox
            noiseConfigContainer = container

            container.addView(createLabeledEditText(
                label = getString(R.string.bootstrap_noise_server_address),
                hint = getString(R.string.bootstrap_noise_server_hint)
            ).also { edit ->
                editTextNoiseServerAddress = edit
                edit.setOnFocusChangeListener { _, hasFocus ->
                    if (!hasFocus && !isInitializing) saveCurrentNoiseConfig()
                }
            })

            container.addView(createLabeledEditText(
                label = getString(R.string.bootstrap_noise_static_key),
                hint = getString(R.string.bootstrap_static_key_hint)
            ).also { edit ->
                editTextNoiseStaticKey = edit
                edit.setOnFocusChangeListener { _, hasFocus ->
                    if (!hasFocus && !isInitializing) saveCurrentNoiseConfig()
                }
            })

            methodsContainer.addView(section)
        }

        // SPKI Method
        createMethodSection(
            methodName = "SPKI Pinning",
            description = getString(R.string.bootstrap_spki_desc),
            onCheckedChange = { isChecked ->
                spkiConfigContainer?.visibility = if (isChecked) View.VISIBLE else View.GONE
                if (!isInitializing) {
                    lifecycleScope.launch {
                        bootstrapSettingsRepository.updateSpkiSettings(enabled = isChecked)
                    }
                }
            }
        ).also { (section, checkbox, container) ->
            checkboxSpki = checkbox
            spkiConfigContainer = container

            container.addView(createLabeledEditText(
                label = getString(R.string.bootstrap_server_url_hint),
                hint = "https://ca.example.com"
            ).also { edit ->
                editTextSpkiServerUrl = edit
                edit.setOnFocusChangeListener { _, hasFocus ->
                    if (!hasFocus && !isInitializing) saveCurrentSpkiConfig()
                }
            })

            container.addView(createLabeledEditText(
                label = getString(R.string.bootstrap_spki_pin_label),
                hint = getString(R.string.bootstrap_spki_pin_hint)
            ).also { edit ->
                editTextSpkiPinSha256 = edit
                edit.setOnFocusChangeListener { _, hasFocus ->
                    if (!hasFocus && !isInitializing) saveCurrentSpkiConfig()
                }
            })

            methodsContainer.addView(section)
        }

        // Direct Method
        createMethodSection(
            methodName = "Direct HTTPS",
            description = getString(R.string.bootstrap_direct_desc),
            onCheckedChange = { isChecked ->
                directConfigContainer?.visibility = if (isChecked) View.VISIBLE else View.GONE
                if (!isInitializing) {
                    lifecycleScope.launch {
                        bootstrapSettingsRepository.updateDirectSettings(enabled = isChecked)
                    }
                }
            }
        ).also { (section, checkbox, container) ->
            checkboxDirect = checkbox
            directConfigContainer = container

            container.addView(createLabeledEditText(
                label = getString(R.string.bootstrap_server_url_hint),
                hint = "https://ca.example.com"
            ).also { edit ->
                editTextDirectServerUrl = edit
                edit.setOnFocusChangeListener { _, hasFocus ->
                    if (!hasFocus && !isInitializing) saveCurrentDirectConfig()
                }
            })

            methodsContainer.addView(section)
        }

        methodsContainer.addView(createDivider())

        // Timeout Spinner
        val timeoutRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = android.view.Gravity.CENTER_VERTICAL
            setPadding(0, dp(8), 0, dp(8))
        }
        timeoutRow.addView(TextView(this).apply {
            text = getString(R.string.bootstrap_timeout_label)
            setTextAppearance(com.google.android.material.R.style.TextAppearance_Material3_BodyMedium)
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
        })

        val timeoutSpinner = CountedSpinner(this).apply {
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
            )
        }
        val timeoutAdapter = ArrayAdapter(
            this,
            android.R.layout.simple_spinner_item,
            bootstrapTimeoutValues.map { "${it.seconds}s" }
        )
        timeoutAdapter.setDropDownViewResource(android.R.layout.simple_spinner_dropdown_item)
        timeoutSpinner.adapter = timeoutAdapter
        spinnerBootstrapTimeout = timeoutSpinner

        timeoutSpinner.onItemSelectedListener = object : AdapterView.OnItemSelectedListener {
            override fun onItemSelected(parent: AdapterView<*>?, view: View?, position: Int, id: Long) {
                if (isInitializing) return
                val selectedTimeout = bootstrapTimeoutValues.getOrNull(position) ?: BootstrapTimeout.SECONDS_15
                lifecycleScope.launch {
                    bootstrapSettingsRepository.updatePerMethodTimeout(selectedTimeout)
                }
            }
            override fun onNothingSelected(parent: AdapterView<*>?) {}
        }

        timeoutRow.addView(timeoutSpinner)
        methodsContainer.addView(timeoutRow)

        // Run Bootstrap Now button with progress indicator
        val bootstrapActionContainer = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            gravity = android.view.Gravity.CENTER_HORIZONTAL
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
            ).apply { topMargin = dp(16) }
        }

        val bootstrapProgress = CircularProgressIndicator(this).apply {
            isIndeterminate = true
            visibility = View.GONE
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
            ).apply {
                gravity = android.view.Gravity.CENTER_HORIZONTAL
                bottomMargin = dp(8)
            }
        }
        bootstrapActionContainer.addView(bootstrapProgress)

        val bootstrapNowButton = com.google.android.material.button.MaterialButton(
            this, null, com.google.android.material.R.attr.materialButtonOutlinedStyle
        ).apply {
            text = "Run Bootstrap Now"
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
            )
            setOnClickListener {
                bootstrapProgress.visibility = View.VISIBLE
                isEnabled = false

                lifecycleScope.launch {
                    try {
                        val settings = bootstrapSettingsRepository.getSettings()
                        if (!settings.hasConfiguredMethod()) {
                            messages.show(Snackbar.make(
                                card,
                                "No bootstrap methods configured. Enable at least one method above.",
                                Snackbar.LENGTH_LONG
                            ))
                            return@launch
                        }

                        val client = BootstrapClient(settings, this@SettingsActivity)
                        val result = client.fetchCABundle()

                        val outcome = trustStoreRepository.importAll(
                            result.certificates,
                            "Bootstrap (${result.method.displayName})",
                            result.malformed
                        )
                        val message = importOutcomeMessage(
                            outcome,
                            successSuffix = " via ${result.method.displayName}"
                        )

                        messages.show(Snackbar.make(
                            card,
                            message,
                            Snackbar.LENGTH_LONG
                        ))
                    } catch (e: CancellationException) {
                        throw e
                    } catch (e: NoMethodsConfiguredException) {
                        messages.show(Snackbar.make(
                            card,
                            "No bootstrap methods configured. Enable at least one method above.",
                            Snackbar.LENGTH_LONG
                        ))
                    } catch (e: BootstrapFailedException) {
                        val methodErrors = e.attempts.joinToString("\n") {
                            "${it.method.displayName}: ${it.error.message}"
                        }
                        if (e.lookupEndedDownload) {
                            messages.show(
                                Snackbar.make(
                                    card,
                                    getString(R.string.bootstrap_lookup_stopped) + "\n" + methodErrors,
                                    Snackbar.LENGTH_LONG
                                )
                                    // The name of the DNS server does not fit the usual two lines.
                                    .setTextMaxLines(Int.MAX_VALUE)
                            )
                        } else {
                            messages.show(
                                Snackbar.make(card, "Bootstrap failed: $methodErrors", Snackbar.LENGTH_LONG)
                                    .setTextMaxLines(Int.MAX_VALUE)
                            )
                        }
                    } catch (e: Exception) {
                        messages.show(Snackbar.make(
                            card,
                            "Bootstrap failed: ${e.message}",
                            Snackbar.LENGTH_LONG
                        ))
                    } finally {
                        bootstrapProgress.visibility = View.GONE
                        isEnabled = true
                    }
                }
            }
        }
        bootstrapActionContainer.addView(bootstrapNowButton)

        methodsContainer.addView(bootstrapActionContainer)

        contentPadding.addView(methodsContainer)

        // Always shown: a CA download the user starts looks its server up this way too.
        contentPadding.addView(createDivider())
        addNameLookupSettings(contentPadding)

        cardContent.addView(contentPadding)
        card.addView(cardContent)
        parent.addView(card)
    }

    /** Adds how the server of a CA download is looked up, for all bootstrap methods, and the DNS servers to ask. */
    private fun addNameLookupSettings(parent: LinearLayout) {
        val row = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = android.view.Gravity.CENTER_VERTICAL
            setPadding(0, dp(8), 0, 0)
        }
        row.addView(TextView(this).apply {
            text = getString(R.string.bootstrap_name_lookup_label)
            setTextAppearance(com.google.android.material.R.style.TextAppearance_Material3_BodyMedium)
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
        })
        row.addView(CountedSpinner(this).apply {
            spinnerNameLookup = this
            contentDescription = getString(R.string.bootstrap_name_lookup_label)
            adapter = ArrayAdapter(
                this@SettingsActivity,
                android.R.layout.simple_spinner_item,
                NameLookupChoice.entries.map { getString(nameLookupLabel(it)) }
            ).apply { setDropDownViewResource(android.R.layout.simple_spinner_dropdown_item) }
            onItemSelectedListener = object : AdapterView.OnItemSelectedListener {
                override fun onItemSelected(parent: AdapterView<*>?, view: View?, position: Int, id: Long) {
                    if (isInitializing) return
                    val choice = NameLookupChoice.entries[position]
                    // The selection made while loading is reported after it, and is no choice of the user.
                    if (choice == shownNameLookup) return
                    showNameLookup(choice)
                    lifecycleScope.launch {
                        bootstrapSettingsRepository.updateNameLookupSettings(nameLookup = choice)
                    }
                }
                override fun onNothingSelected(parent: AdapterView<*>?) {}
            }
        })
        parent.addView(row)
        parent.addView(createExplanationText("").also { nameLookupText = it })

        val servers = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        dnsServersContainer = servers
        servers.addView(TextView(this).apply {
            text = getString(R.string.bootstrap_dns_servers_label)
            setTextAppearance(com.google.android.material.R.style.TextAppearance_Material3_BodyMedium)
        })
        servers.addView(createExplanationText(getString(R.string.bootstrap_dns_servers_desc)))
        servers.addView(createLabeledEditText(
            label = getString(R.string.bootstrap_dns_servers_label),
            hint = getString(R.string.bootstrap_dns_servers_hint)
        ).also { edit ->
            editTextDnsServers = edit
            edit.setSingleLine(false)
            edit.inputType = android.text.InputType.TYPE_CLASS_TEXT or
                android.text.InputType.TYPE_TEXT_FLAG_MULTI_LINE or
                android.text.InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
            edit.setOnFocusChangeListener { _, hasFocus ->
                if (!hasFocus && !isInitializing) saveCurrentDnsServers()
            }
        })
        parent.addView(servers)
        showNameLookup(shownNameLookup)
    }

    private fun nameLookupLabel(choice: NameLookupChoice): Int = when (choice) {
        NameLookupChoice.TLS -> R.string.bootstrap_name_lookup_tls
        NameLookupChoice.PLAIN -> R.string.bootstrap_name_lookup_plain
        NameLookupChoice.PHONE -> R.string.bootstrap_name_lookup_phone
    }

    /** Shows what [choice] means, and the DNS servers where they are asked. */
    private fun showNameLookup(choice: NameLookupChoice) {
        shownNameLookup = choice
        val text = when (choice) {
            NameLookupChoice.TLS -> R.string.bootstrap_name_lookup_tls_desc
            NameLookupChoice.PLAIN -> R.string.bootstrap_name_lookup_plain_desc
            NameLookupChoice.PHONE -> R.string.bootstrap_name_lookup_phone_desc
        }
        nameLookupText?.text = getString(text) + " " + getString(R.string.bootstrap_name_lookup_proxy_desc)
        dnsServersContainer?.visibility = if (choice == NameLookupChoice.PHONE) View.GONE else View.VISIBLE
    }

    // -------------------------------------------------------------------------
    // Device Trust Section
    // -------------------------------------------------------------------------

    /**
     * Builds the Device Trust settings section.
     * Contains Trusted Computing toggles and trust store management.
     */
    private fun buildDeviceTrustSection(parent: LinearLayout) {
        val card = PremiumCardFactory.createElevatedCard(this).apply {
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
            ).apply {
                setMargins(dp(4), dp(6), dp(4), dp(6))
            }
        }
        PremiumCardFactory.setNonInteractive(card)

        val cardContent = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
        }

        // Gradient header
        cardContent.addView(createSectionHeader(
            iconRes = R.drawable.ic_shield,
            title = getString(R.string.settings_section_trust),
            description = getString(R.string.settings_section_trust_desc)
        ))

        val contentPadding = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(16), dp(12), dp(16), dp(16))
        }

        // Explanation
        contentPadding.addView(createExplanationText(getString(R.string.explain_trusted_computing)))

        // Enable Trusted Computing toggle
        contentPadding.addView(createSettingRowWithSwitch(
            title = getString(R.string.settings_trusted_computing_enabled),
            description = getString(R.string.settings_trusted_computing_description)
        ).also { (row, switch) ->
            switchTrustedComputing = switch
            switch.setOnCheckedChangeListener { _, isChecked ->
                if (isInitializing) return@setOnCheckedChangeListener
                trustedComputingConditionalContainer?.visibility = if (isChecked) View.VISIBLE else View.GONE
                lifecycleScope.launch {
                    trustedComputingSettingsRepository.updateEnabled(isChecked)
                }
            }
        }.first)

        // Conditional settings container
        val conditionalContainer = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            visibility = View.GONE
            setPadding(0, dp(16), 0, 0)
        }
        trustedComputingConditionalContainer = conditionalContainer

        // Require the device identity certificate (LDevID) this phone issued
        conditionalContainer.addView(createSettingRowWithSwitch(
            title = getString(R.string.settings_trusted_computing_require_idevid),
            description = getString(R.string.settings_trusted_computing_require_idevid_desc)
        ).also { (_, switch) ->
            switchRequireIDevID = switch
            switch.setOnCheckedChangeListener { _, isChecked ->
                if (isInitializing) return@setOnCheckedChangeListener
                lifecycleScope.launch {
                    try {
                        trustedComputingSettingsRepository.updateRequireTrustedIDevID(isChecked)
                    } catch (e: PolicyLockedException) {
                        // Refused and audited: only turning it off is refused.
                        populateUi { switch.isChecked = true }
                    }
                }
            }
        }.first)
        conditionalContainer.addView(createExplanationText(getString(R.string.explain_require_idevid)))

        // Require Full Attestation
        conditionalContainer.addView(createSettingRowWithSwitch(
            title = getString(R.string.settings_trusted_computing_full_attestation),
            description = getString(R.string.settings_trusted_computing_full_attestation_desc)
        ).also { (_, switch) ->
            switchFullAttestation = switch
            switch.setOnCheckedChangeListener { _, isChecked ->
                if (isInitializing) return@setOnCheckedChangeListener
                lifecycleScope.launch {
                    try {
                        trustedComputingSettingsRepository.updateRequireFullAttestation(isChecked)
                    } catch (e: PolicyLockedException) {
                        // Refused and audited: only turning it off is refused.
                        populateUi { switch.isChecked = true }
                    }
                }
            }
        }.first)
        conditionalContainer.addView(createExplanationText(getString(R.string.explain_full_attestation)))

        // Trust New Devices
        conditionalContainer.addView(createSettingRowWithSwitch(
            title = getString(R.string.settings_trusted_computing_trust_new),
            description = getString(R.string.settings_trusted_computing_trust_new_desc)
        ).also { (_, switch) ->
            switchTrustNewDevices = switch
            switch.setOnCheckedChangeListener { _, isChecked ->
                if (isInitializing) return@setOnCheckedChangeListener
                lifecycleScope.launch {
                    try {
                        trustedComputingSettingsRepository.updateTrustNewDevices(isChecked)
                    } catch (e: PolicyLockedException) {
                        // Refused and audited: only turning it on is refused.
                        populateUi { switch.isChecked = false }
                    }
                }
            }
        }.first)
        conditionalContainer.addView(createExplanationText(getString(R.string.explain_trust_new_devices)))

        // Manage Trust Store button
        val trustStoreButton = Button(this, null, com.google.android.material.R.attr.materialButtonOutlinedStyle).apply {
            text = getString(R.string.settings_trusted_computing_manage_trust_store)
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
            ).apply { topMargin = dp(16) }
            setOnClickListener {
                startActivity(Intent(this@SettingsActivity, TrustStoreActivity::class.java))
            }
        }
        conditionalContainer.addView(trustStoreButton)

        // Security info
        conditionalContainer.addView(createSecurityInfoBanner(
            getString(R.string.settings_trusted_computing_security_info)
        ))

        contentPadding.addView(conditionalContainer)
        cardContent.addView(contentPadding)
        card.addView(cardContent)
        parent.addView(card)
    }

    /**
     * Sets up the Fetch CA Bundle button click listener.
     */
    private fun setupFetchCAButtonListener(button: Button, card: MaterialCardView) {
        button.setOnClickListener {
            val url = editTextCAUrl?.text?.toString()?.trim() ?: ""
            if (url.isBlank()) {
                messages.show(Snackbar.make(card, "Please enter a CA server URL", Snackbar.LENGTH_SHORT))
                return@setOnClickListener
            }

            button.isEnabled = false

            lifecycleScope.launch {
                try {
                    val settings = bootstrapSettingsRepository.deriveSettingsFromUrl(url)
                    if (settings == null) {
                        messages.show(Snackbar.make(card, getString(R.string.bootstrap_ca_url_refused), Snackbar.LENGTH_LONG))
                        return@launch
                    }
                    trustedComputingSettingsRepository.updateXkmsEndpoint(url)

                    val client = BootstrapClient(settings, this@SettingsActivity)
                    val result = client.fetchCABundle()

                    val outcome = trustStoreRepository.importAll(
                        result.certificates,
                        "Bootstrap (${result.method.displayName})",
                        result.malformed
                    )
                    val message = importOutcomeMessage(
                        outcome,
                        successSuffix = " via ${result.method.displayName}"
                    )

                    messages.show(Snackbar.make(
                        card,
                        message,
                        Snackbar.LENGTH_LONG
                    ))

                } catch (e: CancellationException) {
                    throw e
                } catch (e: BootstrapFailedException) {
                    val summary = if (e.lookupEndedDownload) {
                        getString(R.string.bootstrap_lookup_stopped)
                    } else {
                        "All bootstrap methods failed:"
                    }
                    val details = StringBuilder(summary).append("\n\n")
                    for (attempt in e.attempts) {
                        details.append("${attempt.method.displayName}: ${attempt.error.message}\n\n")
                    }
                    MaterialAlertDialogBuilder(this@SettingsActivity)
                        .setTitle("Bootstrap Failed")
                        .setMessage(details.toString().trim())
                        .setPositiveButton("OK", null)
                        .showCounted()
                } catch (e: NoMethodsConfiguredException) {
                    MaterialAlertDialogBuilder(this@SettingsActivity)
                        .setTitle("Bootstrap Failed")
                        .setMessage("No bootstrap methods are configured. Please enable at least one method in the Bootstrap Settings section.")
                        .setPositiveButton("OK", null)
                        .showCounted()
                } catch (e: Exception) {
                    messages.show(Snackbar.make(card, "Failed: ${e.message}", Snackbar.LENGTH_LONG))
                } finally {
                    button.isEnabled = true
                }
            }
        }
    }

    // -------------------------------------------------------------------------
    // Media Signing Section
    // -------------------------------------------------------------------------

    /**
     * Builds the Media Signing settings section.
     * Contains auto-sign toggle, signing key selector, and photo/video toggles.
     */
    private fun buildMediaSigningSection(parent: LinearLayout) {
        val card = PremiumCardFactory.createElevatedCard(this).apply {
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
            ).apply {
                setMargins(dp(4), dp(6), dp(4), dp(6))
            }
        }
        PremiumCardFactory.setNonInteractive(card)

        val cardContent = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
        }

        // Gradient header
        cardContent.addView(createSectionHeader(
            iconRes = R.drawable.ic_key_signing,
            title = getString(R.string.settings_media_signing_title),
            description = getString(R.string.settings_media_signing_description)
        ))

        val contentPadding = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(16), dp(12), dp(16), dp(16))
        }

        val mediaSigningRepo = mediaSigningSettingsRepository
        val keyDao = XKeyDatabase.getInstance(this).keyDao()

        // Auto-sign toggle
        val autoSignSwitch = MaterialSwitch(this).apply {
            text = getString(R.string.settings_media_signing_auto)
            textSize = 15f
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
            ).apply {
                bottomMargin = dp(4)
            }
        }

        // Auto-sign description
        val autoSignDesc = TextView(this).apply {
            text = getString(R.string.settings_media_signing_auto_desc)
            textSize = 12f
            setTextColor(ContextCompat.getColor(this@SettingsActivity, android.R.color.darker_gray))
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
            ).apply {
                bottomMargin = dp(12)
            }
        }

        // What keeps auto-signing from working fully (showMediaSigningStatus)
        val statusText = TextView(this).apply {
            textSize = 13f
            visibility = View.GONE
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
            ).apply {
                bottomMargin = dp(12)
            }
        }

        // Signing key selector
        val keyLabel = TextView(this).apply {
            text = getString(R.string.settings_media_signing_key)
            textSize = 14f
            setTypeface(null, Typeface.BOLD)
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
            ).apply {
                bottomMargin = dp(4)
            }
        }

        val keySpinner = CountedSpinner(this).apply {
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
            ).apply {
                bottomMargin = dp(12)
            }
        }

        // In place of the keys when they could not be read
        val keysFailedText = storedDataFailedText(this)

        // Photo/Video toggles
        val signPhotosSwitch = MaterialSwitch(this).apply {
            text = getString(R.string.settings_media_signing_photos)
            textSize = 15f
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
            ).apply {
                bottomMargin = dp(4)
            }
        }

        val signVideosSwitch = MaterialSwitch(this).apply {
            text = getString(R.string.settings_media_signing_videos)
            textSize = 15f
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
            )
        }

        contentPadding.addView(autoSignSwitch)
        contentPadding.addView(autoSignDesc)
        contentPadding.addView(statusText)
        contentPadding.addView(keyLabel)
        contentPadding.addView(keySpinner)
        contentPadding.addView(keysFailedText)
        contentPadding.addView(signPhotosSwitch)
        contentPadding.addView(signVideosSwitch)

        mediaSigningViews = MediaSigningViews(
            autoSign = autoSignSwitch,
            signPhotos = signPhotosSwitch,
            signVideos = signVideosSwitch,
            status = statusText,
            config = listOf(keyLabel, keySpinner, signPhotosSwitch, signVideosSwitch),
            keysFailed = keysFailedText
        )

        // Load initial settings and signing keys
        lifecycleScope.launch {
            populateUi { showMediaSigningSwitches() }
            val settings = mediaSigningRepo.getSettings()

            // Populate key spinner with signing-type keys. The alias lookup
            // asks the Keystore, so it runs off the main thread.
            val signingKeys = readStoredData("SettingsActivity", {
                val keys = mediaSigningKeys(keyDao.getAll())
                withContext(Dispatchers.IO) {
                    val keystoreManager = KeystoreManager(applicationContext)
                    keysUnderGeneralAlias(keys) {
                        keystoreManager.keyRowAlias(it.keyId, it.keyType, it.publicKeyDer)
                    }
                }
            }) {
                mediaSigningViews?.showKeysUnread()
                return@launch
            }
            val keyNames = signingKeys.map { "${it.label.ifEmpty { it.keyId }} (${it.algorithm})" }
            val keyIds = signingKeys.map { it.keyId }

            if (keyNames.isNotEmpty()) {
                keySpinner.adapter = ArrayAdapter(
                    this@SettingsActivity,
                    android.R.layout.simple_spinner_dropdown_item,
                    keyNames
                )
                // Select current key
                val selectedIndex = keyIds.indexOf(settings.signingKeyId)
                if (selectedIndex >= 0) keySpinner.setSelection(selectedIndex)

                keySpinner.onItemSelectedListener = object : AdapterView.OnItemSelectedListener {
                    override fun onItemSelected(parent: AdapterView<*>?, view: View?, position: Int, id: Long) {
                        lifecycleScope.launch {
                            mediaSigningRepo.setSigningKeyId(keyIds[position])
                        }
                    }
                    override fun onNothingSelected(parent: AdapterView<*>?) {}
                }
            }
        }

        // Each STARTED collects anew, which also reads the access and the
        // notification state again: the user can change both elsewhere.
        lifecycleScope.launch {
            lifecycle.repeatOnLifecycle(Lifecycle.State.STARTED) {
                combine(mediaSigningRepo.settingsFlow, mediaSigningRepo.pausedSinceFlow) { _, _ -> }
                    .collect { showMediaSigningStatus() }
            }
        }

        // Auto-sign toggle listener. The load coroutine above assigns isChecked
        // after this listener exists, so without the guard every visit to
        // Settings re-fires it: it rewrites the setting, logs a settings-changed
        // audit row, and asks for access the user never touched.
        autoSignSwitch.setOnCheckedChangeListener { _, isChecked ->
            if (isInitializing) return@setOnCheckedChangeListener
            lifecycleScope.launch {
                mediaSigningRepo.setAutoSignEnabled(isChecked)
                mediaSigningViews?.showConfig(isChecked)
                if (isChecked) {
                    requestMediaAccess()
                } else {
                    MediaSigningService.stop(this@SettingsActivity)
                }
            }
        }

        signPhotosSwitch.setOnCheckedChangeListener { _, isChecked ->
            if (isInitializing) return@setOnCheckedChangeListener
            lifecycleScope.launch {
                mediaSigningRepo.setSignPhotos(isChecked)
                if (isChecked) requestMediaAccess()
            }
        }

        signVideosSwitch.setOnCheckedChangeListener { _, isChecked ->
            if (isInitializing) return@setOnCheckedChangeListener
            lifecycleScope.launch {
                mediaSigningRepo.setSignVideos(isChecked)
                if (isChecked) requestMediaAccess()
            }
        }

        cardContent.addView(contentPadding)
        card.addView(cardContent)
        parent.addView(card)
    }

    /** The Media Signing controls that follow the stored settings and the access. */
    private class MediaSigningViews(
        val autoSign: MaterialSwitch,
        val signPhotos: MaterialSwitch,
        val signVideos: MaterialSwitch,
        val status: TextView,
        val config: List<View>,
        val keysFailed: TextView
    ) {
        private var keysUnread = false

        /** The key and the type switches show only while auto-sign is on. */
        fun showConfig(enabled: Boolean) {
            val visibility = if (enabled) View.VISIBLE else View.GONE
            config.forEach { it.visibility = visibility }
            keysFailed.visibility = if (enabled && keysUnread) View.VISIBLE else View.GONE
        }

        /** The keys could not be read: says so while the key selection shows. */
        fun showKeysUnread() {
            keysUnread = true
            showConfig(autoSign.isChecked)
        }
    }

    /** Sets the switches from the store; call it inside [populateUi], so their listeners do not fire. */
    private suspend fun showMediaSigningSwitches() =
        showMediaSigningSwitches(mediaSigningSettingsRepository.getSettings())

    /** Sets the switches to [settings] without suspending; call it inside [populateUi] as well. */
    private fun showMediaSigningSwitches(settings: MediaSigningSettingsData) {
        mediaSigningViews?.apply {
            autoSign.isChecked = settings.autoSignEnabled
            signPhotos.isChecked = settings.signPhotos
            signVideos.isChecked = settings.signVideos
            showConfig(settings.autoSignEnabled)
        }
    }

    /**
     * Asks for the access the types that are on need, if auto-sign is on. The
     * request returns at once when everything is granted already, so
     * [onMediaAccessAnswered] is the one place that starts the service.
     */
    private suspend fun requestMediaAccess() {
        val settings = mediaSigningSettingsRepository.getSettings()
        if (!settings.autoSignEnabled) return
        mediaAccessRequest.launch(
            MediaAccess.permissionsToRequest(
                Build.VERSION.SDK_INT,
                photos = CaptureType.PHOTO.isOn(settings),
                videos = CaptureType.VIDEO.isOn(settings)
            )
        )
    }

    /**
     * Applies the answer to [requestMediaAccess], from the stored settings and
     * the access the app really has now: this screen may have been recreated
     * meanwhile. A type without full access is switched off; when no type has
     * it, auto-sign is. [interrupted] means the system closed the request
     * without an answer, which switches nothing off.
     */
    private suspend fun onMediaAccessAnswered(interrupted: Boolean) {
        val repository = mediaSigningSettingsRepository
        val settings = repository.getSettings()
        if (!settings.autoSignEnabled) return
        val enabled = CaptureType.entries.filter { it.isOn(settings) }
        val refused = enabled.filter { MediaAccess.access(this, it) != MediaAccess.Level.FULL }
        if (refused.isNotEmpty() && interrupted) {
            showMediaSigningStatus()
            return
        }
        if (refused.isNotEmpty() && refused.size == enabled.size) {
            repository.setAutoSignEnabled(false)
            MediaSigningService.stop(this)
        } else {
            if (CaptureType.PHOTO in refused) repository.setSignPhotos(false)
            if (CaptureType.VIDEO in refused) repository.setSignVideos(false)
            MediaSigningService.start(this)
        }
        // Read before the pass: the controls take input while this waits.
        val stored = repository.getSettings()
        populateUi { showMediaSigningSwitches(stored) }
        // The access may be all that changed, and no flow reports that.
        showMediaSigningStatus()
        if (refused.isNotEmpty()) explainRefusedAccess(refused, autoSignOff = refused.size == enabled.size)
    }

    /** Says what was refused and what that switched off, with the way to the system's settings of the app. */
    private fun explainRefusedAccess(refused: List<CaptureType>, autoSignOff: Boolean) {
        val refusal = getString(
            when {
                autoSignOff -> R.string.settings_media_access_refused_all
                CaptureType.PHOTO in refused -> R.string.settings_media_access_refused_photos
                else -> R.string.settings_media_access_refused_videos
            }
        )
        val partial = refused.any { MediaAccess.access(this, it) == MediaAccess.Level.PARTIAL }
        MaterialAlertDialogBuilder(this)
            .setTitle(R.string.settings_media_access_refused_title)
            .setMessage(
                if (partial) "$refusal\n\n${getString(R.string.settings_media_access_partial)}" else refusal
            )
            .setPositiveButton(R.string.settings_media_access_open_settings) { _, _ ->
                startActivity(
                    Intent(
                        Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
                        Uri.fromParts("package", packageName, null)
                    )
                )
            }
            .setNegativeButton(android.R.string.cancel, null)
            .showCounted()
    }

    /** Shows the [mediaSigningStatus] line, from the store and the access as they are now. */
    private suspend fun showMediaSigningStatus() {
        val status = mediaSigningStatus(
            settings = mediaSigningSettingsRepository.getSettings(),
            pausedSince = mediaSigningSettingsRepository.pausedSince(),
            notificationsOn = MediaSigningService.notificationsOn(this),
            access = { MediaAccess.access(this, it) }
        )
        val view = mediaSigningViews?.status ?: return
        view.visibility = if (status == null) View.GONE else View.VISIBLE
        view.text = when (status) {
            null -> ""
            MediaSigningStatus.AccessMissing -> getString(R.string.settings_media_signing_status_access)
            is MediaSigningStatus.Paused -> getString(
                R.string.settings_media_signing_status_paused,
                DateFormat.getDateTimeInstance(DateFormat.MEDIUM, DateFormat.SHORT).format(Date(status.sinceMillis))
            )
            MediaSigningStatus.NotificationsOff -> getString(R.string.settings_media_signing_status_notifications)
        }
        if (status == MediaSigningStatus.AccessMissing) {
            view.setOnClickListener { lifecycleScope.launch { requestMediaAccess() } }
        } else {
            view.setOnClickListener(null)
            view.isClickable = false
        }
    }

    // -------------------------------------------------------------------------
    // Connectivity Section
    // -------------------------------------------------------------------------

    /**
     * Builds the Connectivity settings section.
     * Contains USB HSM configuration.
     */
    private fun buildConnectivitySection(parent: LinearLayout) {
        val card = PremiumCardFactory.createElevatedCard(this).apply {
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
            ).apply {
                setMargins(dp(4), dp(6), dp(4), dp(18))
            }
        }
        PremiumCardFactory.setNonInteractive(card)

        val cardContent = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
        }

        // Gradient header
        cardContent.addView(createSectionHeader(
            iconRes = R.drawable.ic_usb,
            title = getString(R.string.settings_section_connectivity),
            description = getString(R.string.settings_section_connectivity_desc)
        ))

        val contentPadding = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(16), dp(12), dp(16), dp(16))
        }

        // --- Native USB Mode (primary) ---
        contentPadding.addView(createExplanationText(getString(R.string.explain_usb_native)))

        contentPadding.addView(createSettingRowWithSwitch(
            title = getString(R.string.settings_usb_native_title),
            description = getString(R.string.settings_usb_native_description)
        ).also { (row, switch) ->
            switchUsbNative = switch
            switch.setOnCheckedChangeListener { _, isChecked ->
                if (isInitializing) return@setOnCheckedChangeListener
                lifecycleScope.launch {
                    try {
                        usbHsmSettingsRepository.setNativeUsbEnabled(isChecked)
                    } catch (e: PolicyLockedException) {
                        // Refused and audited; show the enforced value again
                        // without writing it over the user's stored choice.
                        populateUi { switch.isChecked = false }
                    }
                }
            }
        }.first)

        // --- Developer Options (collapsed; holds the ADB/TCP transport) ---
        contentPadding.addView(createDivider())

        val developerOptionsContainer = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            visibility = View.GONE
        }
        developerOptionsContainer.addView(createExplanationText(getString(R.string.explain_usb_tcp)))

        developerOptionsContainer.addView(createSettingRowWithSwitch(
            title = getString(R.string.settings_usb_tcp_title),
            description = getString(R.string.settings_usb_tcp_description)
        ).also { (_, switch) ->
            switchTcpHsm = switch
            switch.setOnCheckedChangeListener { _, isChecked ->
                if (isInitializing) return@setOnCheckedChangeListener
                lifecycleScope.launch {
                    try {
                        usbHsmSettingsRepository.setTcpHsmEnabled(isChecked)
                    } catch (e: PolicyLockedException) {
                        // Refused and audited; show the enforced value again
                        // without writing it over the user's stored choice.
                        populateUi { switch.isChecked = false }
                    }
                }
            }
        }.first)

        contentPadding.addView(createDisclosureHeader(
            title = getString(R.string.settings_developer_options),
            description = getString(R.string.settings_developer_options_desc),
            content = developerOptionsContainer
        ))
        contentPadding.addView(developerOptionsContainer)

        cardContent.addView(contentPadding)
        card.addView(cardContent)
        parent.addView(card)
    }

    // -------------------------------------------------------------------------
    // PIN Management Section
    // -------------------------------------------------------------------------

    /**
     * Builds the PIN Management settings section with gradient header.
     * Displays SO PIN and User PIN status and provides a button to launch
     * the full PIN management activity.
     */
    private fun buildPinManagementSection(parent: LinearLayout) {
        val card = PremiumCardFactory.createElevatedCard(this).apply {
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
            ).apply {
                setMargins(dp(4), dp(6), dp(4), dp(18))
            }
        }
        PremiumCardFactory.setNonInteractive(card)

        val cardContent = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
        }

        // Gradient header
        cardContent.addView(createSectionHeader(
            iconRes = R.drawable.ic_lock,
            title = "PIN Management",
            description = "SO PIN & User PIN lifecycle management"
        ))

        val contentPadding = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(16), dp(12), dp(16), dp(16))
        }

        // Explanation
        contentPadding.addView(createExplanationText(
            "Manage Security Officer (SO) and User PINs following the PKCS#11 security model. " +
            "The SO PIN is used for administrative operations; the User PIN protects daily usage."
        ))

        // SO PIN status row
        val soPinStatus = TextView(this).apply {
            text = "SO PIN: Loading..."
            setTextAppearance(com.google.android.material.R.style.TextAppearance_Material3_BodyMedium)
            setPadding(0, dp(8), 0, dp(4))
        }
        soPinStatusText = soPinStatus
        contentPadding.addView(soPinStatus)

        // User PIN status row
        val userPinStatus = TextView(this).apply {
            text = "User PIN: Loading..."
            setTextAppearance(com.google.android.material.R.style.TextAppearance_Material3_BodyMedium)
            setPadding(0, dp(4), 0, dp(12))
        }
        userPinStatusText = userPinStatus
        contentPadding.addView(userPinStatus)

        // Manage PINs button
        val managePinsButton = com.google.android.material.button.MaterialButton(
            this, null, com.google.android.material.R.attr.materialButtonOutlinedStyle
        ).apply {
            text = "Manage PINs"
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
            ).apply { topMargin = dp(4) }
            setOnClickListener {
                startActivity(Intent(this@SettingsActivity, PinManagementActivity::class.java))
            }
        }
        contentPadding.addView(managePinsButton)

        cardContent.addView(contentPadding)
        card.addView(cardContent)
        parent.addView(card)

        // Load current PIN status asynchronously
        lifecycleScope.launch {
            val pinSettings = pinSettingsRepository.getSettings()
            soPinStatusText?.text = "SO PIN: ${if (pinSettings.soPinSet) "Set" else "Not Set"}"
            userPinStatusText?.text = "User PIN: ${if (pinSettings.userPinSet) "Set" else "Not Set"}"
        }
    }

    // -------------------------------------------------------------------------
    // App Lock Section
    // -------------------------------------------------------------------------

    /**
     * Builds the App lock section: the idle timeout (1 to 60 minutes, picked
     * in a dialog) and the lock-on-screen-off switch. Both write through
     * [AppLockSettingsRepository], which audits each change; the running lock
     * machine follows the stored values (`XKeyApplication`). The controls show
     * the values in force: an organization's idle cap is the picker's maximum,
     * and a forced screen-off lock or seal on restart shows on and cannot be
     * changed. The seal timeout button keeps the user's own value. Under each
     * control the organization sets, a line says so ([appLockControls]).
     */
    private fun buildAppLockSection(parent: LinearLayout) {
        val repository = AppLockSettingsRepository(this)
        val card = PremiumCardFactory.createElevatedCard(this).apply {
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
            ).apply {
                setMargins(dp(4), dp(6), dp(4), dp(18))
            }
        }
        PremiumCardFactory.setNonInteractive(card)

        val cardContent = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
        }
        cardContent.addView(createSectionHeader(
            iconRes = R.drawable.ic_lock,
            title = getString(R.string.app_lock_settings_title),
            description = getString(R.string.app_lock_settings_desc)
        ))

        val contentPadding = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(16), dp(12), dp(16), dp(16))
        }
        contentPadding.addView(createExplanationText(getString(R.string.app_lock_settings_explain)))

        var current = AppLockSettingsData()
        var controls = appLockControls(current.effective(null))
        val timeoutButton = com.google.android.material.button.MaterialButton(
            this, null, com.google.android.material.R.attr.materialButtonOutlinedStyle
        ).apply {
            text = timeoutLabel(current.idleTimeoutMinutes)
            isEnabled = false
            setOnClickListener { pickIdleTimeout(controls.idleMinutes, controls.idleMax, repository) }
        }
        val timeoutRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = android.view.Gravity.CENTER_VERTICAL
            setPadding(0, dp(8), 0, dp(8))
            addView(TextView(this@SettingsActivity).apply {
                text = getString(R.string.app_lock_idle_timeout_title)
                setTextAppearance(com.google.android.material.R.style.TextAppearance_Material3_BodyMedium)
                layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
            })
            addView(timeoutButton)
        }
        contentPadding.addView(timeoutRow)
        val idleMark = addOrganizationMark(contentPadding)

        val (screenOffRow, screenOffSwitch) = createSettingRowWithSwitch(
            title = getString(R.string.app_lock_screen_off_title),
            description = getString(R.string.app_lock_screen_off_desc)
        )
        screenOffSwitch.isEnabled = false
        var showing = false
        screenOffSwitch.setOnCheckedChangeListener { _, isChecked ->
            if (showing) return@setOnCheckedChangeListener
            lifecycleScope.launch { repository.updateLockOnScreenOff(isChecked) }
        }
        contentPadding.addView(screenOffRow)
        val screenOffMark = addOrganizationMark(contentPadding)

        val sealTimeoutButton = com.google.android.material.button.MaterialButton(
            this, null, com.google.android.material.R.attr.materialButtonOutlinedStyle
        ).apply {
            text = sealTimeoutLabel(current.sealTimeoutHours)
            isEnabled = false
            setOnClickListener { pickSealTimeout(current.sealTimeoutHours, repository) }
        }
        contentPadding.addView(LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = android.view.Gravity.CENTER_VERTICAL
            setPadding(0, dp(8), 0, dp(8))
            addView(TextView(this@SettingsActivity).apply {
                text = getString(R.string.app_seal_timeout_title)
                setTextAppearance(com.google.android.material.R.style.TextAppearance_Material3_BodyMedium)
                layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
            })
            addView(sealTimeoutButton)
        })
        val sealTimeoutMark = addOrganizationMark(contentPadding)

        val (sealOnRebootRow, sealOnRebootSwitch) = createSettingRowWithSwitch(
            title = getString(R.string.app_seal_on_reboot_title),
            description = getString(R.string.app_seal_on_reboot_desc)
        )
        sealOnRebootSwitch.isEnabled = false
        sealOnRebootSwitch.setOnCheckedChangeListener { _, isChecked ->
            if (showing) return@setOnCheckedChangeListener
            lifecycleScope.launch { repository.updateSealOnReboot(isChecked) }
        }
        contentPadding.addView(sealOnRebootRow)
        val sealOnRebootMark = addOrganizationMark(contentPadding)
        val requestsMark = addOrganizationMark(contentPadding)

        cardContent.addView(contentPadding)
        card.addView(cardContent)
        parent.addView(card)

        lifecycleScope.launch {
            repository.effectiveSettingsFlow.collect { effective ->
                val settings = effective.user
                current = settings
                controls = appLockControls(effective)
                timeoutButton.text = timeoutLabel(controls.idleMinutes)
                timeoutButton.isEnabled = true
                showing = true
                screenOffSwitch.isChecked = controls.screenOffChecked
                sealOnRebootSwitch.isChecked = controls.sealOnRebootChecked
                showing = false
                screenOffSwitch.isEnabled = controls.screenOffEnabled
                sealTimeoutButton.text = sealTimeoutLabel(settings.sealTimeoutHours)
                sealTimeoutButton.isEnabled = true
                sealOnRebootSwitch.isEnabled = controls.sealOnRebootEnabled

                idleMark.visibility = visibleIf(controls.idleSetByOrganization)
                screenOffMark.visibility = visibleIf(controls.screenOffSetByOrganization)
                controls.policySealTime?.let { sealTimeoutMark.text = policySealTimeLabel(it) }
                sealTimeoutMark.visibility = visibleIf(controls.sealTimeoutSetByOrganization)
                sealOnRebootMark.visibility = visibleIf(controls.sealOnRebootSetByOrganization)
                requestsMark.setText(
                    if (controls.requestsAllowedWhileLocked) R.string.app_lock_requests_allowed
                    else R.string.app_lock_requests_not_allowed
                )
                requestsMark.visibility = visibleIf(controls.requestsSetByOrganization)
            }
        }
    }

    /** Adds a hidden "set by your organization" line to [parent]. */
    private fun addOrganizationMark(parent: LinearLayout): TextView =
        createExplanationText(getString(R.string.app_lock_set_by_organization)).also {
            it.visibility = View.GONE
            parent.addView(it)
        }

    private fun visibleIf(shown: Boolean): Int = if (shown) View.VISIBLE else View.GONE

    private fun policySealTimeLabel(time: SealTime): String = resources.getQuantityString(
        if (time.inHours) R.plurals.app_seal_timeout_by_organization_hours
        else R.plurals.app_seal_timeout_by_organization_minutes,
        time.count,
        time.count
    )

    private fun timeoutLabel(minutes: Int): String =
        resources.getQuantityString(R.plurals.app_lock_idle_timeout_minutes, minutes, minutes)

    private fun sealTimeoutLabel(hours: Int?): String =
        if (hours == null) getString(R.string.app_seal_timeout_off)
        else resources.getQuantityString(R.plurals.app_seal_timeout_hours, hours, hours)

    /** Asks for a seal timeout of 1 to 24 hours, or off, and stores the choice. */
    private fun pickSealTimeout(currentHours: Int?, repository: AppLockSettingsRepository) {
        val max = AppLockSettingsData.MAX_SEAL_TIMEOUT_HOURS
        val picker = android.widget.NumberPicker(this).apply {
            minValue = 0
            maxValue = max
            displayedValues = Array(max + 1) { sealTimeoutLabel(it.takeIf { h -> h > 0 }) }
            value = currentHours ?: 0
            wrapSelectorWheel = false
        }
        MaterialAlertDialogBuilder(this)
            .setTitle(R.string.app_seal_timeout_dialog_title)
            .setView(picker)
            .setPositiveButton(android.R.string.ok) { _, _ ->
                picker.clearFocus()
                val hours = picker.value.takeIf { it > 0 }
                lifecycleScope.launch { repository.updateSealTimeout(hours) }
            }
            .setNegativeButton(android.R.string.cancel, null)
            .showCounted()
    }

    /**
     * Asks for an idle timeout of 1 to [maxMinutes] minutes (60, or the
     * organization's cap) and stores the choice.
     */
    private fun pickIdleTimeout(currentMinutes: Int, maxMinutes: Int, repository: AppLockSettingsRepository) {
        val picker = android.widget.NumberPicker(this).apply {
            minValue = AppLockMachine.MIN_IDLE_TIMEOUT_MINUTES
            maxValue = maxMinutes
            value = currentMinutes.coerceAtMost(maxMinutes)
            wrapSelectorWheel = false
        }
        MaterialAlertDialogBuilder(this)
            .setTitle(R.string.app_lock_idle_timeout_dialog_title)
            .setView(picker)
            .setPositiveButton(android.R.string.ok) { _, _ ->
                picker.clearFocus()
                val minutes = picker.value
                lifecycleScope.launch { repository.updateIdleTimeout(minutes) }
            }
            .setNegativeButton(android.R.string.cancel, null)
            .showCounted()
    }

    // -------------------------------------------------------------------------
    // UI Helper Methods
    // -------------------------------------------------------------------------

    /**
     * Creates a gradient section header with icon, title, and description.
     */
    private fun createSectionHeader(iconRes: Int, title: String, description: String): LinearLayout {
        val headerContainer = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = android.view.Gravity.CENTER_VERTICAL
            setPadding(dp(16), dp(14), dp(16), dp(14))

            // Apply gradient background
            val primaryColor = UIHelpers.resolveThemeColor(this@SettingsActivity, androidx.appcompat.R.attr.colorPrimary)
            val primaryContainerColor = UIHelpers.resolveThemeColor(this@SettingsActivity, com.google.android.material.R.attr.colorPrimaryContainer)
            background = GradientDrawable(
                GradientDrawable.Orientation.LEFT_RIGHT,
                intArrayOf(UIHelpers.applyAlpha(primaryColor, 0.15f), UIHelpers.applyAlpha(primaryContainerColor, 0.3f))
            ).apply {
                cornerRadii = floatArrayOf(dp(16f), dp(16f), dp(16f), dp(16f), 0f, 0f, 0f, 0f)
            }
        }

        // Icon
        val icon = ImageView(this).apply {
            setImageResource(iconRes)
            layoutParams = LinearLayout.LayoutParams(dp(28), dp(28)).apply {
                marginEnd = dp(16)
            }
            imageTintList = android.content.res.ColorStateList.valueOf(
                UIHelpers.resolveThemeColor(this@SettingsActivity, androidx.appcompat.R.attr.colorPrimary)
            )
        }
        headerContainer.addView(icon)

        // Text column
        val textColumn = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
        }
        textColumn.addView(TextView(this).apply {
            text = title
            setTextAppearance(com.google.android.material.R.style.TextAppearance_Material3_TitleMedium)
            setTextColor(UIHelpers.resolveThemeColor(this@SettingsActivity, com.google.android.material.R.attr.colorOnSurface))
        })
        textColumn.addView(TextView(this).apply {
            text = description
            setTextAppearance(com.google.android.material.R.style.TextAppearance_Material3_BodySmall)
            setTextColor(UIHelpers.resolveThemeColor(this@SettingsActivity, com.google.android.material.R.attr.colorOnSurfaceVariant))
        })
        headerContainer.addView(textColumn)

        return headerContainer
    }

    /**
     * Creates a setting row with title, description, and toggle switch.
     * Returns a Pair of (row layout, switch reference).
     */
    private fun createSettingRowWithSwitch(
        title: String,
        description: String?,
        compact: Boolean = false
    ): Pair<LinearLayout, MaterialSwitch> {
        val row = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = android.view.Gravity.CENTER_VERTICAL
            setPadding(0, if (compact) dp(4) else dp(8), 0, if (compact) dp(4) else dp(8))
        }

        val textColumn = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
        }
        textColumn.addView(TextView(this).apply {
            text = title
            setTextAppearance(com.google.android.material.R.style.TextAppearance_Material3_BodyMedium)
        })
        if (description != null) {
            textColumn.addView(TextView(this).apply {
                text = description
                setTextAppearance(com.google.android.material.R.style.TextAppearance_Material3_BodySmall)
                setTextColor(UIHelpers.resolveThemeColor(this@SettingsActivity, com.google.android.material.R.attr.colorOnSurfaceVariant))
            })
        }
        row.addView(textColumn)

        val switch = MaterialSwitch(this).apply {
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
            ).apply { marginStart = dp(16) }
        }
        row.addView(switch)

        return Pair(row, switch)
    }

    /**
     * Creates a clickable disclosure header that expands and collapses [content].
     *
     * [content] must already be `GONE`: the disclosure starts closed, so what it
     * hides is opt-in rather than merely discouraged by the prose beside it.
     */
    private fun createDisclosureHeader(
        title: String,
        description: String,
        content: View
    ): LinearLayout {
        val chevron = ImageView(this).apply {
            setImageResource(R.drawable.ic_expand_more)
            layoutParams = LinearLayout.LayoutParams(dp(24), dp(24)).apply {
                marginStart = dp(16)
            }
            imageTintList = android.content.res.ColorStateList.valueOf(
                UIHelpers.resolveThemeColor(
                    this@SettingsActivity,
                    com.google.android.material.R.attr.colorOnSurfaceVariant
                )
            )
        }

        val textColumn = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
        }
        textColumn.addView(TextView(this).apply {
            text = title
            setTextAppearance(com.google.android.material.R.style.TextAppearance_Material3_LabelLarge)
            setTextColor(
                UIHelpers.resolveThemeColor(
                    this@SettingsActivity,
                    androidx.appcompat.R.attr.colorPrimary
                )
            )
        })
        textColumn.addView(TextView(this).apply {
            text = description
            setTextAppearance(com.google.android.material.R.style.TextAppearance_Material3_BodySmall)
            setTextColor(
                UIHelpers.resolveThemeColor(
                    this@SettingsActivity,
                    com.google.android.material.R.attr.colorOnSurfaceVariant
                )
            )
        })

        return LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = android.view.Gravity.CENTER_VERTICAL
            isClickable = true
            isFocusable = true
            setPadding(0, dp(8), 0, dp(8))
            addView(textColumn)
            addView(chevron)
            contentDescription = title
            setOnClickListener {
                val expanded = content.visibility != View.VISIBLE
                content.visibility = if (expanded) View.VISIBLE else View.GONE
                chevron.rotation = if (expanded) 180f else 0f
            }
        }
    }

    /**
     * Creates a subsection label.
     */
    /**
     * Shows only what the selected authority needs: the endpoint for xkms, the
     * subject and generation controls for this phone's own CA, neither when
     * nothing signs.
     */
    private fun applyCASourceVisibility(source: CertificateAuthoritySource) {
        val local = source == CertificateAuthoritySource.THIS_DEVICE
        caUrlContainer?.visibility =
            if (source == CertificateAuthoritySource.XKMS) View.VISIBLE else View.GONE
        caSubjectContainer?.visibility = if (local) View.VISIBLE else View.GONE
        caGenerationContainer?.visibility = if (local) View.VISIBLE else View.GONE
    }

    private fun createSubsectionLabel(text: String): TextView {
        return TextView(this).apply {
            this.text = text
            setTextAppearance(com.google.android.material.R.style.TextAppearance_Material3_LabelLarge)
            setTextColor(UIHelpers.resolveThemeColor(this@SettingsActivity, androidx.appcompat.R.attr.colorPrimary))
            setPadding(0, dp(8), 0, dp(4))
        }
    }

    /**
     * Creates a radio option with description.
     */
    private fun createRadioOption(text: String, description: String, isChecked: Boolean = false): RadioButton {
        return RadioButton(this).apply {
            id = View.generateViewId()
            // The description goes on the button's own second line rather than a
            // sibling TextView: a RadioButton has to stay a direct child of the
            // RadioGroup for mutual exclusivity to work. It was previously
            // accepted and silently dropped, so every settings_*_description
            // string on this screen was invisible.
            this.text = if (description.isBlank()) {
                text
            } else {
                SpannableStringBuilder(text).apply {
                    append("\n")
                    val start = length
                    append(description)
                    setSpan(RelativeSizeSpan(0.8f), start, length, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
                    setSpan(
                        ForegroundColorSpan(
                            UIHelpers.resolveThemeColor(
                                this@SettingsActivity,
                                com.google.android.material.R.attr.colorOnSurfaceVariant
                            )
                        ),
                        start, length, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE
                    )
                }
            }
            this.isChecked = isChecked
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
            )
        }
    }

    /**
     * Creates a visual divider.
     */
    private fun createDivider(): View {
        return View(this).apply {
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                dp(1)
            ).apply {
                topMargin = dp(16)
                bottomMargin = dp(16)
            }
            setBackgroundColor(UIHelpers.resolveThemeColor(this@SettingsActivity, com.google.android.material.R.attr.colorOutlineVariant))
        }
    }

    /**
     * Creates a security info banner.
     */
    private fun createSecurityInfoBanner(message: String): LinearLayout {
        val banner = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            setPadding(dp(12), dp(12), dp(12), dp(12))
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
            ).apply { topMargin = dp(16) }
            background = UIHelpers.createRoundedDrawable(
                UIHelpers.resolveThemeColor(this@SettingsActivity, com.google.android.material.R.attr.colorTertiaryContainer),
                UIHelpers.dpToPx(this@SettingsActivity, 12f)
            )
        }

        val icon = ImageView(this).apply {
            setImageResource(R.drawable.ic_shield)
            layoutParams = LinearLayout.LayoutParams(dp(20), dp(20)).apply {
                marginEnd = dp(12)
            }
            imageTintList = android.content.res.ColorStateList.valueOf(
                UIHelpers.resolveThemeColor(this@SettingsActivity, com.google.android.material.R.attr.colorOnTertiaryContainer)
            )
        }
        banner.addView(icon)

        banner.addView(TextView(this).apply {
            text = message
            setTextAppearance(com.google.android.material.R.style.TextAppearance_Material3_BodySmall)
            setTextColor(UIHelpers.resolveThemeColor(this@SettingsActivity, com.google.android.material.R.attr.colorOnTertiaryContainer))
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
        })

        return banner
    }

    /**
     * Creates a method section with checkbox and expandable config container.
     * Returns a Triple of (section view, checkbox, config container).
     * The caller must add the section to the parent layout.
     */
    private fun createMethodSection(
        methodName: String,
        description: String,
        onCheckedChange: (Boolean) -> Unit
    ): Triple<LinearLayout, CheckBox, LinearLayout> {
        val section = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(0, dp(4), 0, dp(4))
        }

        val checkbox = CheckBox(this).apply {
            text = methodName
            setTextAppearance(com.google.android.material.R.style.TextAppearance_Material3_BodyMedium)
        }
        section.addView(checkbox)

        section.addView(TextView(this).apply {
            text = description
            setTextAppearance(com.google.android.material.R.style.TextAppearance_Material3_BodySmall)
            setTextColor(UIHelpers.resolveThemeColor(this@SettingsActivity, com.google.android.material.R.attr.colorOnSurfaceVariant))
            setPadding(dp(32), 0, 0, dp(4))
        })

        val configContainer = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(32), dp(8), 0, dp(8))
            visibility = View.GONE
        }
        section.addView(configContainer)

        checkbox.setOnCheckedChangeListener { _, isChecked ->
            onCheckedChange(isChecked)
        }

        return Triple(section, checkbox, configContainer)
    }

    /**
     * Creates a labeled EditText.
     */
    private fun createLabeledEditText(label: String, hint: String): EditText {
        return EditText(this).apply {
            // The label was accepted and dropped, leaving the DANE, SPKI and
            // Direct server-URL fields sharing one identical placeholder and no
            // way to tell them apart — on screen or through a screen reader.
            this.hint = if (hint.isBlank()) label else "$label ($hint)"
            contentDescription = label
            inputType = android.text.InputType.TYPE_CLASS_TEXT
            setSingleLine(true)
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
            ).apply { bottomMargin = dp(8) }
        }
    }

    /**
     * Creates an italic explanation text styled for user-friendly descriptions.
     */
    private fun createExplanationText(text: String): TextView {
        return TextView(this).apply {
            this.text = text
            setTextAppearance(com.google.android.material.R.style.TextAppearance_Material3_BodySmall)
            setTextColor(UIHelpers.resolveThemeColor(this@SettingsActivity, com.google.android.material.R.attr.colorOnSurfaceVariant))
            setTypeface(typeface, Typeface.ITALIC)
            setPadding(0, dp(4), 0, dp(8))
        }
    }

    /**
     * Creates a labeled EditText for CA subject fields with focus-lost saving.
     */
    private fun createCASubjectField(label: String, hint: String): EditText {
        return EditText(this).apply {
            this.hint = "$label ($hint)"
            inputType = android.text.InputType.TYPE_CLASS_TEXT
            setSingleLine(true)
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
            ).apply { bottomMargin = dp(4) }
            setOnFocusChangeListener { _, hasFocus ->
                if (!hasFocus && !isInitializing) saveCurrentCASubjectConfig()
            }
        }
    }

    /**
     * The number of days the certificates of a desktop's TPM keys are valid:
     * the label, the field, a helper line and the text shown after a refused
     * entry. The field has a parent of its own, so the "Set by your
     * organisation" line lands directly under it.
     */
    private fun createTpmCertificateDaysSection(): LinearLayout = LinearLayout(this).apply {
        orientation = LinearLayout.VERTICAL
        setPadding(0, dp(12), 0, 0)
        val title = getString(R.string.settings_tpm_certificate_days_title)
        addView(createSubsectionLabel(title))
        addView(EditText(this@SettingsActivity).apply {
            hint = title
            // A number keyboard without its filter: the filter would turn a
            // pasted "1.5" into 15, which must be refused instead.
            inputType = android.text.InputType.TYPE_CLASS_TEXT
            setRawInputType(android.text.InputType.TYPE_CLASS_NUMBER)
            setSingleLine(true)
            imeOptions = android.view.inputmethod.EditorInfo.IME_ACTION_DONE
            setOnEditorActionListener { _, _, _ ->
                if (!isInitializing) saveTpmCertificateDays()
                false
            }
            setOnFocusChangeListener { _, hasFocus ->
                when {
                    isInitializing -> Unit
                    hasFocus -> tpmCertificateDaysError?.visibility = View.GONE
                    else -> saveTpmCertificateDays()
                }
            }
            editTextTpmCertificateDays = this
        })
        addView(TextView(this@SettingsActivity).apply {
            text = getString(R.string.settings_tpm_certificate_days_error)
            setTextAppearance(com.google.android.material.R.style.TextAppearance_Material3_BodySmall)
            setTextColor(UIHelpers.resolveThemeColor(this@SettingsActivity, androidx.appcompat.R.attr.colorError))
            accessibilityLiveRegion = View.ACCESSIBILITY_LIVE_REGION_POLITE
            visibility = View.GONE
            tpmCertificateDaysError = this
        })
        addView(createExplanationText(getString(R.string.settings_tpm_certificate_days_desc)))
    }

    /**
     * Stores the number of days the user entered. An empty entry and one that
     * is not a whole number from 1 to [Int.MAX_VALUE] store nothing, and the
     * field shows the value in force again; only the second is an error.
     */
    private fun saveTpmCertificateDays() {
        val field = editTextTpmCertificateDays ?: return
        val entry = field.text.toString().trim()
        // Nothing entered. An error stays: the refused entry was replaced by this value.
        if (entry == tpmCertificateDaysInForce.toString()) return
        val days = entry.toIntOrNull()?.takeIf { it >= 1 }
        tpmCertificateDaysError?.visibility =
            if (days == null && entry.isNotEmpty()) View.VISIBLE else View.GONE
        if (days != null && days != tpmCertificateDaysInForce) {
            tpmCertificateDaysInForce = days
            val repository = trustedComputingSettingsRepository
            storeEntry(
                write = {
                    try {
                        repository.updateTpmCertificateDays(days)
                        days
                    } catch (e: PolicyLockedException) {
                        // Refused and audited: the policy's value is the one in force.
                        repository.getSettings().tpmCertificateDays
                    }
                },
                stored = { inForce ->
                    tpmCertificateDaysStored = inForce
                    if (inForce != days) showTpmCertificateDays(inForce)
                },
                // A later entry has a write of its own, which decides what is shown.
                failed = {
                    if (tpmCertificateDaysInForce == days) showTpmCertificateDays(tpmCertificateDaysStored)
                }
            )
        }
        field.setText(tpmCertificateDaysInForce.toString())
    }

    /**
     * Shows [days] as the number of days in force. What the user is typing
     * stays, unless the policy locks the field.
     */
    private fun showTpmCertificateDays(days: Int) {
        val field = editTextTpmCertificateDays ?: return
        val typing = field.hasFocus() && field.text.toString() != tpmCertificateDaysInForce.toString()
        tpmCertificateDaysInForce = days
        tpmCertificateDaysStored = days
        if (!typing || field in policyLockedViews) field.setText(days.toString())
    }

    /**
     * Converts dp to pixels.
     */
    private fun dp(value: Int): Int = UIHelpers.dpToPxInt(this, value)
    private fun dp(value: Float): Float = UIHelpers.dpToPx(this, value)

    // -------------------------------------------------------------------------
    // CA Generation Methods
    // -------------------------------------------------------------------------

    private fun buildCASubjectFromFields(): CASubject {
        return CASubject(
            cn = editTextCACN?.text?.toString()?.trim() ?: "",
            org = editTextCAOrg?.text?.toString()?.trim() ?: "",
            ou = editTextCAOU?.text?.toString()?.trim() ?: "",
            locality = editTextCALocality?.text?.toString()?.trim() ?: "",
            province = editTextCAProvince?.text?.toString()?.trim() ?: "",
            country = editTextCACountry?.text?.toString()?.trim() ?: ""
        )
    }

    private fun onGenerateRootCA() {
        saveCurrentCASubjectConfig()
        val subject = buildCASubjectFromFields()

        buttonGenerateRoot?.isEnabled = false
        buttonGenerateRoot?.text = getString(R.string.ca_generating)

        lifecycleScope.launch {
            val result = androidCA.generateRootCA(subject)
            when (result) {
                is CAInitResult.Success -> {
                    importCACertToTrustStore(androidCA.getRootCertificate(), "xKey Root CA")
                    messages.show(Snackbar.make(binding.root, getString(R.string.ca_generated_success), Snackbar.LENGTH_SHORT))
                    updateCAStatus()
                }
                is CAInitResult.AlreadyInitialized -> {
                    updateCAStatus()
                }
                is CAInitResult.Error -> {
                    messages.show(
                        Snackbar.make(binding.root, getString(R.string.ca_generated_error, result.message), Snackbar.LENGTH_LONG)
                    )
                    buttonGenerateRoot?.isEnabled = true
                    buttonGenerateRoot?.text = getString(R.string.ca_generate_root)
                }
            }
        }
    }

    private fun onGenerateIntermediateCA() {
        if (!androidCA.isRootCAGenerated()) {
            messages.show(Snackbar.make(binding.root, getString(R.string.ca_root_required), Snackbar.LENGTH_SHORT))
            return
        }

        saveCurrentCASubjectConfig()
        val subject = buildCASubjectFromFields()

        buttonGenerateIntermediate?.isEnabled = false
        buttonGenerateIntermediate?.text = getString(R.string.ca_generating)

        lifecycleScope.launch {
            val result = androidCA.generateIntermediateCA(subject)
            when (result) {
                is CAInitResult.Success -> {
                    importCACertToTrustStore(androidCA.getIntermediateCertificate(), "xKey Intermediate CA")
                    messages.show(Snackbar.make(binding.root, getString(R.string.ca_generated_success), Snackbar.LENGTH_SHORT))
                    updateCAStatus()
                }
                is CAInitResult.AlreadyInitialized -> {
                    updateCAStatus()
                }
                is CAInitResult.Error -> {
                    messages.show(
                        Snackbar.make(binding.root, getString(R.string.ca_generated_error, result.message), Snackbar.LENGTH_LONG)
                    )
                    buttonGenerateIntermediate?.isEnabled = true
                    buttonGenerateIntermediate?.text = getString(R.string.ca_generate_intermediate)
                }
            }
        }
    }

    private fun onResetCA() {
        MaterialAlertDialogBuilder(this)
            .setTitle(getString(R.string.ca_reset_title))
            .setMessage(getString(R.string.ca_reset_message))
            .setNegativeButton(getString(R.string.button_cancel), null)
            .setPositiveButton(getString(R.string.ca_reset)) { _, _ ->
                lifecycleScope.launch {
                    val reset = try {
                        androidCA.reset()
                        true
                    } catch (e: com.automatethethings.xkey.crypto.KeyDeletionException) {
                        // A CA private key may still be on the device: never "complete".
                        false
                    }
                    updateCAStatus()
                    val message = if (reset) "CA reset complete" else getString(R.string.ca_reset_failed)
                    messages.show(Snackbar.make(binding.root, message, Snackbar.LENGTH_LONG))
                }
            }
            .showCounted()
    }

    private suspend fun importCACertToTrustStore(cert: X509Certificate, label: String) {
        try {
            trustStoreRepository.importInternalCACertificate(cert, label)
        } catch (_: Exception) {
            // Non-critical: trust store import is best-effort
        }
    }

    private fun updateCAStatus() {
        val rootInfo = androidCA.getRootCACertificateInfo()
        val intermediateInfo = androidCA.getIntermediateCACertificateInfo()

        if (rootInfo != null) {
            val status = if (rootInfo.isExpired) getString(R.string.ca_status_expired) else getString(R.string.ca_status_active)
            rootCAStatusText?.text = "Root CA: $status\n${rootInfo.subjectDN}\nExpires: ${java.text.SimpleDateFormat("yyyy-MM-dd", java.util.Locale.US).format(rootInfo.notAfter)}"
            buttonGenerateRoot?.isEnabled = false
            buttonGenerateRoot?.text = getString(R.string.ca_generate_root)
            buttonGenerateIntermediate?.isEnabled = true
        } else {
            rootCAStatusText?.text = "Root CA: ${getString(R.string.ca_status_not_generated)}"
            buttonGenerateRoot?.isEnabled = true
            buttonGenerateRoot?.text = getString(R.string.ca_generate_root)
            buttonGenerateIntermediate?.isEnabled = false
        }

        if (intermediateInfo != null) {
            val status = if (intermediateInfo.isExpired) getString(R.string.ca_status_expired) else getString(R.string.ca_status_active)
            intermediateCAStatusText?.text = "Intermediate CA: $status\n${intermediateInfo.subjectDN}\nExpires: ${java.text.SimpleDateFormat("yyyy-MM-dd", java.util.Locale.US).format(intermediateInfo.notAfter)}"
            buttonGenerateIntermediate?.isEnabled = false
            buttonGenerateIntermediate?.text = getString(R.string.ca_generate_intermediate)
        } else {
            intermediateCAStatusText?.text = "Intermediate CA: ${getString(R.string.ca_status_not_generated)}"
            // Only enable if root exists
            buttonGenerateIntermediate?.isEnabled = rootInfo != null
            buttonGenerateIntermediate?.text = getString(R.string.ca_generate_intermediate)
        }
    }

    // -------------------------------------------------------------------------
    // Config Save Methods
    // -------------------------------------------------------------------------

    /**
     * Stores what the user entered into a field: [write] stores it, and
     * [stored] gets its result on the main thread. When the settings cannot be
     * written, [failed] runs there instead and the user is told.
     *
     * The write outlives this screen, so an entry made just before the user
     * leaves it is kept. Once the screen is destroyed neither [stored] nor
     * [failed] runs, but the user is still told of a failure.
     *
     * Entries are stored in the order they were made:
     * [CoroutineStart.UNDISPATCHED] queues this one before the call returns.
     * The next one is written only after the result of this one was handed
     * over, so the results arrive in that order too.
     */
    private fun <T> storeEntry(write: suspend () -> T, stored: (T) -> Unit = {}, failed: () -> Unit = {}) {
        enteredWrites.launch(start = CoroutineStart.UNDISPATCHED) {
            enteredInOrder.withLock {
                try {
                    val result = write()
                    withContext(Dispatchers.Main) { if (!isDestroyed) stored(result) }
                } catch (e: IOException) {
                    Log.e(TAG, "A setting the user entered could not be stored", e)
                    withContext(Dispatchers.Main) {
                        if (!isDestroyed) failed()
                        showNotSaved()
                    }
                }
            }
        }
    }

    /** Tells the user that an entry was not stored, also when this screen is no longer in front. */
    private fun showNotSaved() {
        val text = getString(R.string.settings_not_saved)
        if (lifecycle.currentState.isAtLeast(Lifecycle.State.RESUMED)) {
            messages.show(Snackbar.make(binding.root, text, Snackbar.LENGTH_LONG))
        } else {
            Toast.makeText(applicationContext, text, Toast.LENGTH_LONG).show()
        }
    }

    /**
     * Stores the entry of a field that still has the focus: leaving the screen
     * does not take the focus away, so the field's own listener stays silent.
     * A subject that could not be written is tried again here.
     * Before the load ends there is no entry, only fields not yet filled.
     */
    override fun onPause() {
        super.onPause()
        if (!oneShotSettingsLoaded) return
        saveTpmCertificateDays()
        saveCurrentCASubjectConfig()
    }

    /**
     * Stores the subject in the fields when it differs from the one last given
     * to the store. One that could not be written counts as not given, so it
     * is written again the next time the user leaves a field or the screen.
     */
    private fun saveCurrentCASubjectConfig() {
        val repository = trustedComputingSettingsRepository
        val subject = buildCASubjectFromFields()
        if (subject == caSubjectEntered) return
        caSubjectEntered = subject
        storeEntry(
            write = {
                repository.updateCASubject(
                    org = subject.org,
                    ou = subject.ou,
                    locality = subject.locality,
                    province = subject.province,
                    country = subject.country,
                    cn = subject.cn
                )
            },
            stored = { caSubjectStored = subject },
            // Not for a later entry, even an equal one: that has a write of its own.
            failed = { if (caSubjectEntered === subject) caSubjectEntered = caSubjectStored }
        )
    }

    /**
     * Persists the CA server URL currently typed into the field.
     *
     * A blank field clears the stored URL rather than storing an empty string,
     * so the persisted `caServerURL` stays null when unset.
     */
    private fun saveCurrentCAServerUrl() {
        val url = editTextCAUrl?.text?.toString()?.trim().orEmpty()
        lifecycleScope.launch {
            trustedComputingSettingsRepository.updateXkmsEndpoint(url.ifBlank { null })
        }
    }

    private fun saveCurrentDaneConfig() {
        lifecycleScope.launch {
            bootstrapSettingsRepository.updateDaneSettings(
                serverUrl = editTextDaneServerUrl?.text?.toString()?.trim(),
                requireDnssec = switchDaneDnssec?.isChecked
            )
        }
    }

    private fun saveCurrentNoiseConfig() {
        lifecycleScope.launch {
            val saved = bootstrapSettingsRepository.updateNoiseSettings(
                serverAddr = editTextNoiseServerAddress?.text?.toString()?.trim(),
                serverStaticKey = editTextNoiseStaticKey?.text?.toString()?.trim()
            )
            // A refused key writes nothing; the typed text stays so the user can correct it.
            if (!saved) {
                messages.show(Snackbar.make(binding.root, getString(R.string.bootstrap_noise_key_refused), Snackbar.LENGTH_LONG))
            }
        }
    }

    private fun saveCurrentSpkiConfig() {
        lifecycleScope.launch {
            val saved = bootstrapSettingsRepository.updateSpkiSettings(
                serverUrl = editTextSpkiServerUrl?.text?.toString()?.trim(),
                pinSha256 = editTextSpkiPinSha256?.text?.toString()?.trim()
            )
            // A refused pin writes nothing; the typed text stays so the user can correct it.
            if (!saved) {
                messages.show(Snackbar.make(binding.root, getString(R.string.bootstrap_spki_pin_refused), Snackbar.LENGTH_LONG))
            }
        }
    }

    private fun saveCurrentDnsServers() {
        val servers = BootstrapSettingsData.dnsServersFrom(editTextDnsServers?.text?.toString().orEmpty())
        lifecycleScope.launch {
            // A refused entry writes nothing; the typed text stays so the user can correct it.
            if (!bootstrapSettingsRepository.updateNameLookupSettings(dnsServers = servers)) {
                messages.show(Snackbar.make(binding.root, getString(R.string.bootstrap_dns_servers_refused), Snackbar.LENGTH_LONG))
            }
        }
    }

    private fun saveCurrentDirectConfig() {
        lifecycleScope.launch {
            bootstrapSettingsRepository.updateDirectSettings(
                serverUrl = editTextDirectServerUrl?.text?.toString()?.trim()
            )
        }
    }

    // -------------------------------------------------------------------------
    // Settings Loading
    // -------------------------------------------------------------------------

    /**
     * Loads current settings and keeps the screen in sync with them.
     *
     * The biometric settings are *observed* rather than read once: they are also
     * written by the credential-provider flow, by other screens and by a paired
     * desktop, and a screen that reads them a single time in `onCreate` shows a
     * stale value from then on. The collection is scoped to
     * [Lifecycle.State.STARTED], so it stops while the screen is not visible and
     * re-reads on the way back.
     *
     * The remaining repositories have no such external writers and are read
     * once. Both passes run under [populateUi], and the listener guard is not
     * released until both have landed. The [guardedControls] are disabled
     * before this is called and enabled when the guard is first released.
     *
     * The enterprise policy can change while the screen is open. It locks its
     * controls, and the switches it decides follow it in
     * [followPolicySwitches]; neither is part of the initial load.
     */
    private fun loadSettings() {
        lifecycleScope.launch {
            populateUi {
                loadOneShotSettings()
                oneShotSettingsLoaded = true
            }
        }
        lifecycleScope.launch {
            lifecycle.repeatOnLifecycle(Lifecycle.State.STARTED) {
                com.automatethethings.xkey.enterprise.enterprisePolicyFlow(this@SettingsActivity)
                    .collectLatest {
                        applyPolicyLocks(it)
                        followPolicySwitches()
                    }
            }
        }
        lifecycleScope.launch {
            lifecycle.repeatOnLifecycle(Lifecycle.State.STARTED) {
                settingsRepository.settingsFlow.collect { settings ->
                    populateUi {
                        updateUIWithBiometricSettings(settings)
                        biometricSettingsLoaded = true
                    }
                }
            }
        }
    }

    /**
     * Shows which settings the enterprise [policy] decides: each control in
     * [policyLockedControls] is disabled and carries a "Set by your
     * organisation" line (the repositories already show the enforced value),
     * and an unreadable policy adds a banner saying the app must be cleared.
     * A control the policy stops locking is enabled again, once the initial
     * load has ended.
     */
    internal fun applyPolicyLocks(policy: EffectivePolicy) {
        val locked = policyLockedControls(policy)
        fun control(c: PolicyLockedControl): View? = when (c) {
            PolicyLockedControl.BIOMETRIC_REQUIRED -> switchBiometricAuth
            PolicyLockedControl.ATTESTATION_BIOMETRIC -> attestationPolicyRadioGroup
            PolicyLockedControl.REQUIRE_IDEVID -> switchRequireIDevID
            PolicyLockedControl.FULL_ATTESTATION -> switchFullAttestation
            PolicyLockedControl.TRUST_NEW_DEVICES -> switchTrustNewDevices
            PolicyLockedControl.TPM_CERTIFICATE_DAYS -> editTextTpmCertificateDays
            PolicyLockedControl.NATIVE_USB -> switchUsbNative
            PolicyLockedControl.TCP_HSM -> switchTcpHsm
        }
        for (c in PolicyLockedControl.entries) {
            control(c)?.let { showPolicyLock(it, c in locked) }
        }

        val root = settingsRoot ?: return
        if (policy == EffectivePolicy.Unreadable) {
            if (policyUnreadableBanner == null) {
                policyUnreadableBanner = createSecurityInfoBanner(POLICY_UNREADABLE_MESSAGE).also {
                    root.addView(it, 0)
                }
            }
        } else {
            policyUnreadableBanner?.let { root.removeView(it) }
            policyUnreadableBanner = null
        }
    }

    /**
     * Records whether the policy locks [control], brings it to its state with
     * [updateControlEnabled] and adds or removes its "Set by your
     * organisation" line: in the text column of a switch row, or under any
     * other control.
     */
    private fun showPolicyLock(control: View, locked: Boolean) {
        if (locked) policyLockedViews.add(control) else policyLockedViews.remove(control)
        updateControlEnabled(control)
        val existing = policyLockSummaries[control]
        if (!locked) {
            existing?.let { (it.parent as? ViewGroup)?.removeView(it) }
            policyLockSummaries.remove(control)
            return
        }
        if (existing != null) return
        val summary = TextView(this).apply {
            text = POLICY_LOCK_SUMMARY
            setTextAppearance(com.google.android.material.R.style.TextAppearance_Material3_BodySmall)
            setTextColor(UIHelpers.resolveThemeColor(this@SettingsActivity, androidx.appcompat.R.attr.colorPrimary))
        }
        val parent = control.parent as? ViewGroup ?: return
        val textColumn = if (control is MaterialSwitch) parent.getChildAt(0) as? LinearLayout else null
        if (textColumn != null) {
            textColumn.addView(summary)
        } else {
            parent.addView(summary, parent.indexOfChild(control) + 1)
        }
        policyLockSummaries[control] = summary
    }

    /**
     * Runs one UI-population pass with the listener guard held throughout.
     *
     * Passes may overlap, so the guard is reference-counted: it is only released
     * once no pass is in flight *and* both initial passes have been applied.
     * Everything here runs on the main dispatcher, so the counters need no
     * further synchronisation.
     *
     * The first release ends the initial load, and only it enables the
     * [guardedControls], just before the guard goes; if a value is never
     * applied they stay disabled. A later pass leaves them enabled while it
     * drops their input, so its [block] must not suspend: read first, then call
     * this.
     */
    private suspend fun populateUi(block: suspend () -> Unit) {
        populationPasses++
        isInitializing = true
        try {
            block()
        } finally {
            populationPasses--
            if (populationPasses == 0 && oneShotSettingsLoaded && biometricSettingsLoaded) {
                if (!initialLoadEnded) {
                    initialLoadEnded = true
                    guardedControls().forEach { updateControlEnabled(it) }
                }
                isInitializing = false
            }
        }
    }

    /**
     * The controls whose listeners drop their input while [isInitializing] is
     * true. A control whose listener gets that check belongs in this list.
     */
    private fun guardedControls(): List<View> = listOfNotNull(
        switchBiometricAuth,
        authModeRadioGroup,
        spinnerTimeWindow,
        attestationPolicyRadioGroup,
        switchCredentialProvider,
        switchTrustedComputing,
        radioCAxkms,
        radioCAThisDevice,
        radioCANone,
        editTextCAUrl,
        editTextCAOrg,
        editTextCAOU,
        editTextCALocality,
        editTextCAProvince,
        editTextCACountry,
        editTextCACN,
        editTextTpmCertificateDays,
        platformCARadioGroup,
        switchRequireIDevID,
        switchFullAttestation,
        switchTrustNewDevices,
        mediaSigningViews?.autoSign,
        mediaSigningViews?.signPhotos,
        mediaSigningViews?.signVideos,
        switchUsbNative,
        switchTcpHsm,
        switchAutoBootstrap,
        checkboxDane,
        checkboxNoise,
        checkboxSpki,
        checkboxDirect,
        switchDaneDnssec,
        editTextDaneServerUrl,
        editTextNoiseServerAddress,
        editTextNoiseStaticKey,
        editTextSpkiServerUrl,
        editTextSpkiPinSha256,
        editTextDirectServerUrl,
        spinnerBootstrapTimeout,
        spinnerNameLookup,
        editTextDnsServers
    )

    /**
     * Enables [control] when the initial load has ended and the policy does not
     * lock it, and disables it otherwise. The buttons of a radio group follow
     * the group.
     */
    private fun updateControlEnabled(control: View) {
        val enabled = initialLoadEnded && control !in policyLockedViews
        control.isEnabled = enabled
        if (control is RadioGroup) {
            for (i in 0 until control.childCount) control.getChildAt(i).isEnabled = enabled
        }
    }

    /**
     * Reads the repositories that only this screen writes, and applies them.
     */
    private suspend fun loadOneShotSettings() {
        // Load credential provider settings
        if (credentialProviderSettingsRepository.isFeatureAvailable()) {
            val credSettings = credentialProviderSettingsRepository.getSettings()
            switchCredentialProvider?.isChecked = credSettings.isEnabled
            buttonOpenSystemSettings?.visibility = if (credSettings.isEnabled) View.VISIBLE else View.GONE
        }

        // Load USB and Trusted Computing settings. What followPolicySwitches
        // has shown is at least as new as these values.
        // An entry made on this screen before it was opened again may still be
        // on its way to the store.
        awaitEnteredWrites()
        val usbHsmSettings = usbHsmSettingsRepository.getSettings()
        val tcSettings = trustedComputingSettingsRepository.getSettings()
        if (!policySwitchesFollowed) showPolicySwitches(usbHsmSettings, tcSettings)
        switchTrustedComputing?.isChecked = tcSettings.enabled
        trustedComputingConditionalContainer?.visibility = if (tcSettings.enabled) View.VISIBLE else View.GONE
        when (tcSettings.caSource) {
            CertificateAuthoritySource.XKMS -> radioCAxkms?.isChecked = true
            CertificateAuthoritySource.THIS_DEVICE -> radioCAThisDevice?.isChecked = true
            CertificateAuthoritySource.NONE -> radioCANone?.isChecked = true
        }
        applyCASourceVisibility(tcSettings.caSource)
        editTextCAUrl?.setText(tcSettings.xkmsEndpoint ?: "")

        // Load CA subject fields
        editTextCAOrg?.setText(tcSettings.caSubjectOrganization)
        editTextCAOU?.setText(tcSettings.caSubjectOU)
        editTextCALocality?.setText(tcSettings.caSubjectLocality)
        editTextCAProvince?.setText(tcSettings.caSubjectProvince)
        editTextCACountry?.setText(tcSettings.caSubjectCountry)
        editTextCACN?.setText(tcSettings.caSubjectCommonName)
        // As the fields give it back, so that fields nobody changed are no entry.
        caSubjectStored = buildCASubjectFromFields()
        caSubjectEntered = caSubjectStored

        // Load CA status
        updateCAStatus()

        // Load platform CA selection
        val platformRadio = platformCARadioGroup
        if (platformRadio != null && platformRadio.childCount >= 2) {
            val rootRadio = platformRadio.getChildAt(0) as? RadioButton
            val intermediateRadio = platformRadio.getChildAt(1) as? RadioButton
            if (tcSettings.platformCAAlias == AndroidCA.ROOT_CA_ALIAS) {
                rootRadio?.isChecked = true
            } else {
                intermediateRadio?.isChecked = true
            }
        }

        // Load Bootstrap settings
        val bootstrapSettings = bootstrapSettingsRepository.getSettings()
        switchAutoBootstrap?.isChecked = bootstrapSettings.autoBootstrapEnabled
        bootstrapMethodsContainer?.visibility =
            if (bootstrapSettings.autoBootstrapEnabled) View.VISIBLE else View.GONE

        checkboxDane?.isChecked = bootstrapSettings.daneEnabled
        daneConfigContainer?.visibility = if (bootstrapSettings.daneEnabled) View.VISIBLE else View.GONE
        editTextDaneServerUrl?.setText(bootstrapSettings.daneServerUrl)
        switchDaneDnssec?.isChecked = bootstrapSettings.daneRequireDnssec

        checkboxNoise?.isChecked = bootstrapSettings.noiseEnabled
        noiseConfigContainer?.visibility = if (bootstrapSettings.noiseEnabled) View.VISIBLE else View.GONE
        editTextNoiseServerAddress?.setText(bootstrapSettings.noiseServerAddr)
        editTextNoiseStaticKey?.setText(bootstrapSettings.noiseServerStaticKey)

        checkboxSpki?.isChecked = bootstrapSettings.spkiEnabled
        spkiConfigContainer?.visibility = if (bootstrapSettings.spkiEnabled) View.VISIBLE else View.GONE
        editTextSpkiServerUrl?.setText(bootstrapSettings.spkiServerUrl)
        editTextSpkiPinSha256?.setText(bootstrapSettings.spkiPinSha256)

        checkboxDirect?.isChecked = bootstrapSettings.directEnabled
        directConfigContainer?.visibility = if (bootstrapSettings.directEnabled) View.VISIBLE else View.GONE
        editTextDirectServerUrl?.setText(bootstrapSettings.directServerUrl)

        val timeoutIndex = bootstrapTimeoutValues.indexOfFirst { it.seconds == bootstrapSettings.perMethodTimeoutSeconds }
        if (timeoutIndex >= 0) {
            spinnerBootstrapTimeout?.setSelection(timeoutIndex)
        }
        showNameLookup(bootstrapSettings.nameLookup)
        spinnerNameLookup?.setSelection(bootstrapSettings.nameLookup.ordinal)
        editTextDnsServers?.setText(bootstrapSettings.dnsServers.joinToString("\n"))

        // Load PIN Management status
        val pinSettings = pinSettingsRepository.getSettings()
        soPinStatusText?.text = "SO PIN: ${if (pinSettings.soPinSet) "Set" else "Not Set"}"
        userPinStatusText?.text = "User PIN: ${if (pinSettings.userPinSet) "Set" else "Not Set"}"
    }

    /**
     * Keeps the switches the enterprise policy decides at the value in force
     * until cancelled.
     *
     * It collects the repositories' own flows, which apply the policy, instead
     * of reading them once per policy: a value read while a write of the user
     * is still under way is replaced as soon as that write is stored. A failed
     * read leaves the switches as they are until the next policy, or until the
     * screen is started again.
     */
    private suspend fun followPolicySwitches() {
        try {
            combine(
                usbHsmSettingsRepository.settingsFlow,
                trustedComputingSettingsRepository.settingsFlow,
                ::Pair
            ).collect { (usb, trustedComputing) ->
                populateUi { showPolicySwitches(usb, trustedComputing) }
                policySwitchesFollowed = true
            }
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            Log.e(TAG, "Settings unreadable; the switches the policy decides stay as shown", e)
        }
    }

    /**
     * Sets the controls the enterprise policy decides, and nothing else,
     * without suspending; call it inside [populateUi], so their listeners do
     * not store the value.
     */
    private fun showPolicySwitches(usb: UsbHsmSettingsData, trustedComputing: TrustedComputingSettingsData) {
        switchUsbNative?.isChecked = usb.nativeUsbEnabled
        switchTcpHsm?.isChecked = usb.tcpHsmEnabled
        switchRequireIDevID?.isChecked = trustedComputing.requireTrustedIDevID
        switchFullAttestation?.isChecked = trustedComputing.requireFullAttestation
        switchTrustNewDevices?.isChecked = trustedComputing.trustNewDevices
        showTpmCertificateDays(trustedComputing.tpmCertificateDays)
    }

    /**
     * Shows the biometric settings the enterprise policy enforces again after
     * a refused write: the refusal stored nothing, so the settings flow does
     * not emit, and the control the user changed must be put back.
     */
    private suspend fun showEnforcedBiometricSettings() {
        val enforced = settingsRepository.getSettings()
        populateUi { updateUIWithBiometricSettings(enforced) }
    }

    /** The session length list with its title, shown only for "Per session". */
    private fun createSessionLengthSection(): LinearLayout {
        val section = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            visibility = View.GONE
            setPadding(0, dp(12), 0, 0)
        }
        sessionLengthContainer = section

        section.addView(createSubsectionLabel(getString(R.string.settings_session_length_title)))
        section.addView(TextView(this).apply {
            text = getString(R.string.settings_session_length_description)
            setTextAppearance(com.google.android.material.R.style.TextAppearance_Material3_BodySmall)
            setTextColor(UIHelpers.resolveThemeColor(this@SettingsActivity, com.google.android.material.R.attr.colorOnSurfaceVariant))
        })

        val spinner = CountedSpinner(this).apply {
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
            ).apply { topMargin = dp(8) }
            background = ContextCompat.getDrawable(this@SettingsActivity, R.drawable.spinner_background)
            setPadding(dp(12), dp(12), dp(12), dp(12))
        }
        spinnerSessionLength = spinner

        spinner.onItemSelectedListener = object : AdapterView.OnItemSelectedListener {
            override fun onItemSelected(parent: AdapterView<*>?, view: View?, position: Int, id: Long) {
                if (fillingSessionLengths || position !in sessionLengthValues.indices) return
                val chosen = sessionLengthValues[position]
                // The list also reports the entry the screen itself selected.
                if (chosen == shownSessionLength) return
                shownSessionLength = chosen
                lifecycleScope.launch {
                    try {
                        settingsRepository.updateSessionLength(chosen)
                    } catch (e: PolicyLockedException) {
                        showEnforcedBiometricSettings()
                    }
                }
            }
            override fun onNothingSelected(parent: AdapterView<*>?) {}
        }
        section.addView(spinner)
        return section
    }

    /**
     * Selects [seconds] in the session length list, null being until the
     * disconnect. A length that is not offered, as an enterprise limit can
     * leave one, gets an entry of its own, so the list never shows another
     * length than the one in force. Writes nothing.
     */
    private fun showSessionLength(seconds: Int?) {
        val spinner = spinnerSessionLength ?: return
        val lengths = (SessionLength.entries.map { it.seconds } + listOfNotNull(seconds)).distinct().sorted()
        val values: List<Int?> = lengths + null
        fillingSessionLengths = true
        try {
            shownSessionLength = seconds
            if (values != sessionLengthValues) {
                sessionLengthValues = values
                spinner.adapter = ArrayAdapter(
                    this,
                    android.R.layout.simple_spinner_item,
                    values.map(::sessionLengthLabel)
                ).apply { setDropDownViewResource(android.R.layout.simple_spinner_dropdown_item) }
            }
            spinner.setSelection(values.indexOf(seconds))
        } finally {
            fillingSessionLengths = false
        }
    }

    /** [seconds] in the largest unit that states it exactly; null is until the disconnect. */
    private fun sessionLengthLabel(seconds: Int?): String {
        if (seconds == null) return getString(R.string.session_length_until_disconnect)
        val (unit, count) = when {
            seconds % 3600 == 0 -> R.plurals.session_length_hours to seconds / 3600
            seconds % 60 == 0 -> R.plurals.session_length_minutes to seconds / 60
            else -> R.plurals.session_length_seconds to seconds
        }
        return resources.getQuantityString(unit, count, count)
    }

    /**
     * Updates UI with biometric settings.
     */
    private fun updateUIWithBiometricSettings(settings: BiometricSettingsData) {
        val isBiometricEnabled = settings.uvPolicy == UserVerificationPolicy.REQUIRED
        switchBiometricAuth?.isChecked = isBiometricEnabled
        updateAuthModeVisibility(isBiometricEnabled)

        when (settings.authMode) {
            BiometricAuthMode.PER_OPERATION -> radioPerOperation?.isChecked = true
            BiometricAuthMode.TIME_WINDOW -> radioTimeWindow?.isChecked = true
            BiometricAuthMode.PER_SESSION -> radioPerSession?.isChecked = true
        }
        updateTimeWindowVisibility(settings.authMode)

        val timeWindowIndex = timeWindowValues.indexOfFirst { it.seconds == settings.effectiveTimeWindowSeconds }
        if (timeWindowIndex >= 0) {
            spinnerTimeWindow?.setSelection(timeWindowIndex)
        }
        showSessionLength(settings.effectiveSessionLengthSeconds)

        // Attestation policy
        val attestRadioGroup = attestationPolicyRadioGroup
        if (attestRadioGroup != null && attestRadioGroup.childCount >= 3) {
            when (settings.attestationBiometricPolicy) {
                AttestationBiometricPolicy.ALWAYS -> (attestRadioGroup.getChildAt(0) as? RadioButton)?.isChecked = true
                AttestationBiometricPolicy.PAIRED_DEVICES_SKIP -> (attestRadioGroup.getChildAt(1) as? RadioButton)?.isChecked = true
                AttestationBiometricPolicy.NEVER -> (attestRadioGroup.getChildAt(2) as? RadioButton)?.isChecked = true
            }
        }
    }

    /**
     * Updates visibility of authentication mode options.
     */
    private fun updateAuthModeVisibility(isBiometricEnabled: Boolean) {
        authModeContainer?.visibility = if (isBiometricEnabled) View.VISIBLE else View.GONE
        if (!isBiometricEnabled) {
            timeWindowContainer?.visibility = View.GONE
            sessionLengthContainer?.visibility = View.GONE
        }
    }

    /**
     * Shows the time window or the session length list, whichever [authMode] uses.
     */
    private fun updateTimeWindowVisibility(authMode: BiometricAuthMode) {
        timeWindowContainer?.visibility = if (authMode == BiometricAuthMode.TIME_WINDOW) View.VISIBLE else View.GONE
        sessionLengthContainer?.visibility = if (authMode == BiometricAuthMode.PER_SESSION) View.VISIBLE else View.GONE
    }

    override fun onOptionsItemSelected(item: MenuItem): Boolean {
        return when (item.itemId) {
            android.R.id.home -> {
                onBackPressedDispatcher.onBackPressed()
                true
            }
            else -> super.onOptionsItemSelected(item)
        }
    }

    internal companion object {
        /** Outlives every screen: an entry the user made is stored after its screen is gone. */
        private val enteredWrites = CoroutineScope(SupervisorJob() + Dispatchers.Default)

        /**
         * Held while an entry is stored and its result is handed to the
         * screen; it serves those who wait in the order they came.
         */
        private val enteredInOrder = Mutex()

        /**
         * Returns once every entry made so far is stored, or has failed to be,
         * and its screen has the result. That needs the main thread: never
         * block it to wait here.
         */
        suspend fun awaitEnteredWrites() = enteredInOrder.withLock { }
    }
}

/** The keys the media-signing picker offers: signing and FIDO2 keys MediaSigningService signs with and SignatureVerifier verifies. */
internal fun mediaSigningKeys(keys: List<KeyEntity>): List<KeyEntity> = keys.filter {
    (it.keyType == "signing" || it.keyType == "fido2") && com.automatethethings.xkey.media.SignatureVerifier.offersSigning(it.algorithm)
}

/**
 * The [keys] stored under the general alias, the only one MediaSigningService
 * signs with: a passkey registered on the phone lies under the credential
 * alias, a FIDO2 key a desktop created does not. [aliasOf] looks a key's alias
 * up; a key whose lookup fails stays in the list.
 */
internal fun keysUnderGeneralAlias(keys: List<KeyEntity>, aliasOf: (KeyEntity) -> String): List<KeyEntity> = keys.filter {
    try {
        aliasOf(it) == KeystoreManager.generalKeyAlias(it.keyId)
    } catch (e: CancellationException) {
        throw e
    } catch (e: Exception) {
        Log.w("SettingsActivity", "The alias of a key could not be looked up: ${e.javaClass.simpleName}")
        true
    }
}

/** The line under a setting the enterprise policy decides. */
internal const val POLICY_LOCK_SUMMARY = "Set by your organisation"

private const val TAG = "SettingsActivity"

/** The banner shown while the enterprise policy cannot be read. */
internal const val POLICY_UNREADABLE_MESSAGE =
    "Your organisation's policy cannot be read, so its settings are at their strictest. " +
        "Clear this app's storage to remove the policy, then enrol again."

/** The Settings controls an enterprise policy can lock. */
internal enum class PolicyLockedControl {
    BIOMETRIC_REQUIRED,
    ATTESTATION_BIOMETRIC,
    REQUIRE_IDEVID,
    FULL_ATTESTATION,
    TRUST_NEW_DEVICES,
    TPM_CERTIFICATE_DAYS,
    NATIVE_USB,
    TCP_HSM,
}

/**
 * The controls [policy] locks, by the same rules the settings repositories
 * use to refuse a write: `fido2_always_uv`, `phone_attestation_biometric_policy`,
 * a forcing `attestation_mode`, `pairing_allow_unattestable_devices = false`,
 * `phone_tpm_certificate_validity` and the transport fields set false. An unreadable policy locks them all;
 * no policy locks none. The time-window cap only bounds the choice, so it
 * locks nothing here.
 */
internal fun policyLockedControls(policy: EffectivePolicy): Set<PolicyLockedControl> = when (policy) {
    EffectivePolicy.None -> emptySet()
    EffectivePolicy.Unreadable -> PolicyLockedControl.entries.toSet()
    is EffectivePolicy.Applied -> buildSet {
        val phone = policy.policy.phone
        if (phone.fido2AlwaysUv == true) add(PolicyLockedControl.BIOMETRIC_REQUIRED)
        if (phone.phoneAttestationBiometricPolicy != null) add(PolicyLockedControl.ATTESTATION_BIOMETRIC)
        if (phone.attestationMode?.let(::forcesAttestation) == true) {
            add(PolicyLockedControl.REQUIRE_IDEVID)
            add(PolicyLockedControl.FULL_ATTESTATION)
        }
        if (phone.pairingAllowUnattestableDevices == false) add(PolicyLockedControl.TRUST_NEW_DEVICES)
        if (phone.phoneTpmCertificateDays != null) add(PolicyLockedControl.TPM_CERTIFICATE_DAYS)
        if (phone.phoneAllowNativeUsb == false) add(PolicyLockedControl.NATIVE_USB)
        if (phone.phoneAllowTcpTransport == false) add(PolicyLockedControl.TCP_HSM)
    }
}
