// SPDX-License-Identifier: AGPL-3.0-only
package com.automatethethings.xkey.ui

import android.app.Activity
import android.content.Context
import android.content.Intent
import android.content.res.Resources
import android.util.Log
import android.view.ViewGroup
import android.widget.LinearLayout
import android.widget.TextView
import androidx.activity.result.contract.ActivityResultContracts
import androidx.core.view.isVisible
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.repeatOnLifecycle
import com.automatethethings.xkey.R
import com.automatethethings.xkey.enterprise.EffectivePolicy
import com.automatethethings.xkey.enterprise.EnterprisePolicyGate
import com.automatethethings.xkey.enterprise.EnterprisePolicyStoreHolder
import com.google.android.material.button.MaterialButton
import com.google.android.material.snackbar.Snackbar
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

private const val TAG = "EnterprisePolicySection"

/** What the Settings section says about [policy]. */
internal fun enterprisePolicyStatus(policy: EffectivePolicy, res: Resources): String = when (policy) {
    EffectivePolicy.None -> res.getString(R.string.enterprise_policy_status_none)
    EffectivePolicy.Unreadable -> res.getString(R.string.enterprise_policy_status_unreadable)
    is EffectivePolicy.Applied -> res.getString(
        R.string.enterprise_policy_status_applied,
        policy.policy.organizationName ?: policy.policy.orgId,
        policy.policy.orgId,
        policy.policy.policySerial,
    )
}

/**
 * How PINs and vault passphrases are derived under [policy], or null for a
 * policy that cannot be read: its status says nothing of the derivation.
 */
internal fun policyDerivationStatus(policy: EffectivePolicy, res: Resources): String? = when {
    policy == EffectivePolicy.Unreadable -> null
    EnterprisePolicyGate.requiresApprovedAlgorithms(policy) -> res.getString(R.string.enterprise_policy_derivation_pbkdf2)
    else -> res.getString(R.string.enterprise_policy_derivation_argon2id)
}

/** Starts [QrScannerActivity] for a signed policy envelope. */
internal fun policyScanIntent(context: Context): Intent = Intent(context, QrScannerActivity::class.java)
    .putExtra(QrScannerActivity.EXTRA_PAYLOAD_KIND, QrPayloadKind.POLICY.name)

/**
 * Hands a scanned envelope to [PolicyImportActivity] as shared text, so the
 * file import's preview and confirmation run unchanged; [showMessage] says
 * why nothing was scanned when the camera was refused.
 */
internal fun Activity.onPolicyScanResult(scan: QrScanResult, showMessage: (String) -> Unit) {
    when (scan) {
        is QrScanResult.Scanned -> startActivity(policyQrImportIntent(this, scan.value))
        QrScanResult.CameraDenied -> showMessage(getString(R.string.qr_camera_denied))
        QrScanResult.Cancelled -> Unit
    }
}

/** A scanned envelope as text shared to [PolicyImportActivity]. */
internal fun policyQrImportIntent(context: Context, envelope: String): Intent =
    Intent(context, PolicyImportActivity::class.java)
        .setAction(Intent.ACTION_SEND)
        .setType("text/plain")
        .putExtra(Intent.EXTRA_TEXT, envelope)

/**
 * Adds the organization policy card to [parent]: the policy in force, how
 * PINs and vault passphrases are derived under it, an
 * "Import policy file" button that picks a file and a "Scan policy QR"
 * button that scans one, each handing it to [PolicyImportActivity]. Must be called from `onCreate`, since it registers
 * an activity result. When the store cannot be built the card shows the
 * unreadable status and the rest of Settings keeps working. Its messages are
 * shown through [messages], the holder of the screen.
 */
internal fun SettingsActivity.buildEnterprisePolicySection(parent: LinearLayout, messages: HeldMessages) {
    val dp = { value: Int -> UIHelpers.dpToPxInt(this, value) }
    val card = PremiumCardFactory.createElevatedCard(this).apply {
        layoutParams = LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.WRAP_CONTENT,
        ).apply { setMargins(dp(4), dp(6), dp(4), dp(18)) }
    }
    PremiumCardFactory.setNonInteractive(card)

    val content = LinearLayout(this).apply {
        orientation = LinearLayout.VERTICAL
        setPadding(dp(16), dp(16), dp(16), dp(16))
    }
    content.addView(TextView(this).apply {
        text = getString(R.string.enterprise_policy_section_title)
        setTextAppearance(com.google.android.material.R.style.TextAppearance_Material3_TitleMedium)
    })
    content.addView(TextView(this).apply {
        text = getString(R.string.enterprise_policy_section_desc)
        setTextAppearance(com.google.android.material.R.style.TextAppearance_Material3_BodySmall)
        setPadding(0, dp(4), 0, dp(8))
    })
    val status = TextView(this).apply {
        text = getString(R.string.enterprise_policy_status_none)
        setTextAppearance(com.google.android.material.R.style.TextAppearance_Material3_BodyMedium)
        setPadding(0, dp(4), 0, dp(8))
    }
    content.addView(status)
    val derivation = TextView(this).apply {
        setTextAppearance(com.google.android.material.R.style.TextAppearance_Material3_BodyMedium)
        setPadding(0, 0, 0, dp(8))
        isVisible = false
    }
    content.addView(derivation)

    val picker = registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) {
            startActivity(
                Intent(this, PolicyImportActivity::class.java)
                    .setData(uri)
                    .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
            )
        }
    }
    content.addView(MaterialButton(
        this, null, com.google.android.material.R.attr.materialButtonOutlinedStyle
    ).apply {
        text = getString(R.string.enterprise_policy_import_button)
        setOnClickListener { picker.launch(arrayOf("application/json", "text/plain", "*/*")) }
    })

    val scanner = registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
        onPolicyScanResult(QrScanResult.from(result)) { message ->
            messages.show(Snackbar.make(card, message, Snackbar.LENGTH_LONG))
        }
    }
    content.addView(MaterialButton(
        this, null, com.google.android.material.R.attr.materialButtonOutlinedStyle
    ).apply {
        text = getString(R.string.enterprise_policy_scan_button)
        setOnClickListener { scanner.launch(policyScanIntent(this@buildEnterprisePolicySection)) }
    })

    card.addView(content)
    parent.addView(card)

    lifecycleScope.launch {
        val store = try {
            withContext(Dispatchers.IO) { EnterprisePolicyStoreHolder.get(applicationContext) }
        } catch (e: Exception) {
            Log.w(TAG, "Policy store unavailable: ${e.javaClass.simpleName}")
            status.text = enterprisePolicyStatus(EffectivePolicy.Unreadable, resources)
            return@launch
        }
        repeatOnLifecycle(Lifecycle.State.STARTED) {
            store.effectivePolicy.collect {
                status.text = enterprisePolicyStatus(it, resources)
                derivation.text = policyDerivationStatus(it, resources)
                derivation.isVisible = derivation.text.isNotEmpty()
            }
        }
    }
}
