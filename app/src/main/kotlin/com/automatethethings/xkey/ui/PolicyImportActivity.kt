package com.automatethethings.xkey.ui

import android.content.ContentResolver
import android.content.Intent
import android.net.Uri
import android.os.Bundle
import android.util.Log
import android.view.ViewGroup
import android.widget.Button
import android.widget.LinearLayout
import android.widget.TextView
import android.widget.Toast
import androidx.annotation.VisibleForTesting
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.IntentCompat
import androidx.lifecycle.lifecycleScope
import com.automatethethings.xkey.R
import com.automatethethings.xkey.enterprise.ApplyResult
import com.automatethethings.xkey.enterprise.EffectivePolicy
import com.automatethethings.xkey.enterprise.EnterprisePolicyStoreHolder
import com.automatethethings.xkey.enterprise.ManagedKeyName
import com.automatethethings.xkey.enterprise.PolicyDelivery
import com.automatethethings.xkey.enterprise.PolicyIntake
import com.automatethethings.xkey.enterprise.PolicyPreview
import com.automatethethings.xkey.enterprise.PolicySourceKind
import com.automatethethings.xkey.enterprise.RefusalReason
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.InputStream
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * Imports a signed organization policy the user shares or opens: reads the
 * file, previews it against the stored pin and serial, and applies it only
 * after the user confirms a dialog naming the organization, serial and
 * signing key, and how PINs and vault passphrases are derived under it. A refused file shows the reason and no dialog.
 *
 * The SO key comes only from the intake's trust anchor, never from the user;
 * with no stored pin the import is refused and the screen says the policy
 * must first arrive through managed configuration or enrolment.
 */
class PolicyImportActivity : AppCompatActivity() {

    @VisibleForTesting
    internal lateinit var statusView: TextView
        private set

    /** The confirmation dialog, while one is showing. */
    @VisibleForTesting
    internal var confirmDialog: AlertDialog? = null
        private set

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        title = getString(R.string.policy_import_title)
        val pad = UIHelpers.dpToPxInt(this, 24)
        statusView = TextView(this).apply {
            text = getString(R.string.policy_import_checking)
            setTextAppearance(com.google.android.material.R.style.TextAppearance_Material3_BodyLarge)
        }
        val close = Button(this).apply {
            text = getString(R.string.policy_import_close)
            setOnClickListener { finish() }
        }
        setContentView(LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(pad, pad, pad, pad)
            addView(statusView, ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT)
            addView(close, ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT)
        })
        lifecycleScope.launch { previewImport(intent) }
    }

    override fun onDestroy() {
        confirmDialog?.dismiss()
        confirmDialog = null
        super.onDestroy()
    }

    private suspend fun previewImport(intent: Intent) {
        val read = withContext(Dispatchers.IO) { readIntent(intent) }
        val bytes = when (read) {
            PolicyImportReader.ReadResult.TooLarge -> return showMessage(getString(R.string.policy_import_too_large))
            PolicyImportReader.ReadResult.Unreadable -> return showMessage(getString(R.string.policy_import_unreadable))
            is PolicyImportReader.ReadResult.Bytes -> read.bytes
        }
        val intake = try {
            intakeForTest ?: withContext(Dispatchers.IO) {
                PolicyIntake.of(EnterprisePolicyStoreHolder.get(applicationContext), ManagedKeyName(applicationContext))
            }
        } catch (e: Exception) {
            Log.w(TAG, "Policy store unavailable: ${e.javaClass.simpleName}")
            return showRefusal(RefusalReason.STORE_UNREADABLE)
        }
        when (val preview = withContext(Dispatchers.IO) { intake.previewPolicy(KIND, bytes) }) {
            is PolicyPreview.Refused -> showRefusal(preview.reason)
            is PolicyPreview.Accepted -> confirm(intake, bytes, preview)
        }
    }

    private fun confirm(intake: PolicyIntake, bytes: ByteArray, preview: PolicyPreview.Accepted) {
        if (isFinishing || isDestroyed) return
        val policy = preview.policy
        statusView.text = getString(R.string.policy_import_confirm_title)
        confirmDialog = MaterialAlertDialogBuilder(this)
            .setTitle(R.string.policy_import_confirm_title)
            .setMessage(
                getString(
                    R.string.policy_import_confirm_message,
                    policy.organizationName ?: policy.orgId,
                    policy.orgId,
                    policy.policySerial,
                    preview.keyId,
                ) + "\n" + policyDerivationStatus(EffectivePolicy.Applied(policy), resources)
            )
            .setPositiveButton(R.string.policy_import_apply) { _, _ -> applyConfirmed(intake, bytes) }
            .setNegativeButton(android.R.string.cancel) { _, _ -> finish() }
            .setOnCancelListener { finish() }
            .showCounted()
    }

    private fun applyConfirmed(intake: PolicyIntake, bytes: ByteArray) {
        confirmDialog = null
        lifecycleScope.launch {
            val result = withContext(Dispatchers.IO) {
                val key = intake.trustAnchor.anchorFor(KIND)
                intake.submitPolicy(KIND, PolicyDelivery(bytes, null, key))
            }
            val message = when (result) {
                is ApplyResult.Applied -> getString(R.string.policy_import_applied, result.policy.policySerial)
                ApplyResult.Unchanged -> getString(R.string.policy_import_unchanged)
                is ApplyResult.Refused -> getString(R.string.policy_import_not_applied, getString(refusalText(result.reason)))
            }
            Toast.makeText(applicationContext, message, Toast.LENGTH_LONG).show()
            finish()
        }
    }

    private fun showRefusal(reason: RefusalReason) {
        val text = if (reason == RefusalReason.NO_KEY) {
            getString(R.string.policy_import_no_key)
        } else {
            getString(R.string.policy_import_refused, getString(refusalText(reason)))
        }
        showMessage(text)
    }

    private fun showMessage(text: String) {
        if (isDestroyed) return
        statusView.text = text
    }

    /** The bytes the intent carries: a shared or opened stream, else shared text. */
    private fun readIntent(intent: Intent): PolicyImportReader.ReadResult {
        val limit = PolicyIntake.MAX_ENVELOPE_BYTES
        val uri = if (intent.action == Intent.ACTION_SEND) {
            IntentCompat.getParcelableExtra(intent, Intent.EXTRA_STREAM, Uri::class.java)
        } else {
            intent.data
        }
        if (uri != null) {
            if (!isForeignContent(uri)) return PolicyImportReader.ReadResult.Unreadable
            return PolicyImportReader.read(contentResolver, uri, limit)
        }
        val text = intent.getCharSequenceExtra(Intent.EXTRA_TEXT)?.toString()
            ?: return PolicyImportReader.ReadResult.Unreadable
        return PolicyImportReader.fromText(text, limit)
    }

    /**
     * Only a `content:` URI from another app's provider is read, so a sender
     * cannot make this app open its own files or providers.
     */
    private fun isForeignContent(uri: Uri): Boolean {
        if (uri.scheme != ContentResolver.SCHEME_CONTENT) return false
        val authority = uri.authority ?: return false
        val owner = packageManager.resolveContentProvider(authority, 0)?.packageName
        return owner != packageName
    }

    companion object {
        private const val TAG = "PolicyImportActivity"
        private val KIND = PolicySourceKind.USER_IMPORT

        /** Replaces the intake built from the app's store; tests only. */
        @VisibleForTesting
        @Volatile
        internal var intakeForTest: PolicyIntake? = null

        /** The text explaining [reason], ending in a full stop. */
        internal fun refusalText(reason: RefusalReason): Int = when (reason) {
            RefusalReason.BAD_FORMAT -> R.string.policy_refused_bad_format
            RefusalReason.BAD_ALG -> R.string.policy_refused_bad_alg
            RefusalReason.BAD_SIGNATURE -> R.string.policy_refused_bad_signature
            RefusalReason.WRONG_KEY -> R.string.policy_refused_wrong_key
            RefusalReason.NO_KEY -> R.string.policy_refused_no_key
            RefusalReason.LOW_SERIAL -> R.string.policy_refused_low_serial
            RefusalReason.NOT_YET_VALID -> R.string.policy_refused_not_yet_valid
            RefusalReason.EXPIRED -> R.string.policy_refused_expired
            RefusalReason.PIN_MISMATCH -> R.string.policy_refused_pin_mismatch
            RefusalReason.RETIRED_KEY -> R.string.policy_refused_retired_key
            RefusalReason.STORE_UNREADABLE -> R.string.policy_refused_store_unreadable
            RefusalReason.STORE_WRITE_FAILED -> R.string.policy_refused_store_write_failed
        }
    }
}

/** Reads a policy file without ever holding more than its limit plus one byte. */
internal object PolicyImportReader {

    sealed interface ReadResult {
        class Bytes(val bytes: ByteArray) : ReadResult
        data object TooLarge : ReadResult
        data object Unreadable : ReadResult
    }

    /** Reads [uri] through [resolver]: at most [limit] bytes, else [ReadResult.TooLarge]. */
    fun read(resolver: ContentResolver, uri: Uri, limit: Int): ReadResult =
        readFrom({ resolver.openInputStream(uri) }, limit)

    /** Shared text, as UTF-8: at most [limit] bytes, else [ReadResult.TooLarge]. */
    fun fromText(text: String, limit: Int): ReadResult {
        val bytes = text.toByteArray(Charsets.UTF_8)
        return if (bytes.size > limit) ReadResult.TooLarge else ReadResult.Bytes(bytes)
    }

    /** Reads the stream [open] returns; a null stream or a read failure is [ReadResult.Unreadable]. */
    internal fun readFrom(open: () -> InputStream?, limit: Int): ReadResult = try {
        open()?.use { readLimited(it, limit) } ?: ReadResult.Unreadable
    } catch (e: IOException) {
        ReadResult.Unreadable
    } catch (e: SecurityException) {
        ReadResult.Unreadable
    } catch (e: IllegalArgumentException) {
        ReadResult.Unreadable
    }

    private fun readLimited(input: InputStream, limit: Int): ReadResult {
        val out = ByteArrayOutputStream()
        val buffer = ByteArray(BUFFER_BYTES)
        var total = 0
        while (total <= limit) {
            val n = input.read(buffer, 0, minOf(buffer.size, limit + 1 - total))
            if (n < 0) break
            out.write(buffer, 0, n)
            total += n
        }
        return if (total > limit) ReadResult.TooLarge else ReadResult.Bytes(out.toByteArray())
    }

    private const val BUFFER_BYTES = 8192
}
