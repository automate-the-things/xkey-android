// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Copyright (c) 2025 Jeremy Hahn
 * Copyright (c) 2025 Automate The Things, LLC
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

package com.automatethethings.xkey.ui

import android.content.Intent
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.net.Uri
import android.os.Bundle
import android.util.TypedValue
import android.view.Gravity
import android.view.MenuItem
import android.view.View
import android.view.ViewGroup
import android.widget.Button
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.RadioButton
import android.widget.RadioGroup
import android.widget.ScrollView
import android.widget.Spinner
import android.widget.ArrayAdapter
import android.widget.TextView
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.appcompat.widget.Toolbar
import androidx.core.content.ContextCompat
import androidx.lifecycle.lifecycleScope
import com.automatethethings.xkey.R
import com.automatethethings.xkey.audit.AuditLogger
import com.automatethethings.xkey.crypto.KeystoreManager
import com.automatethethings.xkey.media.CoSignAcceptance
import com.automatethethings.xkey.media.CoSignAppendResult
import com.automatethethings.xkey.media.CoSignParseResult
import com.automatethethings.xkey.media.CoSignPayload
import com.automatethethings.xkey.media.CoSignPayloadError
import com.automatethethings.xkey.media.CoSignRefusal
import com.automatethethings.xkey.media.CoSignRequest
import com.automatethethings.xkey.media.CoSignResponse
import com.automatethethings.xkey.media.ContentAuthenticityData
import com.automatethethings.xkey.media.MediaHasher
import com.automatethethings.xkey.media.XmpMetadataHelper
import com.automatethethings.xkey.qr.QrCodeGenerator
import com.automatethethings.xkey.storage.XKeyDatabase
import com.automatethethings.xkey.storage.orRefuse
import com.automatethethings.xkey.storage.readOwnPublicKeyDer
import com.google.android.material.card.MaterialCardView
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import com.google.android.material.snackbar.Snackbar
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File
import java.io.IOException
import java.time.Clock

class CoSignActivity : AppCompatActivity() {

    private lateinit var keystoreManager: KeystoreManager
    private var selectedUri: Uri? = null
    private var currentSignatureData: ContentAuthenticityData? = null
    private val messages = HeldMessages()
    private lateinit var rootLayout: LinearLayout
    private lateinit var signaturesContainer: LinearLayout
    private lateinit var qrImageView: ImageView
    private lateinit var initiatorSection: LinearLayout
    private lateinit var witnessSection: LinearLayout
    private lateinit var bleSection: LinearLayout
    private lateinit var selectMediaButton: Button
    private lateinit var selectedFileText: TextView
    private lateinit var keySpinner: Spinner
    private var signingKeyIds = listOf<String>()

    /** Each offered row's key type, index-aligned with [signingKeyIds]. */
    private var signingKeyTypes = listOf<String>()
    private var signingKeyMaterials = listOf<ByteArray?>()

    private lateinit var witnessQrImage: ImageView
    private lateinit var witnessQrLabel: TextView

    // OpenDocument, not GetContent: the owner's co-sign is written back to this Uri.
    private val mediaPicker = registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        uri?.let { onMediaSelected(it) }
    }

    private val requestScanner = registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
        onScanResult(QrScanResult.from(result)) { onRequestScanned(it) }
    }

    private val responseScanner = registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
        onScanResult(QrScanResult.from(result)) { onResponseScanned(it) }
    }

    /** The signing keys, once loaded; the request prompt waits for them after a recreation. */
    private val signingKeysLoaded = CompletableDeferred<Unit>()

    /** The last read of the signing keys failed, so [signingKeyIds] says nothing about the stored keys. */
    private var signingKeysUnread = false

    /** The key id to select once the key list loads (restored after a recreation). */
    private var pendingKeyId: String? = null

    /** The signature read of [selectedUri]; an append waits for it. */
    private var mediaLoad: Job? = null

    /**
     * One media selection: the file chosen and the count of selections made
     * so far. Every job that suspends for the selected media records the
     * selection it started for, and publishes only through [isCurrentMedia].
     */
    private data class MediaSelection(val generation: Long, val uri: Uri?)

    /** Bumped on every selection ([selectMedia]); an older job's selection no longer matches. */
    private var mediaGeneration = 0L

    private fun currentMedia(): MediaSelection = MediaSelection(mediaGeneration, selectedUri)

    /**
     * The one publish check (main thread): a job's result (signature card,
     * request QR, witness QR, appended response) shows only while the media
     * it was started for is still the selected one. Another selection made
     * while the job was suspended leaves its result unshown.
     */
    private fun isCurrentMedia(selection: MediaSelection): Boolean = selection == currentMedia()

    /**
     * The content hash of the request QR shown for the selected media, or
     * null when none is. A scanned response is appended only to a selection
     * that showed a request, and only while the file still has that hash.
     */
    private var publishedRequest: Pair<MediaSelection, String>? = null

    /** The published request's hash, if it was published for the current selection. */
    private fun currentRequestHash(): String? =
        publishedRequest?.takeIf { isCurrentMedia(it.first) }?.second

    private fun coSignScanIntent(): Intent = Intent(this, QrScannerActivity::class.java)
        .putExtra(QrScannerActivity.EXTRA_PAYLOAD_KIND, QrPayloadKind.COSIGN.name)

    private fun onScanResult(scan: QrScanResult, onScanned: (String) -> Unit) {
        when (scan) {
            is QrScanResult.Scanned -> onScanned(scan.value)
            QrScanResult.CameraDenied ->
                messages.show(Snackbar.make(rootLayout, getString(R.string.qr_camera_denied), Snackbar.LENGTH_LONG))
            QrScanResult.Cancelled -> Unit
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        keystoreManager = KeystoreManager(this)
        // Restored before buildUI loads the keys, and before onStart delivers a
        // scan result that was pending when the previous instance went away.
        pendingKeyId = savedInstanceState?.getString(STATE_KEY_ID)
        buildUI()
        savedInstanceState?.let { restoreExchange(it) }
    }

    override fun onSaveInstanceState(outState: Bundle) {
        super.onSaveInstanceState(outState)
        outState.putString(STATE_MEDIA_URI, selectedUri?.toString())
        outState.putBoolean(STATE_WITNESS_MODE, witnessSection.visibility == View.VISIBLE)
        outState.putString(STATE_KEY_ID, selectedKeyId() ?: pendingKeyId)
        // A response scan can outlive this instance; the restored one accepts
        // a response only for the request this one showed.
        outState.putString(STATE_REQUEST_HASH, currentRequestHash())
    }

    private fun restoreExchange(state: Bundle) {
        if (state.getBoolean(STATE_WITNESS_MODE)) {
            initiatorSection.visibility = View.GONE
            witnessSection.visibility = View.VISIBLE
        }
        state.getString(STATE_MEDIA_URI)?.let { uri ->
            val restored = Uri.parse(uri)
            selectMedia(restored)
            state.getString(STATE_REQUEST_HASH)?.let { publishedRequest = currentMedia() to it }
        }
    }

    /** The key the spinner selects, or null before the key list has loaded. */
    private fun selectedKeyId(): String? {
        val index = keySpinner.selectedItemPosition
        return if (signingKeysLoaded.isCompleted && index in signingKeyIds.indices) signingKeyIds[index] else null
    }

    override fun onOptionsItemSelected(item: MenuItem): Boolean {
        if (item.itemId == android.R.id.home) { finish(); return true }
        return super.onOptionsItemSelected(item)
    }

    private fun buildUI() {
        val scrollView = ScrollView(this).apply {
            layoutParams = ViewGroup.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.MATCH_PARENT
            )
            setBackgroundColor(
                UIHelpers.resolveThemeColor(
                    this@CoSignActivity,
                    com.google.android.material.R.attr.colorSurface
                )
            )
        }

        rootLayout = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            layoutParams = ViewGroup.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
            )
        }

        // Premium gradient toolbar.
        // Kept off PremiumToolbar.install: this bar shows the default dark back
        // arrow and does not turn on show-home, which install would change.
        val toolbarContainer = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
            )
            background = GradientDrawable(
                GradientDrawable.Orientation.LEFT_RIGHT,
                intArrayOf(
                    ContextCompat.getColor(this@CoSignActivity, R.color.gradient_primary_start),
                    ContextCompat.getColor(this@CoSignActivity, R.color.gradient_primary_end)
                )
            )
        }

        val toolbar = Toolbar(this).apply {
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                UIHelpers.resolveActionBarSize(this@CoSignActivity)
            )
            setBackgroundColor(Color.TRANSPARENT)
            title = getString(R.string.cosign_title)
            setTitleTextColor(ContextCompat.getColor(this@CoSignActivity, R.color.on_primary))
            elevation = 0f
        }

        val toolbarSubtitle = TextView(this).apply {
            text = getString(R.string.cosign_subtitle)
            textSize = 14f
            setTextColor(
                UIHelpers.applyAlpha(
                    ContextCompat.getColor(this@CoSignActivity, R.color.on_primary),
                    0.85f
                )
            )
            setPadding(dpToPx(72), 0, dpToPx(16), dpToPx(12))
        }

        toolbarContainer.addView(toolbar)
        toolbarContainer.addView(toolbarSubtitle)
        rootLayout.addView(toolbarContainer)

        setSupportActionBar(toolbar)
        supportActionBar?.setDisplayHomeAsUpEnabled(true)

        val contentPadding = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            val pad = dpToPx(16)
            setPadding(pad, pad, pad, pad)
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
            )
        }

        // Select media section
        selectedFileText = TextView(this).apply {
            text = getString(R.string.cosign_no_file_selected)
            setTextColor(resolveThemeColor(com.google.android.material.R.attr.colorOnSurfaceVariant))
            textSize = 14f
        }
        selectMediaButton = Button(this).apply {
            text = getString(R.string.cosign_select_media)
            setOnClickListener { mediaPicker.launch(arrayOf("image/jpeg")) }
        }
        contentPadding.addView(selectMediaButton)
        contentPadding.addView(selectedFileText)

        // Key selector
        val keyLabel = TextView(this).apply {
            text = getString(R.string.file_operation_select_key)
            textSize = 14f
            setTextColor(resolveThemeColor(com.google.android.material.R.attr.colorOnSurface))
            val lp = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT)
            lp.topMargin = dpToPx(12)
            layoutParams = lp
        }
        contentPadding.addView(keyLabel)

        keySpinner = CountedSpinner(this)
        keySpinner.onItemSelectedListener = object : android.widget.AdapterView.OnItemSelectedListener {
            override fun onItemSelected(parent: android.widget.AdapterView<*>?, view: View?, position: Int, id: Long) =
                clearInitiatorQR()

            override fun onNothingSelected(parent: android.widget.AdapterView<*>?) = clearInitiatorQR()
        }
        contentPadding.addView(keySpinner)
        loadSigningKeys()

        // Existing signatures card
        val sigCard = PremiumCardFactory.createCompactCard(this).apply {
            val lp = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT)
            lp.topMargin = dpToPx(16)
            layoutParams = lp
        }
        signaturesContainer = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            val pad = dpToPx(16)
            setPadding(pad, pad, pad, pad)
        }
        val sigTitle = TextView(this).apply {
            text = getString(R.string.cosign_current_signatures)
            textSize = 16f
            setTypeface(null, Typeface.BOLD)
            setTextColor(resolveThemeColor(androidx.appcompat.R.attr.colorPrimary))
        }
        signaturesContainer.addView(sigTitle)
        val noSigText = TextView(this).apply {
            text = getString(R.string.cosign_signature_placeholder)
            textSize = 13f
            setTextColor(paletteColor(R.color.security_neutral))
            val lp = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT)
            lp.topMargin = dpToPx(8)
            layoutParams = lp
        }
        signaturesContainer.addView(noSigText)
        sigCard.addView(signaturesContainer)
        contentPadding.addView(sigCard)

        // Mode selector
        val modeGroup = RadioGroup(this).apply {
            orientation = RadioGroup.HORIZONTAL
            val lp = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT)
            lp.topMargin = dpToPx(16)
            layoutParams = lp
        }
        val qrRadio = RadioButton(this).apply { text = getString(R.string.cosign_mode_qr); id = View.generateViewId(); isChecked = true }
        val bleRadio = RadioButton(this).apply { text = getString(R.string.cosign_mode_ble); id = View.generateViewId() }
        modeGroup.addView(qrRadio)
        modeGroup.addView(bleRadio)
        contentPadding.addView(modeGroup)

        // Initiator section (QR)
        initiatorSection = buildInitiatorSection()
        contentPadding.addView(initiatorSection)

        // Witness section (QR)
        witnessSection = buildWitnessSection()
        witnessSection.visibility = View.GONE
        contentPadding.addView(witnessSection)

        // BLE section
        bleSection = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            visibility = View.GONE
            val lp = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT)
            lp.topMargin = dpToPx(16)
            layoutParams = lp
        }
        val bleCard = MaterialCardView(this).apply {
            radius = dpToPx(12).toFloat()
            cardElevation = dpToPx(2).toFloat()
        }
        val bleContent = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            val pad = dpToPx(24)
            setPadding(pad, pad, pad, pad)
            gravity = Gravity.CENTER
        }
        bleContent.addView(TextView(this).apply {
            text = getString(R.string.cosign_waiting_ble)
            textSize = 14f
            setTextColor(resolveThemeColor(com.google.android.material.R.attr.colorOnSurfaceVariant))
            gravity = Gravity.CENTER
        })
        bleCard.addView(bleContent)
        bleSection.addView(bleCard)
        contentPadding.addView(bleSection)

        modeGroup.setOnCheckedChangeListener { _, checkedId ->
            when (checkedId) {
                qrRadio.id -> {
                    initiatorSection.visibility = View.VISIBLE
                    witnessSection.visibility = View.GONE
                    bleSection.visibility = View.GONE
                }
                bleRadio.id -> {
                    initiatorSection.visibility = View.GONE
                    witnessSection.visibility = View.GONE
                    bleSection.visibility = View.VISIBLE
                }
            }
        }

        rootLayout.addView(contentPadding)
        scrollView.addView(rootLayout)
        setContentView(scrollView)
    }

    private fun buildInitiatorSection(): LinearLayout {
        val section = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            val lp = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT)
            lp.topMargin = dpToPx(16)
            layoutParams = lp
        }

        section.addView(TextView(this).apply {
            text = getString(R.string.cosign_initiator_title)
            textSize = 16f
            setTypeface(null, Typeface.BOLD)
            setTextColor(resolveThemeColor(androidx.appcompat.R.attr.colorPrimary))
        })

        val generateQrButton = Button(this).apply {
            text = getString(R.string.cosign_generate_qr)
            val lp = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT)
            lp.topMargin = dpToPx(8)
            layoutParams = lp
            setOnClickListener { generateInitiatorQR() }
        }
        section.addView(generateQrButton)

        qrImageView = ImageView(this).apply {
            val size = dpToPx(256)
            layoutParams = LinearLayout.LayoutParams(size, size).apply {
                gravity = Gravity.CENTER_HORIZONTAL
                topMargin = dpToPx(12)
            }
            visibility = View.GONE
        }
        section.addView(qrImageView)

        val scanResponseButton = Button(this).apply {
            text = getString(R.string.cosign_scan_response)
            val lp = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT)
            lp.topMargin = dpToPx(8)
            layoutParams = lp
            setOnClickListener {
                if (currentSignatureData == null || selectedUri == null) {
                    messages.show(Snackbar.make(rootLayout, getString(R.string.cosign_select_media_first), Snackbar.LENGTH_SHORT))
                } else {
                    responseScanner.launch(coSignScanIntent())
                }
            }
        }
        section.addView(scanResponseButton)

        // Button to switch to witness mode
        val switchToWitnessButton = Button(this).apply {
            text = getString(R.string.cosign_witness_title)
            val lp = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT)
            lp.topMargin = dpToPx(16)
            layoutParams = lp
            setOnClickListener {
                initiatorSection.visibility = View.GONE
                witnessSection.visibility = View.VISIBLE
            }
        }
        section.addView(switchToWitnessButton)

        return section
    }

    private fun buildWitnessSection(): LinearLayout {
        val section = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            val lp = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT)
            lp.topMargin = dpToPx(16)
            layoutParams = lp
        }

        section.addView(TextView(this).apply {
            text = getString(R.string.cosign_witness_title)
            textSize = 16f
            setTypeface(null, Typeface.BOLD)
            setTextColor(resolveThemeColor(androidx.appcompat.R.attr.colorPrimary))
        })

        section.addView(TextView(this).apply {
            text = getString(R.string.cosign_witness_description)
            textSize = 13f
            setTextColor(resolveThemeColor(com.google.android.material.R.attr.colorOnSurfaceVariant))
            val lp = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT)
            lp.topMargin = dpToPx(4)
            layoutParams = lp
        })

        val scanRequestButton = Button(this).apply {
            text = getString(R.string.cosign_scan_request)
            val lp = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT)
            lp.topMargin = dpToPx(12)
            layoutParams = lp
            setOnClickListener { requestScanner.launch(coSignScanIntent()) }
        }
        section.addView(scanRequestButton)

        witnessQrLabel = TextView(this).apply {
            text = getString(R.string.cosign_show_response)
            textSize = 13f
            setTextColor(resolveThemeColor(com.google.android.material.R.attr.colorOnSurfaceVariant))
            gravity = Gravity.CENTER_HORIZONTAL
            val lp = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT)
            lp.topMargin = dpToPx(12)
            layoutParams = lp
            visibility = View.GONE
        }
        section.addView(witnessQrLabel)

        witnessQrImage = ImageView(this).apply {
            val size = dpToPx(256)
            layoutParams = LinearLayout.LayoutParams(size, size).apply {
                gravity = Gravity.CENTER_HORIZONTAL
                topMargin = dpToPx(8)
            }
            visibility = View.GONE
            tag = "witnessQr"
        }
        section.addView(witnessQrImage)

        // Back to initiator button
        val backButton = Button(this).apply {
            text = getString(R.string.cosign_initiator_title)
            val lp = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT)
            lp.topMargin = dpToPx(16)
            layoutParams = lp
            setOnClickListener {
                witnessSection.visibility = View.GONE
                initiatorSection.visibility = View.VISIBLE
            }
        }
        section.addView(backButton)

        return section
    }

    private fun onMediaSelected(uri: Uri) {
        try {
            contentResolver.takePersistableUriPermission(
                uri,
                Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_GRANT_WRITE_URI_PERMISSION
            )
        } catch (_: SecurityException) {
            // The provider grants no persistable permission; the session grant still covers this screen.
        }

        selectMedia(uri)
    }

    /**
     * Makes [uri] the selected media, for a pick and for a restore alike. It
     * starts a new [MediaSelection], so every job still suspended for the
     * previous one (the request QR's key read, the signature read) publishes
     * nothing; the request QR job and the signature read are also cancelled,
     * and the previous media's request is no longer one a response answers.
     */
    private fun selectMedia(uri: Uri) {
        mediaLoad?.cancel()
        mediaLoad = null
        clearInitiatorQR()
        mediaGeneration++
        selectedUri = uri
        currentSignatureData = null
        publishedRequest = null
        selectedFileText.text = uri.lastPathSegment ?: uri.toString()
        loadSignatures(uri, currentMedia())
    }

    /** Reads the media's signature data into [currentSignatureData] and the card, while [selection] is current. */
    private fun loadSignatures(uri: Uri, selection: MediaSelection) {
        mediaLoad = lifecycleScope.launch(Dispatchers.IO) {
            try {
                val mimeType = contentResolver.getType(uri)
                val sigData = XmpMetadataHelper.readSignatureFromUri(contentResolver, uri, mimeType)

                withContext(Dispatchers.Main) {
                    if (!isCurrentMedia(selection)) return@withContext
                    currentSignatureData = sigData
                    updateSignaturesDisplay(sigData)
                    if (sigData == null) {
                        messages.show(Snackbar.make(rootLayout, getString(R.string.cosign_no_signature_data), Snackbar.LENGTH_LONG))
                    }
                }
            } catch (e: Exception) {
                withContext(Dispatchers.Main) {
                    if (!isCurrentMedia(selection)) return@withContext
                    // The card would otherwise keep the previous media's signatures.
                    showInsteadOfSignatures(R.string.verified_viewer_check_failed, R.color.security_warning)
                    messages.show(Snackbar.make(
                        rootLayout,
                        getString(R.string.cosign_read_signatures_error, e.message ?: ""),
                        Snackbar.LENGTH_SHORT
                    ))
                }
            }
        }
    }

    /** Empties the signatures card, except for its title. */
    private fun clearSignaturesDisplay() {
        while (signaturesContainer.childCount > 1) {
            signaturesContainer.removeViewAt(1)
        }
    }

    /** Shows [message] in the signatures card in place of a list. */
    private fun showInsteadOfSignatures(message: Int, color: Int) {
        clearSignaturesDisplay()
        signaturesContainer.addView(TextView(this).apply {
            text = getString(message)
            textSize = 13f
            setTextColor(paletteColor(color))
        })
    }

    private fun updateSignaturesDisplay(data: ContentAuthenticityData?) {
        if (data == null || data.signatures.isEmpty()) {
            showInsteadOfSignatures(R.string.verify_no_signatures, R.color.security_neutral)
            return
        }

        clearSignaturesDisplay()
        signaturesContainer.addView(TextView(this).apply {
            text = getString(R.string.cosign_hash_preview, data.contentHash.take(16))
            textSize = 12f
            setTextColor(resolveThemeColor(com.google.android.material.R.attr.colorOnSurfaceVariant))
            setTypeface(Typeface.MONOSPACE)
        })

        data.signatures.forEach { sig ->
            val sigView = TextView(this).apply {
                text = "${sig.role.name}: ${sig.signerName ?: sig.keyFingerprint.take(16)}... (${sig.algorithm})"
                textSize = 13f
                setTextColor(paletteColor(R.color.tertiary))
                val lp = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT)
                lp.topMargin = dpToPx(4)
                layoutParams = lp
            }
            signaturesContainer.addView(sigView)
        }
    }

    /**
     * Takes down the initiator QR (#255 verify r4): before every generate
     * attempt and on every key change, so a refused attempt, or another
     * selected key, never leaves an earlier key's QR on screen.
     */
    private fun clearInitiatorQR() {
        // A QR still being read for the earlier attempt or key is never drawn.
        initiatorQrJob?.cancel()
        initiatorQrJob = null
        if (!::qrImageView.isInitialized) return
        qrImageView.setImageDrawable(null)
        qrImageView.visibility = View.GONE
    }

    private fun generateInitiatorQR() {
        clearInitiatorQR()
        val data = currentSignatureData
        if (data == null) {
            val message = if (selectedUri == null) R.string.cosign_select_media_first else R.string.cosign_no_signature_data
            messages.show(Snackbar.make(rootLayout, getString(message), Snackbar.LENGTH_SHORT))
            return
        }

        val selectedKeyIndex = keySpinner.selectedItemPosition
        if (selectedKeyIndex < 0 || signingKeyIds.isEmpty()) {
            showNoKeySelected()
            // The user chooses from the list this read fills and presses Generate QR again.
            if (signingKeysUnread) loadSigningKeys()
            return
        }
        val keyId = signingKeyIds[selectedKeyIndex]
        // Through the screens' refusal choke point (#255 review r7, verify
        // r3): a key store that cannot be read, or a public key that cannot
        // be read, is a refusal shown here and no QR, never an exception out
        // of the Generate QR listener and never the key id in the owner's
        // place.
        // The key is read under the namespace its row really lives in
        // (a phone-registered FIDO2 row is a credential, every other row a
        // general key: [initiatorKeyKind]).
        val kind = initiatorKeyKind(keystoreManager, keyId, signingKeyTypes[selectedKeyIndex], signingKeyMaterials[selectedKeyIndex])
        // The key's validated public key, read inside its use gate: a
        // software record that does not open is refused, never named as the
        // owner. A key change or a later attempt cancels this read
        // ([clearInitiatorQR]), so its QR is never drawn under another key.
        val keystore = keystoreManager
        // The media this QR is for: a selection made while the key read is
        // suspended cancels this job, and [isCurrentMedia] refuses to show
        // its QR should the read finish anyway.
        val selection = currentMedia()
        initiatorQrJob = lifecycleScope.launch {
            var refusal: Int? = null
            val pubKeyDer = withContext(Dispatchers.IO) {
                val gate = com.automatethethings.xkey.storage.KeyPolicyStore.of(XKeyDatabase.getInstance(this@CoSignActivity), keystore)
                readStoredData("CoSignActivity", {
                    keystore.readOwnPublicKeyDer(gate, keyId, kind)
                        .orRefuse(R.string.cosign_owner_key_unavailable) { refusal = it }
                }) {
                    refusal = R.string.cosign_owner_key_unavailable
                    null
                }
            }
            if (!isCurrentMedia(selection)) return@launch
            if (pubKeyDer == null) {
                refusal?.let { messages.show(Snackbar.make(rootLayout, getString(it), Snackbar.LENGTH_SHORT)) }
                return@launch
            }
            val fingerprint = MediaHasher.hashBytes(pubKeyDer)

            val qrPayload = CoSignRequest.of(data, fingerprint).toJsonString()

            val bitmap = QrCodeGenerator.generate(qrPayload, dpToPx(256))
            qrImageView.setImageBitmap(bitmap)
            qrImageView.visibility = View.VISIBLE
            publishedRequest = selection to data.contentHash

            AuditLogger.logCoSignInitiated(data.contentHash)
        }
    }

    /** The read of the QR [generateInitiatorQR] draws, while it runs. */
    private var initiatorQrJob: Job? = null

    private fun signAsWitness(request: CoSignRequest, keyId: String) {
        // The witness QR answers the scanned request, not the selected media;
        // it is still published through [isCurrentMedia], so a media
        // selection made while the prompt is up drops it.
        val selection = currentMedia()
        lifecycleScope.launch(Dispatchers.IO) {
            try {
                val db = XKeyDatabase.getInstance(this@CoSignActivity)
                val keyEntity = db.keyDao().getByKeyId(keyId)
                    ?: throw Exception("Key not found")

                // The witness's owner identity, read before signing through the
                // screens' refusal choke point (#255 verify r3): no response
                // is made without it, and the key id never stands in for it.
                // The key's validated public key, read inside its use gate.
                var refusal = R.string.cosign_owner_key_unavailable
                val gate = com.automatethethings.xkey.storage.KeyPolicyStore.of(db, keystoreManager)
                val pubKeyDer = keystoreManager
                    .readOwnPublicKeyDer(gate, keyId, com.automatethethings.xkey.crypto.UserKeyKind.GENERAL)
                    .orRefuse(R.string.cosign_owner_key_unavailable) { refusal = it }
                if (pubKeyDer == null) {
                    withContext(Dispatchers.Main) {
                        messages.show(Snackbar.make(rootLayout, getString(refusal), Snackbar.LENGTH_SHORT))
                    }
                    return@launch
                }
                val fingerprint = CoSignPayload.fingerprint(pubKeyDer)

                // A key that needs authentication gets a prompt, on the one
                // turn its use holds, under the material-use lock and its
                // deleted-key recheck (#255 review).
                val signature = gate
                    .withKeyUseInOneTurn(keyId, com.automatethethings.xkey.crypto.UserKeyKind.GENERAL, "sign") {
                        // The prompt shows from the main thread.
                        withContext(Dispatchers.Main) {
                            signWitnessHash(
                                keystoreManager,
                                keyId,
                                pubKeyDer,
                                request.hashBytes(),
                                keyEntity.algorithm,
                                com.automatethethings.xkey.crypto.BiometricHelper(this@CoSignActivity),
                                title = getString(R.string.cosign_witness_auth_title),
                                subtitle = getString(R.string.cosign_witness_auth_subtitle)
                            )
                        }
                    }
                // The witness signature exists from here: it is audited now,
                // once, whether or not its QR is displayed. A media selection
                // made while the prompt was up drops the QR, not the record
                // that the key signed.
                AuditLogger.logCoSignReceived(request.contentHash, fingerprint)
                val signatureBase64 = android.util.Base64.encodeToString(signature, android.util.Base64.NO_WRAP)

                val responsePayload = CoSignResponse(
                    signature = signatureBase64,
                    fingerprint = fingerprint,
                    signerName = keyEntity.label,
                    algorithm = keyEntity.algorithm,
                    // The request answered and the key that answers it, so
                    // the owner can bind this response to its request.
                    hash = request.contentHash,
                    publicKey = android.util.Base64.encodeToString(pubKeyDer, android.util.Base64.NO_WRAP)
                ).toJsonString()

                val bitmap = QrCodeGenerator.generate(responsePayload, dpToPx(256))

                withContext(Dispatchers.Main) {
                    if (!isCurrentMedia(selection)) return@withContext
                    witnessQrImage.setImageBitmap(bitmap)
                    witnessQrImage.visibility = View.VISIBLE
                    witnessQrLabel.visibility = View.VISIBLE
                    messages.show(Snackbar.make(rootLayout, getString(R.string.cosign_success), Snackbar.LENGTH_SHORT))
                }
            } catch (e: Exception) {
                withContext(Dispatchers.Main) {
                    messages.show(
                        Snackbar.make(rootLayout, getString(R.string.cosign_error, e.message ?: "Unknown"), Snackbar.LENGTH_SHORT)
                    )
                }
            }
        }
    }

    /**
     * Witness side: a scanned request QR is shown with its content hash and the
     * owner's fingerprint; the witness signs only after approving.
     */
    private fun onRequestScanned(raw: String) {
        val request = when (val parsed = CoSignPayload.parseRequest(raw)) {
            is CoSignParseResult.Ok -> parsed.value
            is CoSignParseResult.Failed -> {
                messages.show(Snackbar.make(
                    rootLayout,
                    getString(R.string.cosign_request_refused, payloadErrorText(parsed.error)),
                    Snackbar.LENGTH_LONG
                ))
                return
            }
        }

        // After a recreation the result arrives before the key list reloads.
        lifecycleScope.launch {
            signingKeysLoaded.await()
            if (signingKeysUnread) loadSigningKeys().join()
            val keyId = selectedKeyId()
            if (keyId == null) {
                showNoKeySelected()
                return@launch
            }
            val keyLabel = keySpinner.selectedItem?.toString() ?: keyId
            promptWitnessApproval(request, keyId, keyLabel)
        }
    }

    private fun promptWitnessApproval(request: CoSignRequest, keyId: String, keyLabel: String) {
        witnessQrImage.visibility = View.GONE
        witnessQrLabel.visibility = View.GONE

        MaterialAlertDialogBuilder(this)
            .setTitle(R.string.cosign_approve_title)
            .setMessage(
                getString(
                    R.string.cosign_approve_request_message,
                    keyLabel,
                    request.hashAlgorithm,
                    request.contentHash,
                    request.ownerFingerprint
                )
            )
            .setPositiveButton(R.string.cosign_approve) { _, _ -> signAsWitness(request, keyId) }
            .setNegativeButton(R.string.cosign_deny, null)
            .showCounted()
    }

    /**
     * Owner side: a scanned response QR becomes an ATTESTOR entry appended to
     * the selected media, unless its key has already signed.
     */
    private fun onResponseScanned(raw: String) {
        // Only the Uri: after a recreation the signature data is still reloading,
        // and the append reads the stored data itself anyway.
        val uri = selectedUri
        if (uri == null) {
            messages.show(Snackbar.make(rootLayout, getString(R.string.cosign_select_media_first), Snackbar.LENGTH_SHORT))
            return
        }
        val response = when (val parsed = CoSignPayload.parseResponse(raw)) {
            is CoSignParseResult.Ok -> parsed.value
            is CoSignParseResult.Failed -> {
                messages.show(Snackbar.make(
                    rootLayout,
                    getString(R.string.cosign_response_refused, payloadErrorText(parsed.error)),
                    Snackbar.LENGTH_LONG
                ))
                return
            }
        }
        // A response answers the request QR shown for the selected media: no
        // request shown for this selection (none yet, or one for a file
        // selected before) means no append. The response names the hash it
        // signed and carries its key, and is accepted only when that hash is
        // the shown request's, its fingerprint is its key's and its signature
        // verifies over the hash. The append then checks that the file still
        // has that hash.
        val selection = currentMedia()
        val requestHash = currentRequestHash()
        if (requestHash == null) {
            messages.show(Snackbar.make(
                rootLayout,
                getString(R.string.cosign_response_refused, getString(R.string.cosign_error_not_for_media)),
                Snackbar.LENGTH_LONG
            ))
            return
        }
        val accepted = when (val checked = CoSignPayload.acceptResponse(response, requestHash, Clock.systemUTC())) {
            is CoSignAcceptance.Accepted -> checked
            is CoSignAcceptance.Refused -> {
                messages.show(Snackbar.make(
                    rootLayout,
                    getString(R.string.cosign_response_refused, refusalText(checked.reason)),
                    Snackbar.LENGTH_LONG
                ))
                return
            }
        }
        val entry = accepted.entry
        val pendingLoad = mediaLoad

        lifecycleScope.launch(Dispatchers.IO) {
            try {
                // A reload that finished after the append would show the old signatures.
                pendingLoad?.join()
                val result = appendToMedia(uri, accepted, requestHash)
                withContext(Dispatchers.Main) {
                    // The append is done; another file selected meanwhile keeps its own card.
                    if (!isCurrentMedia(selection)) return@withContext
                    when (result) {
                        is CoSignAppendResult.Appended -> {
                            currentSignatureData = result.data
                            updateSignaturesDisplay(result.data)
                            messages.show(Snackbar.make(
                                rootLayout,
                                getString(R.string.cosign_appended, response.signerName),
                                Snackbar.LENGTH_SHORT
                            ))
                        }
                        is CoSignAppendResult.DuplicateSigner -> {
                            messages.show(Snackbar.make(
                                rootLayout,
                                getString(R.string.cosign_duplicate_signer, result.fingerprint.take(16)),
                                Snackbar.LENGTH_LONG
                            ))
                        }
                    }
                }
                if (result is CoSignAppendResult.Appended) {
                    AuditLogger.logCoSignReceived(result.data.contentHash, entry.keyFingerprint)
                }
            } catch (e: Exception) {
                withContext(Dispatchers.Main) {
                    messages.show(Snackbar.make(
                        rootLayout,
                        getString(R.string.cosign_append_failed, e.message ?: e.javaClass.simpleName),
                        Snackbar.LENGTH_LONG
                    ))
                }
            }
        }
    }

    /**
     * Appends the co-signature [accepted] (checked against its request by
     * [CoSignPayload.acceptResponse]; nothing else is appended) to the media
     * at [uri]: copies it to a temp file under cacheDir, takes the signature
     * data in the file, or the entry the private store keeps for its content
     * when the file has none, checks that data for a duplicate signer, and
     * appends. The co-signature goes where the data was: the file is written
     * back over [uri], or the private entry is replaced and the media is not
     * opened for writing. A failed write never moves it to the other place.
     * The temp file is always deleted. A duplicate changes neither place, and
     * neither does media whose content hash is not [requestHash], the hash
     * the answered request QR carried. All of it runs under the lock of that
     * content, so of two answers that arrive together the second reads what
     * the first stored.
     */
    private fun appendToMedia(
        uri: Uri,
        accepted: CoSignAcceptance.Accepted,
        requestHash: String
    ): CoSignAppendResult = XmpMetadataHelper.withContentLock(requestHash) {
        val entry = accepted.entry
        val temp = File.createTempFile("cosign-", ".jpg", cacheDir)
        try {
            val input = contentResolver.openInputStream(uri)
                ?: throw IOException("cannot read the selected media")
            input.use { src -> temp.outputStream().use { dst -> src.copyTo(dst) } }

            val inFile = XmpMetadataHelper.readSignature(temp.absolutePath)
            // The copy is looked up, not the media: the bytes hashed are the bytes just read.
            val existing = inFile
                ?: XmpMetadataHelper.readPrivateSignature(contentResolver, Uri.fromFile(temp))
                ?: throw IllegalStateException(getString(R.string.cosign_no_signature_data))
            if (!existing.contentHash.equals(requestHash, ignoreCase = true)) {
                throw IllegalStateException(getString(R.string.cosign_error_not_for_media))
            }
            val result = CoSignPayload.appendAttestor(existing, entry)
            if (result is CoSignAppendResult.Appended) {
                if (inFile != null) {
                    XmpMetadataHelper.appendSignature(temp.absolutePath, entry)
                    val output = contentResolver.openOutputStream(uri, "rwt")
                        ?: throw IOException("cannot write the selected media")
                    output.use { dst -> temp.inputStream().use { src -> src.copyTo(dst) } }
                } else {
                    val store = XmpMetadataHelper.privateStore
                        ?: throw IOException("the private signature store is not available")
                    store.put(result.data)
                }
            }
            result
        } finally {
            temp.delete()
        }
    }

    private fun payloadErrorText(error: CoSignPayloadError): String = when (error) {
        CoSignPayloadError.NotJson -> getString(R.string.cosign_error_not_json)
        is CoSignPayloadError.UnsupportedVersion -> getString(R.string.cosign_error_version)
        is CoSignPayloadError.MissingField -> getString(R.string.cosign_error_missing_field, error.field)
        is CoSignPayloadError.UnsupportedHashAlgorithm -> getString(R.string.cosign_error_hash_algorithm, error.algorithm)
        CoSignPayloadError.InvalidHash -> getString(R.string.cosign_error_hash)
        CoSignPayloadError.InvalidSignature -> getString(R.string.cosign_error_signature)
        is CoSignPayloadError.WitnessTooOld -> getString(R.string.cosign_error_witness_too_old, error.field)
    }

    private fun refusalText(reason: CoSignRefusal): String = when (reason) {
        CoSignRefusal.OTHER_REQUEST -> getString(R.string.cosign_error_other_request)
        CoSignRefusal.INVALID_PUBLIC_KEY -> getString(R.string.cosign_error_public_key)
        CoSignRefusal.FINGERPRINT_MISMATCH -> getString(R.string.cosign_error_fingerprint)
        CoSignRefusal.BAD_SIGNATURE -> getString(R.string.cosign_error_bad_signature)
    }

    /** Says why there is no key to sign with: none is stored, or the stored keys could not be read. */
    private fun showNoKeySelected() {
        val message = if (signingKeysUnread) R.string.stored_data_load_failed else R.string.file_operation_no_keys
        messages.show(Snackbar.make(rootLayout, getString(message), Snackbar.LENGTH_SHORT))
    }

    private fun loadSigningKeys(): Job =
        lifecycleScope.launch(Dispatchers.IO) {
            try {
                val db = XKeyDatabase.getInstance(this@CoSignActivity)
                val stored = readStoredData("CoSignActivity", { db.keyDao().getAll() }) {
                    withContext(Dispatchers.Main) { signingKeysUnread = true }
                    return@launch
                }
                val keys = KeystoreManager.jcaSigningKeys(
                    stored, listOf("signing", "fido2", "tls", "ssh")
                ).filterNot { it.isSystemKey }
                val keyIds = keys.map { it.keyId }
                val keyTypes = keys.map { it.keyType }
                val keyMaterials = keys.map { it.publicKeyDer }
                val keyLabels = keys.map { "${it.label} (${it.algorithm})" }

                withContext(Dispatchers.Main) {
                    signingKeysUnread = false
                    signingKeyIds = keyIds
                    signingKeyTypes = keyTypes
                    signingKeyMaterials = keyMaterials
                    keySpinner.adapter = ArrayAdapter(
                        this@CoSignActivity,
                        android.R.layout.simple_spinner_dropdown_item,
                        keyLabels
                    )
                    // The key chosen before a recreation, if it still exists.
                    pendingKeyId?.let { id -> keyIds.indexOf(id).takeIf { it >= 0 }?.let(keySpinner::setSelection) }
                    pendingKeyId = null
                }
            } finally {
                signingKeysLoaded.complete(Unit)
            }
        }

    private fun dpToPx(dp: Int): Int =
        TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_DIP, dp.toFloat(), resources.displayMetrics).toInt()

    /**
     * Resolves a Material theme colour attribute against the current theme.
     */
    private fun resolveThemeColor(attr: Int): Int = UIHelpers.resolveThemeColor(this, attr)

    /**
     * Reads a colour from the xKey design-system palette.
     */
    private fun paletteColor(resId: Int): Int = ContextCompat.getColor(this, resId)

    private companion object {
        const val STATE_MEDIA_URI = "cosign_media_uri"
        const val STATE_WITNESS_MODE = "cosign_witness_mode"
        const val STATE_KEY_ID = "cosign_key_id"
        const val STATE_REQUEST_HASH = "cosign_request_hash"
    }
}

/**
 * The namespace of the key the selected row holds: a credential when the
 * row's alias is the credential alias, else a general key.
 *
 * The row's key is read under the alias it really lives under
 * ([KeystoreManager.keyRowAlias], from the row's [keyType] and its
 * [storedPublicKeyDer]): a phone-registered FIDO2 row is a credential, a
 * desktop-created one a general key, every other row a general key. This only
 * names the key; nothing is signed here, so it needs no approved-key lookup.
 */
internal fun initiatorKeyKind(
    keystoreManager: KeystoreManager,
    keyId: String,
    keyType: String,
    storedPublicKeyDer: ByteArray?
): com.automatethethings.xkey.crypto.UserKeyKind =
    if (keystoreManager.keyRowAlias(keyId, keyType, storedPublicKeyDer) == KeystoreManager.credentialAlias(keyId)) {
        com.automatethethings.xkey.crypto.UserKeyKind.CREDENTIAL
    } else {
        com.automatethethings.xkey.crypto.UserKeyKind.GENERAL
    }

/**
 * The witness's signature over [hash], made only by the general key of
 * [keyId] whose public key is [approvedPublicKeyDer], the key the shown
 * fingerprint names.
 *
 * It signs through the prompting signer
 * ([KeystoreManager.signApprovedWithPrompt]): a key that needs the user's
 * authentication gets one prompt. The caller runs it on the main thread,
 * on the one turn of the prompt queue its key use holds
 * (`withKeyUseInOneTurn`). A refused or cancelled prompt throws, and
 * nothing is signed.
 */
internal suspend fun signWitnessHash(
    keystoreManager: KeystoreManager,
    keyId: String,
    approvedPublicKeyDer: ByteArray,
    hash: ByteArray,
    algorithm: String,
    biometricHelper: com.automatethethings.xkey.crypto.BiometricHelper,
    title: String,
    subtitle: String
): ByteArray =
    keystoreManager.signApprovedWithPrompt(
        KeystoreManager.generalKeyAlias(keyId),
        approvedPublicKeyDer,
        hash,
        KeystoreManager.jcaSignatureAlgorithm(algorithm),
        biometricHelper,
        title = title,
        subtitle = subtitle
    )
