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
import android.graphics.BitmapFactory
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.content.ContentResolver
import android.net.Uri
import android.provider.DocumentsContract
import android.os.Bundle
import android.util.Log
import android.util.TypedValue
import android.view.MenuItem
import android.view.MotionEvent
import android.view.View
import android.view.ViewGroup
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.TextView
import androidx.annotation.StringRes
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import androidx.core.view.isVisible
import androidx.lifecycle.lifecycleScope
import androidx.media3.common.MediaItem
import androidx.media3.exoplayer.ExoPlayer
import com.automatethethings.xkey.R
import com.automatethethings.xkey.audit.AuditLogger
import com.automatethethings.xkey.databinding.ActivityVerifiedViewerBinding
import com.automatethethings.xkey.media.ContentAuthenticityData
import com.automatethethings.xkey.media.MediaHasher
import com.automatethethings.xkey.media.SignatureEntry
import com.automatethethings.xkey.media.SignerVerification
import com.automatethethings.xkey.media.XmpMetadataHelper
import com.automatethethings.xkey.storage.XKeyDatabase
import com.automatethethings.xkey.storage.dao.ContactDao
import com.automatethethings.xkey.storage.dao.KeyDao
import com.automatethethings.xkey.storage.entity.ContactEntity
import com.automatethethings.xkey.storage.entity.KeyEntity
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File
import java.io.FileNotFoundException
import java.io.InputStream
import java.security.KeyFactory
import java.security.Signature
import java.security.spec.X509EncodedKeySpec
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/**
 * Full-screen verified media viewer that displays images and videos with a
 * signature verification overlay.
 *
 * This activity can be launched via:
 * - [Intent.ACTION_VIEW] with `intent.data` pointing to image or video content.
 * - [Intent.ACTION_SEND] with the media URI in [Intent.EXTRA_STREAM].
 *
 * Upon opening, it reads embedded xKey signature metadata (XMP/sidecar), resolves
 * each signer against the local key store and contacts database, cryptographically
 * verifies each signature, and renders a colour-coded badge overlay at the bottom
 * of the screen.
 */
private const val SIDECAR_SUFFIX = ".xkeysig"

class VerifiedMediaViewerActivity : AppCompatActivity() {

    private companion object {
        const val TAG = "VerifiedMediaViewer"
        const val MAX_BITMAP_DIMENSION = 2048
    }

    private lateinit var binding: ActivityVerifiedViewerBinding
    private lateinit var keyDao: KeyDao
    private lateinit var contactDao: ContactDao

    private var exoPlayer: ExoPlayer? = null

    // -------------------------------------------------------------------------
    // Lifecycle
    // -------------------------------------------------------------------------

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        binding = ActivityVerifiedViewerBinding.inflate(layoutInflater)
        setContentView(binding.root)

        // Translucent navy scrim behind the verification results. Applied here
        // rather than in the layout so the colour comes from the palette instead
        // of a hardcoded ARGB literal.
        binding.verificationOverlay.setBackgroundColor(
            UIHelpers.applyAlpha(ContextCompat.getColor(this, R.color.primary), 0.8f)
        )
        // A scroll view takes every touch. While the results fit, a touch on them goes to the
        // player below, whose controls the panel covers.
        var touchForPlayer = false
        binding.verificationOverlay.setOnTouchListener { overlay, event ->
            if (event.actionMasked == MotionEvent.ACTION_DOWN) {
                touchForPlayer = binding.playerView.isVisible &&
                    !overlay.canScrollVertically(1) && !overlay.canScrollVertically(-1)
            }
            if (touchForPlayer) {
                val forPlayer = MotionEvent.obtain(event)
                forPlayer.offsetLocation(overlay.left.toFloat(), overlay.top.toFloat())
                binding.playerView.dispatchTouchEvent(forPlayer)
                forPlayer.recycle()
            }
            touchForPlayer
        }
        showFormatChangeNotice()

        val db = XKeyDatabase.getInstance(this)
        keyDao = db.keyDao()
        contactDao = db.contactDao()

        supportActionBar?.apply {
            setDisplayHomeAsUpEnabled(true)
            title = getString(R.string.verified_viewer_title)
        }

        val mediaUri = resolveMediaUri()
        if (mediaUri == null) {
            Log.w(TAG, "No media URI provided, finishing")
            finish()
            return
        }

        val mimeType = contentResolver.getType(mediaUri) ?: intent.type ?: ""
        when {
            mimeType.startsWith("video/") -> showVideo(mediaUri)
            else -> showImage(mediaUri)
        }

        verifyMedia(mediaUri, mimeType)
    }

    /**
     * Shows the file format notice at the top. Its area ends where the verification results
     * begin, so the notice never covers a result. The results leave the notice its own height,
     * but at most half the screen; what does not fit scrolls, in either part.
     */
    private fun showFormatChangeNotice() {
        val area = binding.formatChangeNoticeArea
        val overlay = binding.verificationOverlay
        FormatChangeNotice(this).showIn(area)
        binding.root.addOnLayoutChangeListener { root, _, _, _, _, _, _, _, _ ->
            // The card has its full height inside the scrolling area, whatever the margins are,
            // so the margins settle and no further pass is asked for. No card, no space.
            val reserved = minOf(area.getChildAt(0)?.height ?: 0, root.height / 2)
            val areaParams = area.layoutParams as ViewGroup.MarginLayoutParams
            val overlayParams = overlay.layoutParams as ViewGroup.MarginLayoutParams
            if (overlayParams.topMargin != reserved || areaParams.bottomMargin != overlay.height) {
                overlayParams.topMargin = reserved
                areaParams.bottomMargin = overlay.height
                // A layout pass is running; ask for the next one after it.
                root.post {
                    overlay.layoutParams = overlayParams
                    area.layoutParams = areaParams
                }
            }
        }
    }

    override fun onDestroy() {
        super.onDestroy()
        exoPlayer?.release()
        exoPlayer = null
    }

    override fun onOptionsItemSelected(item: MenuItem): Boolean {
        if (item.itemId == android.R.id.home) {
            finish()
            return true
        }
        return super.onOptionsItemSelected(item)
    }

    // -------------------------------------------------------------------------
    // URI Resolution
    // -------------------------------------------------------------------------

    /**
     * Resolve the media URI from either ACTION_VIEW data or ACTION_SEND extras.
     */
    private fun resolveMediaUri(): Uri? {
        intent.data?.let { return it }

        @Suppress("DEPRECATION")
        intent.getParcelableExtra<Uri>(Intent.EXTRA_STREAM)?.let { return it }

        return null
    }

    // -------------------------------------------------------------------------
    // Media Display
    // -------------------------------------------------------------------------

    /**
     * Decode and display an image from the given URI with downsampling to
     * avoid excessive memory consumption.
     */
    private fun showImage(uri: Uri) {
        binding.imageView.visibility = View.VISIBLE
        binding.playerView.visibility = View.GONE

        lifecycleScope.launch(Dispatchers.IO) {
            try {
                val options = BitmapFactory.Options().apply { inJustDecodeBounds = true }
                contentResolver.openInputStream(uri)?.use { stream ->
                    BitmapFactory.decodeStream(stream, null, options)
                }

                options.inSampleSize = calculateInSampleSize(
                    options.outWidth, options.outHeight,
                    MAX_BITMAP_DIMENSION, MAX_BITMAP_DIMENSION
                )
                options.inJustDecodeBounds = false

                val bitmap = contentResolver.openInputStream(uri)?.use { stream ->
                    BitmapFactory.decodeStream(stream, null, options)
                }

                withContext(Dispatchers.Main) {
                    if (bitmap != null) {
                        binding.imageView.setImageBitmap(bitmap)
                    } else {
                        Log.w(TAG, "Failed to decode image bitmap")
                    }
                }
            } catch (e: Exception) {
                Log.e(TAG, "Error loading image", e)
            }
        }
    }

    /**
     * Calculate the optimal inSampleSize for downsampling a bitmap.
     */
    private fun calculateInSampleSize(
        rawWidth: Int,
        rawHeight: Int,
        reqWidth: Int,
        reqHeight: Int
    ): Int {
        var inSampleSize = 1
        if (rawHeight > reqHeight || rawWidth > reqWidth) {
            val halfHeight = rawHeight / 2
            val halfWidth = rawWidth / 2
            while (halfHeight / inSampleSize >= reqHeight && halfWidth / inSampleSize >= reqWidth) {
                inSampleSize *= 2
            }
        }
        return inSampleSize
    }

    /**
     * Set up Media3 ExoPlayer to play the video at the given URI with auto-play.
     */
    private fun showVideo(uri: Uri) {
        binding.imageView.visibility = View.GONE
        binding.playerView.visibility = View.VISIBLE

        val player = ExoPlayer.Builder(this).build()
        exoPlayer = player
        binding.playerView.player = player

        player.setMediaItem(MediaItem.fromUri(uri))
        player.prepare()
        player.playWhenReady = true
    }

    // -------------------------------------------------------------------------
    // Signature Verification
    // -------------------------------------------------------------------------

    /**
     * Read signature metadata from the media file, verify each signature
     * cryptographically, and display results in the overlay.
     */
    private fun verifyMedia(uri: Uri, mimeType: String) {
        lifecycleScope.launch(Dispatchers.IO) {
            try {
                // The signature inside the media (JPEG EXIF) or in the private
                // store, then a sidecar written beside the real file, then the
                // in-band read via a temp copy. A place that cannot be read
                // does not hide a signature in a later one. Only the sidecar
                // beside the real file counts as a sidecar; the temp-copy read
                // keeps the in-band (canonical-only) rule.
                val found = XmpMetadataHelper.firstFound(
                    {
                        XmpMetadataHelper.readSignatureFromUri(contentResolver, uri, mimeType)
                            ?.let { it to MediaHasher.SignatureSource.IN_BAND }
                    },
                    { readSidecarBesideMedia(uri)?.let { it to MediaHasher.SignatureSource.SIDECAR } },
                    { readSignatureViaTempFile(uri, mimeType)?.let { it to MediaHasher.SignatureSource.IN_BAND } }
                )

                if (found == null || found.first.signatures.isEmpty()) {
                    withContext(Dispatchers.Main) { showNoSignatures() }
                    return@launch
                }
                val (sigData, source) = found

                // The stored content hash must match the file before any
                // signature over it is checked.
                val contentHashMatches = MediaHasher.contentHashMatchesUri(
                    contentResolver, uri, sigData.contentHash, source
                )

                val results = sigData.signatures.map { entry ->
                    verifyEntry(entry, contentHashMatches, sigData.contentHash)
                }

                val allVerified = results.all { it.status == VerificationStatus.VERIFIED }

                withContext(Dispatchers.Main) {
                    displayVerificationResults(results, sigData.signatures.size)
                }

                // Audit log the verification action
                val fileName = uri.lastPathSegment
                AuditLogger.logFileVerified(
                    fileName = fileName,
                    signerCount = sigData.signatures.size,
                    verified = allVerified
                )

            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                Log.e(TAG, "Error verifying media: ${e.javaClass.simpleName}")
                withContext(Dispatchers.Main) { showCheckFailed() }
            }
        }
    }

    /**
     * Reads the sidecar that sits beside [uri] in its own document tree.
     *
     * The copy-to-cache route below cannot find it: `readSignature` derives the
     * sidecar path from the file it is given, so pointing it at
     * `cacheDir/verify_temp.<ext>` makes it look for
     * `verify_temp.<ext>.xkeysig` and never consult the real one. Sidecar-signed
     * media therefore always read as unsigned.
     *
     * Null means that there is no sidecar. One that is there but cannot be
     * read or parsed throws, because its signatures were not checked.
     */
    private fun readSidecarBesideMedia(uri: Uri): ContentAuthenticityData? {
        val stream = when {
            uri.scheme == ContentResolver.SCHEME_FILE ->
                XmpMetadataHelper.openIfPresent(File(uri.path + SIDECAR_SUFFIX))
            DocumentsContract.isDocumentUri(this, uri) -> openSidecarDocument(uri)
            else -> null
        }
        return stream?.use { input ->
            ContentAuthenticityData.fromJsonString(input.readBytes().decodeToString())
        }
    }

    /**
     * Opens the sidecar beside the document [uri], or returns null when there
     * is none. A document outside a tree has no address for it. A provider
     * answers in the same way for a missing document and for one that does not
     * open ([isRefusal]), so it is then asked once whether the document is
     * there. A sidecar that is there and does not open throws, as does every
     * unexpected answer.
     */
    private fun openSidecarDocument(uri: Uri): InputStream? {
        val sidecar = try {
            DocumentsContract.buildDocumentUriUsingTree(
                uri, DocumentsContract.getDocumentId(uri) + SIDECAR_SUFFIX
            )
        } catch (e: IllegalArgumentException) {
            Log.d(TAG, "No sidecar address: ${e.javaClass.simpleName}")
            return null
        }
        val stream = try {
            contentResolver.openInputStream(sidecar)
        } catch (e: Exception) {
            if (!isRefusal(e) || isListed(sidecar)) throw e
            Log.d(TAG, "No sidecar document: ${e.javaClass.simpleName}")
            return null
        }
        return stream ?: throw FileNotFoundException("The sidecar did not open")
    }

    /** Whether the provider of [document] has a row for it. */
    private fun isListed(document: Uri): Boolean = try {
        contentResolver.query(
            document, arrayOf(DocumentsContract.Document.COLUMN_DOCUMENT_ID), null, null, null
        )?.use { it.moveToFirst() } ?: false
    } catch (e: Exception) {
        if (!isRefusal(e)) throw e
        false
    }

    /** Whether [e] is how a provider answers for a document that is missing or that it does not serve. */
    private fun isRefusal(e: Exception): Boolean =
        e is FileNotFoundException || e is SecurityException ||
            e is IllegalArgumentException || e is UnsupportedOperationException

    /**
     * Copy the content URI to a temporary file so that sidecar-based
     * signature reading works (for non-JPEG formats like video).
     *
     * Kept for the in-band read, which genuinely needs a real file path. It can
     * only ever find a sidecar the caller planted beside the temp copy, so
     * [readSidecarBesideMedia] is tried first.
     */
    private fun readSignatureViaTempFile(uri: Uri, mimeType: String): ContentAuthenticityData? {
        val extension = when {
            MediaHasher.isJpeg(mimeType) -> ".jpg"
            mimeType.contains("png") -> ".png"
            mimeType.contains("webp") -> ".webp"
            mimeType.contains("mp4") -> ".mp4"
            mimeType.contains("matroska") || mimeType.contains("mkv") -> ".mkv"
            mimeType.contains("quicktime") || mimeType.contains("mov") -> ".mov"
            else -> ".tmp"
        }

        val tempFile = File(cacheDir, "verify_temp$extension")
        try {
            contentResolver.openInputStream(uri)?.use { input ->
                tempFile.outputStream().use { output ->
                    input.copyTo(output)
                }
            } ?: throw FileNotFoundException("The media did not open")

            return XmpMetadataHelper.readSignature(tempFile.absolutePath)
        } finally {
            tempFile.delete()
        }
    }

    /**
     * Verify a single [SignatureEntry] against the local key store and contacts.
     *
     * Looks up the contact and the local keys, then leaves the decision to
     * [SignerVerification.verify], the rule this screen shares with the
     * file-operation screen. If the lookup fails, the signature was not
     * checked, except that another file's signature fails whoever signed it.
     */
    private suspend fun verifyEntry(
        entry: SignatureEntry,
        contentHashMatches: Boolean,
        storedContentHash: String
    ): VerificationResult {
        val fallbackName = entry.signerName ?: (entry.keyFingerprint.take(16) + "...")
        var contact: ContactEntity? = null
        val localKeys = readStoredData(TAG, {
            contact = contactDao.getByFingerprint(entry.keyFingerprint)
            if (contact == null) {
                keyDao.getAll().map {
                    SignerVerification.LocalKey(it.keyId, it.label, it.publicKeyDer)
                }
            } else {
                emptyList()
            }
        }) {
            return VerificationResult(
                signerName = fallbackName,
                role = entry.role.name,
                timestamp = entry.timestamp,
                status = if (contentHashMatches) VerificationStatus.NOT_CHECKED else VerificationStatus.FAILED
            )
        }
        val result = try {
            SignerVerification.verify(
                entry = entry,
                storedContentHash = storedContentHash,
                contentHashMatches = contentHashMatches,
                contact = contact?.let { SignerVerification.Contact(it.name, it.publicKeyDer) },
                localKeys = localKeys
            )
        } catch (e: Exception) {
            Log.e(TAG, "Error verifying a signature: ${e.javaClass.simpleName}")
            SignerVerification.Result(SignerVerification.Status.FAILED, fallbackName)
        }
        return VerificationResult(
            signerName = result.displayName,
            role = entry.role.name,
            timestamp = entry.timestamp,
            status = when (result.status) {
                SignerVerification.Status.VERIFIED -> VerificationStatus.VERIFIED
                SignerVerification.Status.FAILED -> VerificationStatus.FAILED
                SignerVerification.Status.UNKNOWN -> VerificationStatus.UNKNOWN
            },
            claimedName = result.claimedName
        )
    }

    // -------------------------------------------------------------------------
    // UI Display
    // -------------------------------------------------------------------------

    /**
     * Show the "no signatures" placeholder text and hide the signer list.
     */
    private fun showNoSignatures() = showInsteadOfSigners(R.string.verified_viewer_no_signatures)

    /** Say that the signatures could not be checked: the file may be signed or not. */
    private fun showCheckFailed() = showInsteadOfSigners(R.string.verified_viewer_check_failed)

    private fun showInsteadOfSigners(@StringRes text: Int) {
        binding.signerListContainer.visibility = View.GONE
        binding.textNoSignatures.setText(text)
        binding.textNoSignatures.visibility = View.VISIBLE
    }

    /**
     * Populate the signer list container with colour-coded verification badges.
     *
     * Each row consists of:
     * - A coloured circle indicator (green = verified, yellow = unknown or not checked, red = failed)
     * - The signer name
     * - The signer role
     * - The signature timestamp
     *
     * A signer whose file-embedded name differs from the matched name gets a
     * "Claims: <name>" line under its row. A signature that could not be
     * checked says so on such a line and, unless another one failed, in the title.
     */
    private fun displayVerificationResults(results: List<VerificationResult>, totalSignatures: Int) {
        val notChecked = results.any { it.status == VerificationStatus.NOT_CHECKED } &&
            results.none { it.status == VerificationStatus.FAILED }
        binding.textVerificationTitle.text = if (notChecked) {
            getString(R.string.signature_lookup_failed_header)
        } else {
            getString(R.string.verified_viewer_signers, totalSignatures)
        }
        binding.signerListContainer.removeAllViews()
        binding.signerListContainer.visibility = View.VISIBLE
        binding.textNoSignatures.visibility = View.GONE

        // Rows sit on the navy verification overlay, so their text uses the
        // on-primary token, de-emphasised with alpha for secondary details.
        val onOverlay = ContextCompat.getColor(this, R.color.on_primary)
        val onOverlayMuted = UIHelpers.applyAlpha(onOverlay, 0.7f)
        val onOverlaySubtle = UIHelpers.applyAlpha(onOverlay, 0.5f)

        for (result in results) {
            val row = LinearLayout(this).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = android.view.Gravity.CENTER_VERTICAL
                val lp = LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT,
                    ViewGroup.LayoutParams.WRAP_CONTENT
                )
                lp.bottomMargin = dpToPx(6)
                layoutParams = lp
            }

            // Status indicator circle
            val indicatorColor = when (result.status) {
                VerificationStatus.VERIFIED -> ContextCompat.getColor(this, R.color.security_verified)
                VerificationStatus.UNKNOWN,
                VerificationStatus.NOT_CHECKED -> ContextCompat.getColor(this, R.color.security_warning)
                VerificationStatus.FAILED -> ContextCompat.getColor(this, R.color.security_danger)
            }

            val indicator = ImageView(this).apply {
                val size = dpToPx(12)
                layoutParams = LinearLayout.LayoutParams(size, size).apply {
                    marginEnd = dpToPx(8)
                }
                val circle = GradientDrawable().apply {
                    shape = GradientDrawable.OVAL
                    setColor(indicatorColor)
                }
                setImageDrawable(circle)
            }
            row.addView(indicator)

            // Status icon (checkmark, question mark, or X)
            val statusIcon = TextView(this).apply {
                text = when (result.status) {
                    VerificationStatus.VERIFIED -> "\u2713"
                    VerificationStatus.UNKNOWN, VerificationStatus.NOT_CHECKED -> "?"
                    VerificationStatus.FAILED -> "\u2717"
                }
                setTextColor(indicatorColor)
                textSize = 16f
                setTypeface(null, Typeface.BOLD)
                val lp = LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.WRAP_CONTENT,
                    ViewGroup.LayoutParams.WRAP_CONTENT
                )
                lp.marginEnd = dpToPx(8)
                layoutParams = lp
            }
            row.addView(statusIcon)

            // Name
            val nameView = TextView(this).apply {
                text = result.signerName
                setTextColor(onOverlay)
                textSize = 14f
                setTypeface(null, Typeface.BOLD)
                val lp = LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.WRAP_CONTENT,
                    ViewGroup.LayoutParams.WRAP_CONTENT
                )
                lp.marginEnd = dpToPx(8)
                layoutParams = lp
            }
            row.addView(nameView)

            // Role
            val roleView = TextView(this).apply {
                text = result.role
                setTextColor(onOverlayMuted)
                textSize = 12f
                val lp = LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.WRAP_CONTENT,
                    ViewGroup.LayoutParams.WRAP_CONTENT
                )
                lp.marginEnd = dpToPx(8)
                layoutParams = lp
            }
            row.addView(roleView)

            // Timestamp
            val timestampView = TextView(this).apply {
                text = formatTimestamp(result.timestamp)
                setTextColor(onOverlaySubtle)
                textSize = 11f
            }
            row.addView(timestampView)

            binding.signerListContainer.addView(row)

            // The name the file embeds is a claim, shown on its own line
            // under the badge row and never as the badge name.
            val note = result.claimedName?.let { getString(R.string.verified_viewer_claims, it) }
                ?: getString(R.string.signature_lookup_failed).takeIf { result.status == VerificationStatus.NOT_CHECKED }
            note?.let {
                val noteView = TextView(this).apply {
                    text = it
                    setTextColor(onOverlayMuted)
                    textSize = 12f
                    setTypeface(null, Typeface.ITALIC)
                    val lp = LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT,
                        ViewGroup.LayoutParams.WRAP_CONTENT
                    )
                    lp.marginStart = dpToPx(40)
                    lp.bottomMargin = dpToPx(6)
                    layoutParams = lp
                }
                binding.signerListContainer.addView(noteView)
            }
        }
    }

    /**
     * Format an ISO-8601 or epoch-millis timestamp string for display.
     */
    private fun formatTimestamp(timestamp: String): String {
        return try {
            // Try ISO-8601 first
            val instant = java.time.Instant.parse(timestamp)
            val date = Date.from(instant)
            SimpleDateFormat("yyyy-MM-dd HH:mm", Locale.getDefault()).format(date)
        } catch (_: Exception) {
            try {
                // Try epoch millis
                val millis = timestamp.toLong()
                val date = Date(millis)
                SimpleDateFormat("yyyy-MM-dd HH:mm", Locale.getDefault()).format(date)
            } catch (_: Exception) {
                timestamp
            }
        }
    }

    private fun dpToPx(dp: Int): Int =
        TypedValue.applyDimension(
            TypedValue.COMPLEX_UNIT_DIP,
            dp.toFloat(),
            resources.displayMetrics
        ).toInt()

    // -------------------------------------------------------------------------
    // Verification Models
    // -------------------------------------------------------------------------

    private enum class VerificationStatus {
        VERIFIED, UNKNOWN, FAILED,

        /** The stored contacts or keys could not be read. */
        NOT_CHECKED
    }

    private data class VerificationResult(
        val signerName: String,
        val role: String,
        val timestamp: String,
        val status: VerificationStatus,
        /** The name the file embeds, when it differs from the matched [signerName]. */
        val claimedName: String? = null
    )
}
