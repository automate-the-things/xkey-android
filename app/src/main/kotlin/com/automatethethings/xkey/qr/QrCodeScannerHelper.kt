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
package com.automatethethings.xkey.qr

import android.Manifest
import android.content.Context
import android.content.pm.PackageManager
import android.util.Size
import androidx.camera.core.CameraSelector
import androidx.camera.core.ImageAnalysis
import androidx.camera.core.Preview
import androidx.camera.lifecycle.ProcessCameraProvider
import androidx.camera.view.PreviewView
import androidx.core.content.ContextCompat
import androidx.lifecycle.LifecycleOwner
import java.util.concurrent.Executors

/**
 * Reads codes and delivers the text of one to [onResult], on the main thread.
 *
 * A caller that collects the codes of a set passes [joinSet]. Each code of a set then goes
 * to it, on the main thread, and not to [onResult]: null keeps the camera reading, a text is
 * the whole set and is delivered. Without it a code of a set is a code like any other.
 */
class QrCodeScannerHelper(
    private val context: Context,
    private val lifecycleOwner: LifecycleOwner,
    private val previewView: PreviewView,
    private val onResult: (String) -> Unit,
    frameSource: FrameSource? = null,
    private val joinSet: ((String, DecodedQrCode.PlaceInSet) -> String?)? = null
) {
    /**
     * Where the frames come from: the back camera, unless a test passes a
     * source of its own.
     */
    interface FrameSource {
        /** Starts delivering frames to [analyzer]; called by every [start]. */
        fun bind(analyzer: (Frame) -> Unit)

        /** Stops delivering frames. */
        fun unbind()
    }

    /** One camera frame. */
    interface Frame {
        /**
         * Decodes the frame and calls back once, on the main thread:
         * [onBarcodes] with the codes found (possibly none), or [onFailure]. The
         * frame is released once decoded.
         */
        fun decode(onBarcodes: (List<DecodedQrCode>) -> Unit, onFailure: () -> Unit)

        /** Releases a frame that is not decoded. */
        fun close()
    }

    private val cameraExecutor = Executors.newSingleThreadExecutor()
    private val frames: FrameSource = frameSource ?: CameraFrames()

    /** Guards [stopped]. */
    private val lock = Any()

    /** [stop] ran: frames are dropped and nothing more is delivered. */
    private var stopped = false

    /** A frame is being decoded, or a value was delivered: later frames are dropped. */
    @Volatile
    private var processing = false

    fun hasCameraPermission(): Boolean =
        ContextCompat.checkSelfPermission(context, Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED

    /** Starts scanning; after a delivered value, scans again for the next one. */
    fun start() {
        synchronized(lock) {
            if (stopped) return
            processing = false
        }
        frames.bind(::analyze)
    }

    /**
     * Stops scanning for good and unbinds the frames. A decode in flight ends by
     * itself and delivers nothing.
     */
    fun stop() {
        synchronized(lock) {
            if (stopped) return
            stopped = true
        }
        frames.unbind()
        cameraExecutor.shutdown()
    }

    /** False once [stop] ran. */
    private fun running(): Boolean = synchronized(lock) { !stopped }

    private fun analyze(frame: Frame) {
        val take = synchronized(lock) {
            if (processing || stopped) {
                false
            } else {
                processing = true
                true
            }
        }
        if (!take) {
            frame.close()
            return
        }
        frame.decode(
            onBarcodes = { codes ->
                if (running()) {
                    val value = codes.firstOrNull()?.let(::valueOf)
                    if (value != null) {
                        // Unbind first: onResult may call start() to scan again.
                        frames.unbind()
                        onResult(value)
                    } else {
                        processing = false
                    }
                }
            },
            onFailure = { if (running()) processing = false }
        )
    }

    /** The text to deliver for [code], or null when it is one of a set that is still open. */
    private fun valueOf(code: DecodedQrCode): String? {
        val place = code.place
        return if (joinSet == null || place == null) code.text else joinSet.invoke(code.text, place)
    }

    /** The back camera. */
    private inner class CameraFrames : FrameSource {
        private var cameraProvider: ProcessCameraProvider? = null

        override fun bind(analyzer: (Frame) -> Unit) {
            val cameraProviderFuture = ProcessCameraProvider.getInstance(context)
            cameraProviderFuture.addListener({
                // A stop() before the provider is ready leaves the camera unbound.
                if (synchronized(lock) { stopped }) return@addListener
                val provider = cameraProviderFuture.get()
                cameraProvider = provider
                bindCamera(provider, analyzer)
            }, ContextCompat.getMainExecutor(context))
        }

        override fun unbind() {
            cameraProvider?.unbindAll()
        }
    }

    private fun bindCamera(cameraProvider: ProcessCameraProvider, analyzer: (Frame) -> Unit) {
        val preview = Preview.Builder().build().also {
            it.surfaceProvider = previewView.surfaceProvider
        }

        val imageAnalysis = ImageAnalysis.Builder()
            .setTargetResolution(Size(1280, 720))
            .setBackpressureStrategy(ImageAnalysis.STRATEGY_KEEP_ONLY_LATEST)
            .build()

        // Frames are decoded on the camera thread; unbinding and onResult need the main one.
        val mainExecutor = ContextCompat.getMainExecutor(context)
        imageAnalysis.setAnalyzer(cameraExecutor) { imageProxy ->
            analyzer(QrCameraFrame(imageProxy, mainExecutor))
        }

        cameraProvider.unbindAll()
        cameraProvider.bindToLifecycle(
            lifecycleOwner,
            CameraSelector.DEFAULT_BACK_CAMERA,
            preview,
            imageAnalysis
        )
    }
}
