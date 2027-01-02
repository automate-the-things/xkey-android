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
package com.automatethethings.xkey.qr

import androidx.camera.core.ImageProxy
import java.util.concurrent.Executor

/**
 * A CameraX frame in YUV_420_888. It is decoded on the calling thread; the callback runs
 * on [callbackExecutor], because the scanner's callbacks need the main thread.
 */
internal class QrCameraFrame(
    private val imageProxy: ImageProxy,
    private val callbackExecutor: Executor
) : QrCodeScannerHelper.Frame {

    override fun decode(onBarcodes: (List<String?>) -> Unit, onFailure: () -> Unit) {
        val values = try {
            read()
        } catch (_: RuntimeException) {
            // A malformed code or frame must not end the app.
            null
        } finally {
            imageProxy.close()
        }
        callbackExecutor.execute { if (values != null) onBarcodes(values) else onFailure() }
    }

    private fun read(): List<String> {
        val plane = imageProxy.planes[0]
        val luma = ByteArray(plane.rowStride * imageProxy.height)
        // The last row may end with the image, without the padding of the other rows.
        val buffer = plane.buffer
        buffer.get(luma, 0, minOf(buffer.remaining(), luma.size))
        val result = QrFrameDecoder.decode(luma, plane.rowStride, imageProxy.width, imageProxy.height)
        return listOfNotNull(result?.text)
    }

    override fun close() {
        imageProxy.close()
    }
}
