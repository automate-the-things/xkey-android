// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Copyright (c) 2026 Jeremy Hahn
 * Copyright (c) 2026 Automate The Things, LLC
 *
 * This file is part of xkey-android.
 *
 * xkey-android is dual-licensed:
 *
 * 1. GNU Affero General Public License, version 3 only (AGPL-3.0-only)
 *    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
 *
 * 2. Commercial License
 *    Contact licensing@automatethethings.com for commercial licensing options.
 */

package com.automatethethings.xkey.media

import android.Manifest
import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import androidx.core.content.ContextCompat
import com.automatethethings.xkey.settings.MediaSigningSettingsData

/** The kinds of capture auto-signing covers, each with its own switch and permission. */
enum class CaptureType {
    PHOTO, VIDEO;

    /** Whether auto-signing is on and signs this type. */
    fun isOn(settings: MediaSigningSettingsData): Boolean =
        settings.autoSignEnabled && if (this == PHOTO) settings.signPhotos else settings.signVideos
}

/**
 * The run-time permissions auto-signing needs, by Android version.
 *
 * Without [Level.FULL] access MediaStore does not fail: it lists only the
 * app's own items, or the ones the user picked, so a new capture stays
 * invisible.
 */
object MediaAccess {

    enum class Level {
        /** Every capture of the type, new ones included. */
        FULL,

        /** Only items the user picked (Android 14 and later); never a new capture. */
        PARTIAL,
        NONE
    }

    /** What the app may read of [type] now. */
    fun access(context: Context, type: CaptureType): Level = access(Build.VERSION.SDK_INT, type) {
        ContextCompat.checkSelfPermission(context, it) == PackageManager.PERMISSION_GRANTED
    }

    /** [access] on API level [sdk] with the permissions [granted] names. */
    internal fun access(sdk: Int, type: CaptureType, granted: (String) -> Boolean): Level = when {
        granted(permission(sdk, type)) -> Level.FULL
        sdk >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE &&
            granted(Manifest.permission.READ_MEDIA_VISUAL_USER_SELECTED) -> Level.PARTIAL
        else -> Level.NONE
    }

    /**
     * What to ask for on API level [sdk] before signing [photos] and
     * [videos]: the media permission of each type that is on, and from API 33
     * the notifications that tell the user when signing is paused.
     */
    fun permissionsToRequest(sdk: Int, photos: Boolean, videos: Boolean): Array<String> = buildSet {
        if (photos) add(permission(sdk, CaptureType.PHOTO))
        if (videos) add(permission(sdk, CaptureType.VIDEO))
        // Asked for together with the type, so the app sees a choice of
        // single items as what it is, not as full access.
        if (sdk >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE && (photos || videos)) {
            add(Manifest.permission.READ_MEDIA_VISUAL_USER_SELECTED)
        }
        if (sdk >= Build.VERSION_CODES.TIRAMISU) add(Manifest.permission.POST_NOTIFICATIONS)
    }.toTypedArray()

    private fun permission(sdk: Int, type: CaptureType): String = when {
        sdk < Build.VERSION_CODES.TIRAMISU -> Manifest.permission.READ_EXTERNAL_STORAGE
        type == CaptureType.PHOTO -> Manifest.permission.READ_MEDIA_IMAGES
        else -> Manifest.permission.READ_MEDIA_VIDEO
    }
}
