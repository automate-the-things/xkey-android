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

package com.automatethethings.xkey.ui

import android.app.Dialog
import androidx.appcompat.app.AlertDialog
import com.automatethethings.xkey.lock.AppLockGate

/**
 * Shows a dialog that holds no secret.
 *
 * A dialog is a window of its own, so its touches and keys do not reach its
 * activity's window. Every dialog and bottom sheet is shown through here, or
 * through [SecureScreens.show] when it shows or takes a secret, so that using
 * it counts as using the app. A DialogFragment needs neither: the gate counts
 * its dialog when the fragment starts.
 *
 * Unlike [SecureScreens.show] this adds no FLAG_SECURE and no dismiss on lock.
 */
internal object CountedDialogs {

    /** Show [dialog] and count its touches and keys as user activity. */
    fun <D : Dialog> show(dialog: D): D {
        dialog.show()
        AppLockGate.countUserActivity(dialog.window)
        return dialog
    }
}

/** Create this builder's dialog and show it through [CountedDialogs.show]. */
internal fun AlertDialog.Builder.showCounted(): AlertDialog = CountedDialogs.show(create())
