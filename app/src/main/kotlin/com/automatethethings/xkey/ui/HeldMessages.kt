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

import com.google.android.material.snackbar.Snackbar

/**
 * Shows the messages of one screen and keeps each until it is dismissed. The
 * library's SnackbarManager knows a Snackbar that waits behind another only by
 * a weak reference: with no other reference to it, a garbage collection drops
 * it before the user sees it. Keep this in a field of the screen, never in a
 * static one, because a Snackbar refers to the screen's views.
 */
internal class HeldMessages {

    /**
     * The newest message shown and not yet dismissed. One is enough: only one
     * message waits at a time, and one that is replaced while it waits is
     * never shown and reports no dismissal.
     */
    var held: Snackbar? = null
        private set

    /** Shows [snackbar], or lets it wait for the one on the screen, and holds it until it is dismissed. */
    fun show(snackbar: Snackbar) {
        snackbar.addCallback(object : Snackbar.Callback() {
            override fun onDismissed(dismissed: Snackbar?, event: Int) {
                // An older message may leave after a newer one was shown.
                if (held === dismissed) held = null
            }
        })
        held = snackbar
        snackbar.show()
    }
}
