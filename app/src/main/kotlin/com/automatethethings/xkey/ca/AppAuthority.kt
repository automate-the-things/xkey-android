// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Copyright (c) 2026 Jeremy Hahn
 * Copyright (c) 2026 Automate The Things, LLC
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
package com.automatethethings.xkey.ca

import android.content.Context

/**
 * The one place where the app opens its certificate authority. The Bluetooth service and
 * every screen that issues, shows or revokes certificates get it here, each a handle of its
 * own over the same keys and certificates.
 */
internal object AppAuthority {

    /**
     * Opens the authority: always the app's own. A device test that goes through a real
     * screen swaps it for one over an authority with names of its own before it starts the
     * screen, and restores it after the screen is closed. Nothing outside the app's process
     * can reach it.
     */
    @Volatile
    internal var open: (Context) -> AndroidCA = { AndroidCA(it) }

    /** A new handle on the authority, for [context]. */
    fun of(context: Context): AndroidCA = open(context)
}
