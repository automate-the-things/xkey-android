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
package com.automatethethings.xkey.lock

/** Why the app is sealed. */
enum class SealReason {
    /** The user chose Seal. */
    ACTION,

    /** No user activity for the seal timeout. */
    TIMEOUT,

    /** The device restarted while seal on reboot was on. */
    REBOOT,

    /** The process started and has not been unsealed yet. */
    FIRST_START,
}
