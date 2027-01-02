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
package com.automatethethings.xkey.ble

private const val MINUTE_MILLIS = 60_000L

/**
 * The date of a check of a desktop recorded [minutes] ago, in the form
 * [EnrolledDesktop.recordCheck] stores. The phone compares that date with the
 * device's date, so a test takes it from the same clock. It is no wait: it
 * must not be used to wait for something or to time it.
 */
internal fun recordedCheckDate(minutes: Int): Long = System.currentTimeMillis() - minutes * MINUTE_MILLIS
