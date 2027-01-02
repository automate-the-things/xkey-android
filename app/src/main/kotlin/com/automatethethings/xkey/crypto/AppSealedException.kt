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
package com.automatethethings.xkey.crypto

/**
 * The app is sealed: the app data key is not in memory, so no record is
 * encrypted or decrypted until the user unseals the app.
 *
 * Not a [java.security.GeneralSecurityException] on purpose: a store that
 * reads a failed decryption as a damaged record must never read a sealed app
 * that way, so this passes through those handlers unchanged.
 */
class AppSealedException(message: String = "The app is sealed") : IllegalStateException(message)
