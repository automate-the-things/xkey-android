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

import androidx.annotation.StringRes
import com.automatethethings.xkey.R
import com.automatethethings.xkey.ca.EnrollmentRefusal

/** The words for this refusal case, the same on every screen that names one. */
@get:StringRes
internal val EnrollmentRefusal.labelRes: Int
    get() = when (this) {
        is EnrollmentRefusal.MalformedPackage -> R.string.device_enrollment_refused_malformed_package
        is EnrollmentRefusal.UntrustedEndorsement -> R.string.device_enrollment_refused_untrusted_endorsement
        is EnrollmentRefusal.ActivationMismatch -> R.string.device_enrollment_refused_activation_mismatch
        is EnrollmentRefusal.ActivationUnsupported -> R.string.device_enrollment_refused_activation_unsupported
        is EnrollmentRefusal.QuoteInvalid -> R.string.device_enrollment_refused_quote_invalid
        is EnrollmentRefusal.SigningKeyNotCertified ->
            R.string.device_enrollment_refused_signing_key_not_certified
    }
