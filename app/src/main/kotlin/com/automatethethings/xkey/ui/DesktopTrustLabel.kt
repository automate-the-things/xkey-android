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

import com.automatethethings.xkey.settings.PairedDeviceData
import com.automatethethings.xkey.settings.TrustedComputingPolicy

/**
 * What the screens say about how far a paired desktop has been checked.
 *
 * There is no "attested" value: that word is for a desktop an xkms server
 * judged, and the phone holds no such result.
 */
internal enum class DesktopTrustLabel {
    /**
     * This phone's enrollment ceremony has not completed for the desktop, or
     * the phone has since rejected a quote of the desktop.
     */
    NOT_VERIFIED,

    /** The ceremony completed, but the certificate it issued is out of date. */
    CERTIFICATE_EXPIRED,

    /** The ceremony completed and the certificate it issued is in date. */
    VERIFIED_BY_THIS_PHONE
}

/**
 * The label of [device] at the time [now], in milliseconds since the epoch.
 *
 * A stored certificate alone does not verify a desktop; only the trust level
 * the ceremony stores does. A rejected check ends that until a later check
 * verifies, and comes before the certificate's expiry. A certificate without an
 * expiry counts as expired.
 */
internal fun desktopTrustLabel(device: PairedDeviceData, now: Long): DesktopTrustLabel = when {
    !TrustedComputingPolicy.isOnboarded(device) || device.hasRejectedCheck -> DesktopTrustLabel.NOT_VERIFIED
    device.isIDevIDExpired(now) -> DesktopTrustLabel.CERTIFICATE_EXPIRED
    else -> DesktopTrustLabel.VERIFIED_BY_THIS_PHONE
}
