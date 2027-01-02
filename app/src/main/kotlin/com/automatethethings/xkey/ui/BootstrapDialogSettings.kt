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
package com.automatethethings.xkey.ui

import com.automatethethings.xkey.settings.BootstrapMethod
import com.automatethethings.xkey.settings.BootstrapSettingsData

/**
 * The settings for the one bootstrap started from the trust store's dialog.
 *
 * Only the DNS server, DNS over TLS and the timeout per method come from
 * [stored]. The servers come from [url] and [noiseKey] and [spkiPin] from the
 * dialog, so a stored server, key or pin is never used for a server the user
 * typed. DNSSEC stays required whatever is stored, and only [method] is
 * enabled.
 *
 * @return the settings, or null if [url] names no http or https host.
 */
internal fun bootstrapDialogSettings(
    stored: BootstrapSettingsData,
    url: String,
    method: BootstrapMethod,
    noiseKey: String,
    spkiPin: String
): BootstrapSettingsData? {
    val base = BootstrapSettingsData(
        perMethodTimeoutSeconds = stored.perMethodTimeoutSeconds,
        daneDnsServer = stored.daneDnsServer,
        daneDnsOverTls = stored.daneDnsOverTls
    )
    val derived = base.deriveFromUrl(url)
    // deriveFromUrl returns its receiver for a URL it does not accept.
    if (derived === base) return null
    return derived.copy(
        daneEnabled = method == BootstrapMethod.DANE,
        noiseEnabled = method == BootstrapMethod.NOISE,
        spkiEnabled = method == BootstrapMethod.SPKI,
        directEnabled = method == BootstrapMethod.DIRECT,
        noiseServerStaticKey = if (method == BootstrapMethod.NOISE) noiseKey else "",
        spkiPinSha256 = if (method == BootstrapMethod.SPKI) spkiPin else ""
    )
}
