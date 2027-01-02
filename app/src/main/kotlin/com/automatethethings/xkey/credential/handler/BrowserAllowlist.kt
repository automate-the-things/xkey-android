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
package com.automatethethings.xkey.credential.handler

/**
 * Browser privileged allowlist for CredentialProvider origin resolution.
 *
 * When a browser calls the CredentialProvider via CredentialManager,
 * [CallingAppInfo.getOrigin] needs this allowlist to identify the browser
 * as a privileged caller and return the correct web origin.
 *
 * Certificate fingerprints sourced from Google's official allowlist:
 * https://www.gstatic.com/gpm-passkeys-privileged-apps/apps.json
 */
object BrowserAllowlist {

    /**
     * JSON allowlist of privileged browser apps with their SHA-256
     * signing certificate fingerprints.
     *
     * Includes: Chrome (all channels), Firefox, Samsung Internet,
     * Microsoft Edge, and Vanadium (GrapheneOS).
     */
    val PRIVILEGED_BROWSERS: String = allowlistJson(
        listOf(
            // Chrome stable
            "com.android.chrome" to
                "F0FD6C5B410F25CB25C3B53346C8972FAE30F8EE7411DF910480AD6B2D60DB83",
            // Chrome Beta
            "com.chrome.beta" to
                "DA633D34B69E63AE2103B49D53CE052FC5F7F3C53AAB94FDC2A208BDFD14249C",
            // Chrome Dev
            "com.chrome.dev" to
                "9044EE5FEE4BBC5E21DD44665431C4EB1F1F71A32716A0BC927BCBB39233CABF",
            // Chrome Canary
            "com.chrome.canary" to
                "2019DFA1FB23EFBF70C5BCD1443C5BEAB04F3F2FF4366E9AC1E3457639A24CFC",
            // Firefox
            "org.mozilla.firefox" to
                "A78B62A5165B4494B2FEAD9E76A280D22D937FEE6251AECE599446B2EA319B04",
            // Firefox Beta
            "org.mozilla.firefox_beta" to
                "A78B62A5165B4494B2FEAD9E76A280D22D937FEE6251AECE599446B2EA319B04",
            // Firefox Nightly (Fenix)
            "org.mozilla.fenix" to
                "5004779088E7F988D5BC5CC5F8798FEBF4F8CD084A1B2A46EFD4C8EE4AEAF211",
            // Samsung Internet
            "com.sec.android.app.sbrowser" to
                "C8A2E9BCCF597C2FB6DC66BEE293FC13F2FC47EC77BC6B2B0D52C11F51192AB8",
            // Microsoft Edge
            "com.microsoft.emmx" to
                "01E1999710A82C2749B4D50C445DC85D670B6136089D0A766A73827C82A1EAC9",
            // Vanadium (GrapheneOS)
            "app.vanadium.browser" to
                "C6ADB8B83C6D4C17D292AFDE56FD488A51D316FF8F2C11C5410223BFF8A7DBB3",
        )
    )

    /**
     * The allowlist JSON for [browsers], pairs of package name and the
     * SHA-256 digest of its signing certificate as 64 hex characters.
     *
     * The fingerprints are written as upper-case hex pairs joined by colons
     * ("F0:FD:..."). [CallingAppInfo.getOrigin] formats the caller's
     * fingerprint that way and compares the two as text, so a digest without
     * the colons matches no caller.
     */
    internal fun allowlistJson(browsers: List<Pair<String, String>>): String {
        val apps = browsers.joinToString(",") { (packageName, sha256) ->
            browserEntry(packageName, sha256.uppercase().chunked(2).joinToString(":"))
        }
        return """{"type":"android","apps":[$apps]}"""
    }

    private fun browserEntry(packageName: String, fingerprint: String): String {
        return """{"type":"android","info":{"package_name":"$packageName","signatures":[{"build":"release","cert_fingerprint_sha256":"$fingerprint"}]}}"""
    }
}
