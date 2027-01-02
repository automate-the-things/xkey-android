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

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Tests for BrowserAllowlist privileged browser configuration.
 *
 * Verifies that the allowlist JSON is well-formed and contains the expected
 * browser entries with valid SHA-256 certificate fingerprints.
 */
class BrowserAllowlistTest {

    @Test
    fun `allowlist JSON is valid`() {
        val json = JSONObject(BrowserAllowlist.PRIVILEGED_BROWSERS)
        assertEquals("android", json.getString("type"))
        assertTrue("Must have 'apps' array", json.has("apps"))
        assertTrue("Apps array must not be empty", json.getJSONArray("apps").length() > 0)
    }

    @Test
    fun `allowlist contains every supported browser`() {
        val json = JSONObject(BrowserAllowlist.PRIVILEGED_BROWSERS)
        val apps = json.getJSONArray("apps")
        val listed = (0 until apps.length()).map {
            apps.getJSONObject(it).getJSONObject("info").getString("package_name")
        }.toSet()

        val missing = SUPPORTED_BROWSERS - listed
        assertTrue("Allowlist must contain $missing", missing.isEmpty())
    }

    @Test
    fun `all entries have valid SHA-256 fingerprints`() {
        val json = JSONObject(BrowserAllowlist.PRIVILEGED_BROWSERS)
        val apps = json.getJSONArray("apps")

        for (i in 0 until apps.length()) {
            val app = apps.getJSONObject(i)
            val info = app.getJSONObject("info")
            val packageName = info.getString("package_name")
            val signatures = info.getJSONArray("signatures")

            assertTrue("$packageName must have at least one signature", signatures.length() > 0)

            for (j in 0 until signatures.length()) {
                val sig = signatures.getJSONObject(j)
                val fingerprint = sig.getString("cert_fingerprint_sha256")
                assertTrue(
                    "$packageName fingerprint must be 32 uppercase hex pairs joined by colons, got $fingerprint",
                    fingerprint.matches(Regex("[0-9A-F]{2}(:[0-9A-F]{2}){31}"))
                )
            }
        }
    }

    @Test
    fun `all entries have type android`() {
        val json = JSONObject(BrowserAllowlist.PRIVILEGED_BROWSERS)
        val apps = json.getJSONArray("apps")

        for (i in 0 until apps.length()) {
            val app = apps.getJSONObject(i)
            assertEquals("Each app entry must have type 'android'", "android", app.getString("type"))
        }
    }

    @Test
    fun `the list holds exactly the supported browsers with their fingerprints`() {
        val apps = JSONObject(BrowserAllowlist.PRIVILEGED_BROWSERS).getJSONArray("apps")
        val listed = (0 until apps.length()).flatMap { i ->
            val info = apps.getJSONObject(i).getJSONObject("info")
            val signatures = info.getJSONArray("signatures")
            (0 until signatures.length()).map { j ->
                info.getString("package_name") to
                    signatures.getJSONObject(j).getString("cert_fingerprint_sha256")
            }
        }

        assertEquals(FINGERPRINTS, listed)
    }

    private companion object {
        val FINGERPRINTS = listOf(
            "com.android.chrome" to
                "F0:FD:6C:5B:41:0F:25:CB:25:C3:B5:33:46:C8:97:2F:AE:30:F8:EE:74:11:DF:91:04:80:AD:6B:2D:60:DB:83",
            "com.chrome.beta" to
                "DA:63:3D:34:B6:9E:63:AE:21:03:B4:9D:53:CE:05:2F:C5:F7:F3:C5:3A:AB:94:FD:C2:A2:08:BD:FD:14:24:9C",
            "com.chrome.dev" to
                "90:44:EE:5F:EE:4B:BC:5E:21:DD:44:66:54:31:C4:EB:1F:1F:71:A3:27:16:A0:BC:92:7B:CB:B3:92:33:CA:BF",
            "com.chrome.canary" to
                "20:19:DF:A1:FB:23:EF:BF:70:C5:BC:D1:44:3C:5B:EA:B0:4F:3F:2F:F4:36:6E:9A:C1:E3:45:76:39:A2:4C:FC",
            "org.mozilla.firefox" to
                "A7:8B:62:A5:16:5B:44:94:B2:FE:AD:9E:76:A2:80:D2:2D:93:7F:EE:62:51:AE:CE:59:94:46:B2:EA:31:9B:04",
            "org.mozilla.firefox_beta" to
                "A7:8B:62:A5:16:5B:44:94:B2:FE:AD:9E:76:A2:80:D2:2D:93:7F:EE:62:51:AE:CE:59:94:46:B2:EA:31:9B:04",
            "org.mozilla.fenix" to
                "50:04:77:90:88:E7:F9:88:D5:BC:5C:C5:F8:79:8F:EB:F4:F8:CD:08:4A:1B:2A:46:EF:D4:C8:EE:4A:EA:F2:11",
            "com.sec.android.app.sbrowser" to
                "C8:A2:E9:BC:CF:59:7C:2F:B6:DC:66:BE:E2:93:FC:13:F2:FC:47:EC:77:BC:6B:2B:0D:52:C1:1F:51:19:2A:B8",
            "com.microsoft.emmx" to
                "01:E1:99:97:10:A8:2C:27:49:B4:D5:0C:44:5D:C8:5D:67:0B:61:36:08:9D:0A:76:6A:73:82:7C:82:A1:EA:C9",
            "app.vanadium.browser" to
                "C6:AD:B8:B8:3C:6D:4C:17:D2:92:AF:DE:56:FD:48:8A:51:D3:16:FF:8F:2C:11:C5:41:02:23:BF:F8:A7:DB:B3",
        )

        val SUPPORTED_BROWSERS = FINGERPRINTS.map { it.first }.toSet()
    }
}
