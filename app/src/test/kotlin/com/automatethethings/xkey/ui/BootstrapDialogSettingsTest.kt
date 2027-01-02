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
import com.automatethethings.xkey.settings.NameLookupChoice
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** What the bootstrap dialog of the trust store takes from Settings, and what it does not. */
class BootstrapDialogSettingsTest {

    private val url = "https://kms.example.com:8443"
    private val typedKey = "a".repeat(64)
    private val typedPin = "b".repeat(64)

    /** Every field differs from its default. */
    private val stored = BootstrapSettingsData(
        autoBootstrapEnabled = false,
        methodOrder = listOf(BootstrapMethod.DIRECT),
        perMethodTimeoutSeconds = 30,
        daneEnabled = false,
        daneServerUrl = "https://stored.example.net",
        daneRequireDnssec = false,
        noiseEnabled = true,
        noiseServerAddr = "stored.example.net:8445",
        noiseServerStaticKey = "c".repeat(64),
        spkiEnabled = true,
        spkiServerUrl = "https://stored.example.net",
        spkiPinSha256 = "d".repeat(64),
        directEnabled = true,
        directServerUrl = "https://stored.example.net",
        nameLookup = NameLookupChoice.PLAIN,
        dnsServers = listOf("192.0.2.53:853")
    )

    private fun settings(
        method: BootstrapMethod,
        stored: BootstrapSettingsData = this.stored,
        url: String = this.url
    ): BootstrapSettingsData? = bootstrapDialogSettings(stored, url, method, typedKey, typedPin)

    private fun forEachMethod(check: (BootstrapMethod, BootstrapSettingsData) -> Unit) {
        for (method in BootstrapMethod.entries) check(method, settings(method)!!)
    }

    @Test
    fun `the stored name lookup, DNS servers and timeout are used`() = forEachMethod { method, settings ->
        assertEquals("$method", NameLookupChoice.PLAIN, settings.nameLookup)
        assertEquals("$method", listOf("192.0.2.53:853"), settings.dnsServers)
        assertEquals("$method", 30, settings.timeoutSeconds)
    }

    @Test
    fun `with nothing stored the settings are the defaults for the URL`() {
        val derived = BootstrapSettingsData().deriveFromUrl(url)
        val none = derived.copy(daneEnabled = false)
        val expected = mapOf(
            BootstrapMethod.DANE to derived,
            BootstrapMethod.NOISE to none.copy(noiseEnabled = true, noiseServerStaticKey = typedKey),
            BootstrapMethod.SPKI to none.copy(spkiEnabled = true, spkiPinSha256 = typedPin),
            BootstrapMethod.DIRECT to none.copy(directEnabled = true)
        )
        assertEquals(expected, BootstrapMethod.entries.associateWith { settings(it, BootstrapSettingsData()) })
    }

    @Test
    fun `DNSSEC stays required when the stored setting is off`() = forEachMethod { method, settings ->
        assertTrue("$method", settings.daneRequireDnssec)
    }

    @Test
    fun `the servers come from the URL only`() = forEachMethod { method, settings ->
        assertEquals("$method", url, settings.daneServerUrl)
        assertEquals("$method", "kms.example.com:8445", settings.noiseServerAddr)
        assertEquals("$method", url, settings.spkiServerUrl)
        assertEquals("$method", url, settings.directServerUrl)
    }

    @Test
    fun `the Noise key and the SPKI pin come from the dialog only`() = forEachMethod { method, settings ->
        assertEquals("$method", if (method == BootstrapMethod.NOISE) typedKey else "", settings.noiseServerStaticKey)
        assertEquals("$method", if (method == BootstrapMethod.SPKI) typedPin else "", settings.spkiPinSha256)
    }

    @Test
    fun `an empty key or pin is not filled from the stored one`() {
        for (method in BootstrapMethod.entries) {
            val settings = bootstrapDialogSettings(stored, url, method, noiseKey = "", spkiPin = "")!!
            assertEquals("$method", "", settings.noiseServerStaticKey)
            assertEquals("$method", "", settings.spkiPinSha256)
        }
    }

    @Test
    fun `a URL that names no http or https host is refused`() {
        for (method in BootstrapMethod.entries) {
            for (refused in listOf("", "ftp://kms.example.com", "kms.example.com", "https://", "https:///x", "https://a b")) {
                assertNull("$method \"$refused\"", settings(method, url = refused))
            }
        }
    }

    @Test
    fun `only the selected method is enabled`() = forEachMethod { method, settings ->
        assertEquals(listOf(method), BootstrapMethod.entries.filter { settings.isMethodEnabled(it) })
    }
}
