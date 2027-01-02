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
package com.automatethethings.xkey

import android.app.Application
import android.content.ComponentName
import android.content.pm.ApplicationInfo
import com.automatethethings.xkey.media.MediaSigningService
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import org.xmlpull.v1.XmlPullParser

/**
 * Nothing the app stores leaves the phone through the system backup or a
 * device-to-device transfer, and the media signing service answers this app
 * only. Read from the merged manifest and the packaged resource, so an entry
 * a library's manifest changes shows here too.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36], application = Application::class)
class BackupRulesManifestTest {

    private val context = RuntimeEnvironment.getApplication()

    @Test
    fun `the system backup is off`() {
        assertEquals(0, context.applicationInfo.flags and ApplicationInfo.FLAG_ALLOW_BACKUP)
    }

    @Test
    fun `the extraction rules exclude every listed domain from cloud backup and device transfer`() {
        val rules = extractionRules()

        assertEquals(setOf("cloud-backup", "device-transfer"), rules.map { it.section }.toSet())
        for (section in listOf("cloud-backup", "device-transfer")) {
            val excluded = rules.filter { it.section == section && it.kind == "exclude" }
            for (domain in DOMAINS) {
                assertTrue(
                    "$section does not exclude all of $domain",
                    excluded.any { it.domain == domain && it.path == "." }
                )
            }
        }
    }

    @Test
    fun `the extraction rules include nothing`() {
        assertEquals(emptyList<Rule>(), extractionRules().filter { it.kind != "exclude" })
    }

    @Test
    fun `the media signing service is not exported`() {
        val service = context.packageManager.getServiceInfo(
            ComponentName(context, MediaSigningService::class.java),
            0
        )

        assertFalse(service.exported)
    }

    private data class Rule(val section: String, val kind: String, val domain: String?, val path: String?)

    /** Every element inside a section of the packaged rules, in file order. */
    private fun extractionRules(): List<Rule> {
        val rules = mutableListOf<Rule>()
        context.resources.getXml(R.xml.data_extraction_rules).use { parser ->
            var section = ""
            while (parser.next() != XmlPullParser.END_DOCUMENT) {
                if (parser.eventType != XmlPullParser.START_TAG) continue
                when (parser.depth) {
                    1 -> assertEquals("data-extraction-rules", parser.name)

                    2 -> section = parser.name

                    else -> rules += Rule(
                        section = section,
                        kind = parser.name,
                        domain = parser.getAttributeValue(null, "domain"),
                        path = parser.getAttributeValue(null, "path")
                    )
                }
            }
        }
        return rules
    }

    private companion object {
        val DOMAINS = listOf(
            "root",
            "file",
            "database",
            "sharedpref",
            "external",
            "device_root",
            "device_file",
            "device_database",
            "device_sharedpref"
        )
    }
}
