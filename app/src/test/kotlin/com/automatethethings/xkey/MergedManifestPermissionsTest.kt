// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Copyright (c) 2026 Jeremy Hahn
 * Copyright (c) 2026 Automate The Things, LLC
 *
 * This file is part of xkey-android.
 *
 * xkey-android is dual-licensed:
 *
 * 1. GNU Affero General Public License, version 3 only (AGPL-3.0-only)
 *    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
 *
 * 2. Commercial License
 *    Contact licensing@automatethethings.com for commercial licensing options.
 */

package com.automatethethings.xkey

import com.automatethethings.xkey.ui.QrScannerActivity
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.w3c.dom.Element
import java.io.File
import java.util.Properties
import javax.xml.parsers.DocumentBuilderFactory

/**
 * The app's own manifest names every permission of the merged one, so a library cannot add
 * a permission, or be the only one to ask for one the app needs, without a change there.
 *
 * It reads the merged file itself: the package manager leaves out a permission whose
 * maxSdkVersion is below the level the test runs on.
 */
class MergedManifestPermissionsTest {

    private val source = manifest(projectFile("src/main/AndroidManifest.xml"))
    private val merged = manifest(mergedManifest())

    @Test
    fun `the merged manifest asks for the permissions the app declares and no other`() {
        val declared = names(source, "uses-permission")

        assertTrue("android.permission.INTERNET" in declared)
        assertEquals(declared, names(merged, "uses-permission") - TEST_ONLY)
    }

    @Test
    fun `the merged manifest defines the permissions the app defines and no other`() {
        assertEquals(names(source, "permission"), names(merged, "permission"))
    }

    @Test
    fun `the merged manifest has no component of a Google scanner library`() {
        val all = names(merged, "*")

        assertTrue("the app's activities are read", QrScannerActivity::class.java.name in all)
        assertEquals(emptyList<String>(), all.filter { name -> REFUSED.any(name::startsWith) })
    }

    private fun names(manifest: Element, tag: String): Set<String> {
        val nodes = manifest.getElementsByTagName(tag)
        return (0 until nodes.length)
            .map { (nodes.item(it) as Element).getAttributeNS(ANDROID, "name") }
            .filter { it.isNotEmpty() }
            .map { it.replace("\${applicationId}", merged.getAttribute("package")) }
            .toSet()
    }

    private fun manifest(file: File): Element =
        DocumentBuilderFactory.newInstance().apply { isNamespaceAware = true }
            .newDocumentBuilder().parse(file).documentElement

    /** The Android Gradle plugin names the merged manifest of the build under test here. */
    private fun mergedManifest(): File {
        val config = Properties()
        javaClass.getResourceAsStream("/com/android/tools/test_config.properties")!!.use(config::load)
        return projectFile(config.getProperty("android_merged_manifest"))
    }

    private fun projectFile(path: String): File =
        listOf(File(path), File("app/$path")).first { it.isFile }

    private companion object {
        const val ANDROID = "http://schemas.android.com/apk/res/android"

        /** androidx.test:core brings it, a library of the unit tests that is in no build of the app. */
        const val TEST_ONLY = "android.permission.REORDER_TASKS"
        val REFUSED = listOf(
            "com.google.mlkit.",
            "com.google.android.gms.",
            "com.google.android.datatransport."
        )
    }
}
