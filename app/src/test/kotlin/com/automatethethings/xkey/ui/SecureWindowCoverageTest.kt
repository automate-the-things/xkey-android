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

import android.app.Activity
import android.app.Application
import android.content.Context
import android.view.WindowManager
import androidx.room.Room
import androidx.test.core.app.ApplicationProvider
import com.automatethethings.xkey.storage.XKeyDatabase
import org.junit.After
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.io.File
import java.util.concurrent.atomic.AtomicReference

/**
 * Every screen that shows a key, an OATH code, a contact, a passkey, a PIV
 * slot, a password or a PIN, or that prompts to sign, is kept off
 * screenshots, recordings, casts and the recents thumbnail: its window is
 * FLAG_SECURE from onCreate, set through the one choke point
 * [SecureScreens.protect].
 *
 * Each activity is created with no intent extras; one that needs an extra
 * finishes early, which is fine because the flag is set before it finishes.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36], application = Application::class)
class SecureWindowCoverageTest {

    private val context = ApplicationProvider.getApplicationContext<Context>()

    @Before
    fun setUp() {
        FakeAndroidKeyStore.install()
        val database = Room.inMemoryDatabaseBuilder(context, XKeyDatabase::class.java)
            .allowMainThreadQueries()
            .build()
        @Suppress("UNCHECKED_CAST")
        val field = XKeyDatabase::class.java.getDeclaredField("instanceRef").apply { isAccessible = true }
        (field.get(null) as AtomicReference<XKeyDatabase?>).set(database)
    }

    @After
    fun tearDown() {
        XKeyDatabase.closeAndClear()
        FakeAndroidKeyStore.clear()
    }

    @Test
    fun `the OATH list window is FLAG_SECURE`() = assertSecure(OathActivity::class.java)

    @Test
    fun `the OATH credential detail window is FLAG_SECURE`() = assertSecure(OathCredentialDetailActivity::class.java)

    @Test
    fun `the key list window is FLAG_SECURE`() = assertSecure(KeyManagementActivity::class.java)

    @Test
    fun `the key detail window is FLAG_SECURE`() = assertSecure(KeyDetailActivity::class.java)

    @Test
    fun `the desktop keys window is FLAG_SECURE`() = assertSecure(DesktopKeysActivity::class.java)

    @Test
    fun `the contacts window is FLAG_SECURE`() = assertSecure(ContactManagementActivity::class.java)

    @Test
    fun `the passkey list window is FLAG_SECURE`() = assertSecure(PasskeysActivity::class.java)

    @Test
    fun `the passkey detail window is FLAG_SECURE`() = assertSecure(PasskeyDetailActivity::class.java)

    @Test
    fun `the PIV window is FLAG_SECURE`() = assertSecure(PivActivity::class.java)

    @Test
    fun `the PIV slot detail window is FLAG_SECURE`() = assertSecure(PivSlotDetailActivity::class.java)

    @Test
    fun `the signing prompt window is FLAG_SECURE`() = assertSecure(CryptoSigningActivity::class.java)

    @Test
    fun `the password window is FLAG_SECURE`() = assertSecure(PasswordManagementActivity::class.java)

    @Test
    fun `the PIN window is FLAG_SECURE`() = assertSecure(PinManagementActivity::class.java)

    @Test
    fun `every secret screen protects its window first in onCreate`() {
        val dir = uiSourceDir()
        for (name in SECRET_SCREENS) {
            val file = File(dir, name)
            assertTrue("$name not found", file.isFile)
            val body = onCreateBody(file.readText())
            assertTrue("$name: no onCreate", body != null)
            val protect = body!!.indexOf("SecureScreens.protect(window)")
            assertTrue("$name: onCreate does not call SecureScreens.protect(window)", protect >= 0)
            for (later in listOf("setContentView(", "finish()")) {
                val at = body.indexOf(later)
                assertTrue("$name: $later comes before SecureScreens.protect(window)", at < 0 || protect < at)
            }
        }
    }

    @Test
    fun `no UI file sets FLAG_SECURE except through SecureScreens`() {
        val offenders = uiSourceDir().walkTopDown()
            .filter { it.isFile && it.name.endsWith(".kt") && it.name != "SecureScreens.kt" }
            .flatMap { file ->
                file.readLines().withIndex()
                    .filter { (_, line) ->
                        line.contains("FLAG_SECURE") && (line.contains("addFlags(") || line.contains("setFlags("))
                    }
                    .map { (index, _) -> "${file.name}:${index + 1}" }
            }
            .toList()
        assertTrue("FLAG_SECURE set outside SecureScreens: $offenders", offenders.isEmpty())
    }

    private fun <A : Activity> assertSecure(type: Class<A>) {
        val activity = Robolectric.buildActivity(type).create().get()
        assertTrue(
            "${type.simpleName}: FLAG_SECURE not set",
            activity.window.attributes.flags and WindowManager.LayoutParams.FLAG_SECURE != 0
        )
    }

    /** The text of the first `override fun onCreate(` up to its closing brace. */
    private fun onCreateBody(source: String): String? {
        val start = source.indexOf("override fun onCreate(")
        if (start < 0) return null
        val open = source.indexOf('{', start)
        var depth = 0
        for (i in open until source.length) {
            when (source[i]) {
                '{' -> depth++
                '}' -> if (--depth == 0) return source.substring(open, i + 1)
            }
        }
        return null
    }

    private fun uiSourceDir(): File {
        val rel = "src/main/kotlin/com/automatethethings/xkey/ui"
        return listOf(File(rel), File("app/$rel")).first { it.isDirectory }
    }

    private companion object {
        val SECRET_SCREENS = listOf(
            "OathActivity.kt",
            "OathCredentialDetailActivity.kt",
            "KeyManagementActivity.kt",
            "KeyDetailActivity.kt",
            "DesktopKeysActivity.kt",
            "ContactManagementActivity.kt",
            "PasskeysActivity.kt",
            "PasskeyDetailActivity.kt",
            "PivActivity.kt",
            "PivSlotDetailActivity.kt",
            "CryptoSigningActivity.kt",
            "PasswordManagementActivity.kt",
            "PinManagementActivity.kt",
        )
    }
}
