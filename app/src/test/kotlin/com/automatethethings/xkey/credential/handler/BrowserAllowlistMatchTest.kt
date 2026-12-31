/*
 * Copyright (c) 2026 Jeremy Hahn
 * Copyright (c) 2026 Automate The Things, LLC
 *
 * This file is part of xKey.
 *
 * xKey is dual-licensed:
 *
 * 1. GNU Affero General Public License v3.0 (AGPL-3.0)
 *    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
 *
 * 2. Commercial License
 *    Contact licensing@automatethethings.com for commercial licensing options.
 */

package com.automatethethings.xkey.credential.handler

import android.app.Application
import android.content.pm.Signature
import android.content.pm.SigningInfo
import androidx.credentials.provider.CallingAppInfo
import com.automatethethings.xkey.testing.ReleaseMocks
import io.mockk.every
import io.mockk.mockk
import io.mockk.mockkObject
import java.security.MessageDigest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/**
 * The browser list against the library that reads it: [CallingAppInfo] and
 * its `getOrigin` are the real ones, and only the platform's [SigningInfo] is
 * a mock. The library compares certificate fingerprints as text, so a list
 * written in another form than its own matches no browser at all.
 */
@RunWith(RobolectricTestRunner::class)
@Config(application = Application::class, sdk = [36])
class BrowserAllowlistMatchTest {

    @get:Rule
    val releaseMocks = ReleaseMocks()

    @Test
    fun `a listed browser with the listed certificate gets its origin`() {
        val caller = caller(BROWSER, LISTED_CERTIFICATE)

        assertEquals(ORIGIN, caller.getOrigin(testList()))
    }

    @Test
    fun `a listed browser signed by another certificate is refused by the shipped list`() {
        val caller = caller(BROWSER, OTHER_CERTIFICATE)

        assertThrows(IllegalStateException::class.java) {
            caller.getOrigin(BrowserAllowlist.PRIVILEGED_BROWSERS)
        }
    }

    @Test
    fun `an unlisted package with a listed certificate is refused`() {
        val caller = caller("com.example.fakebrowser", LISTED_CERTIFICATE)

        assertThrows(IllegalStateException::class.java) { caller.getOrigin(testList()) }
    }

    @Test
    fun `a ceremony accepts a listed browser on the relying party's origin`() {
        shipTestList()

        val origin = CallerOrigin.verify(caller(BROWSER, LISTED_CERTIFICATE), "example.com", ::Refused)

        assertEquals(ORIGIN, origin)
    }

    @Test
    fun `a ceremony refuses a listed browser for a relying party its origin does not belong to`() {
        shipTestList()

        val refused = assertThrows(Refused::class.java) {
            CallerOrigin.verify(caller(BROWSER, LISTED_CERTIFICATE), "other.test", ::Refused)
        }

        assertTrue("got ${refused.message}", refused.message.orEmpty().contains("is not valid for the caller's origin"))
    }

    // --- Helpers ---

    private class Refused(message: String, cause: Throwable?) : Exception(message, cause)

    /** A list with a certificate of the test's own, made by the code that makes the shipped list. */
    private fun testList(): String =
        BrowserAllowlist.allowlistJson(listOf(BROWSER to sha256Hex(LISTED_CERTIFICATE)))

    /** Puts [testList] where the ceremonies read the shipped list. */
    private fun shipTestList() {
        val list = testList()
        mockkObject(BrowserAllowlist)
        every { BrowserAllowlist.PRIVILEGED_BROWSERS } returns list
    }

    private fun caller(packageName: String, certificate: ByteArray): CallingAppInfo {
        val signers = arrayOf(Signature(certificate))
        val signingInfo = mockk<SigningInfo> {
            every { apkContentsSigners } returns signers
            every { signingCertificateHistory } returns signers
            every { hasMultipleSigners() } returns false
            every { hasPastSigningCertificates() } returns false
            every { publicKeys } returns emptyList()
            every { schemeVersion } returns 3
        }
        return CallingAppInfo(packageName, signingInfo, ORIGIN)
    }

    private fun sha256Hex(bytes: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02X".format(it) }

    private companion object {
        const val BROWSER = "com.android.chrome"
        const val ORIGIN = "https://login.example.com"

        /** The library hashes a certificate's bytes and parses nothing, so any bytes will do. */
        val LISTED_CERTIFICATE = ByteArray(64) { it.toByte() }
        val OTHER_CERTIFICATE = ByteArray(64) { (it + 1).toByte() }
    }
}
