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

package com.automatethethings.xkey.credential

import android.content.pm.Signature
import android.content.pm.SigningInfo
import androidx.credentials.provider.CallingAppInfo
import com.automatethethings.xkey.credential.handler.BrowserAllowlist
import io.mockk.every
import io.mockk.mockk
import io.mockk.mockkObject
import java.security.MessageDigest

/**
 * The apps that call the passkey provider in the unit tests. Each is a real
 * [CallingAppInfo], so the library itself decides whether its origin counts;
 * only the platform's [SigningInfo] is a mock. A test that uses these runs
 * under Robolectric, which has the platform's [Signature].
 */
internal object TestCallers {

    const val BROWSER = "com.android.chrome"

    /** The library hashes a certificate's bytes and parses nothing, so any bytes will do. */
    private val LISTED_CERTIFICATE = ByteArray(64) { it.toByte() }
    private val OTHER_CERTIFICATE = ByteArray(64) { (it + 1).toByte() }

    /** A list with a certificate of the tests' own, made by the code that makes the shipped list. */
    fun testList(): String =
        BrowserAllowlist.allowlistJson(listOf(BROWSER to sha256Hex(LISTED_CERTIFICATE)))

    /**
     * Puts [testList] where the ceremonies read the shipped list. Only the
     * list changes; the check that reads it stays real. The test releases its
     * mocks when it ends.
     */
    fun shipTestList() {
        val list = testList()
        mockkObject(BrowserAllowlist)
        every { BrowserAllowlist.PRIVILEGED_BROWSERS } returns list
    }

    /** The browser of [testList], with the listed certificate, on [origin]. */
    fun listedBrowser(origin: String): CallingAppInfo = caller(BROWSER, LISTED_CERTIFICATE, origin)

    /** The package name of the listed browser, signed by somebody else. */
    fun browserWithAnotherCertificate(origin: String): CallingAppInfo =
        caller(BROWSER, OTHER_CERTIFICATE, origin)

    /** An ordinary app: the framework populated no origin for it. */
    fun appWithoutOrigin(): CallingAppInfo = caller("com.example.app", OTHER_CERTIFICATE, origin = null)

    /** An app that claims [origin] but is not on the list, whatever its [certificate][listedCertificate]. */
    fun unlistedApp(origin: String, listedCertificate: Boolean = false): CallingAppInfo =
        caller(
            "com.example.fakebrowser",
            if (listedCertificate) LISTED_CERTIFICATE else OTHER_CERTIFICATE,
            origin,
        )

    /** The app [packageName] signed by [certificate], as the platform reports it to the library. */
    fun caller(packageName: String, certificate: ByteArray, origin: String?): CallingAppInfo {
        val signers = arrayOf(Signature(certificate))
        val signingInfo = mockk<SigningInfo> {
            every { apkContentsSigners } returns signers
            every { signingCertificateHistory } returns signers
            every { hasMultipleSigners() } returns false
            every { hasPastSigningCertificates() } returns false
            every { publicKeys } returns emptyList()
            every { schemeVersion } returns 3
        }
        return CallingAppInfo(packageName, signingInfo, origin)
    }

    fun sha256Hex(bytes: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02X".format(it) }
}
