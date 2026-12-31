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
import android.content.pm.SigningInfo
import androidx.credentials.provider.CallingAppInfo
import com.automatethethings.xkey.credential.TestCallers
import com.automatethethings.xkey.testing.ReleaseMocks
import java.io.File
import java.util.Base64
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
        val caller = TestCallers.listedBrowser(ORIGIN)

        assertEquals(ORIGIN, caller.getOrigin(TestCallers.testList()))
    }

    @Test
    fun `a listed browser signed by another certificate is refused by the shipped list`() {
        val caller = TestCallers.browserWithAnotherCertificate(ORIGIN)

        assertThrows(IllegalStateException::class.java) {
            caller.getOrigin(BrowserAllowlist.PRIVILEGED_BROWSERS)
        }
    }

    @Test
    fun `an unlisted package with a listed certificate is refused`() {
        val caller = TestCallers.unlistedApp(ORIGIN, listedCertificate = true)

        assertThrows(IllegalStateException::class.java) { caller.getOrigin(TestCallers.testList()) }
    }

    @Test
    fun `a ceremony accepts a listed browser on the relying party's origin`() {
        TestCallers.shipTestList()

        val origin = CallerOrigin.verify(TestCallers.listedBrowser(ORIGIN), "example.com", ::Refused)

        assertEquals(ORIGIN, origin)
    }

    @Test
    fun `a ceremony refuses a listed browser for a relying party its origin does not belong to`() {
        TestCallers.shipTestList()

        val refused = assertThrows(Refused::class.java) {
            CallerOrigin.verify(TestCallers.listedBrowser(ORIGIN), "other.test", ::Refused)
        }

        assertTrue("got ${refused.message}", refused.message.orEmpty().contains("is not valid for the caller's origin"))
    }

    /** The shipped list itself, with the certificate the browser is really signed with. */
    @Test
    fun `Chrome with its own certificate gets its origin from the shipped list`() {
        val certificate = Base64.getDecoder().decode(CHROME_CERTIFICATE)
        val fingerprint = TestCallers.sha256Hex(certificate)
        assertEquals("F0FD6C5B410F25CB25C3B53346C8972FAE30F8EE7411DF910480AD6B2D60DB83", fingerprint)

        val caller = TestCallers.caller("com.android.chrome", certificate, ORIGIN)

        assertEquals(ORIGIN, caller.getOrigin(BrowserAllowlist.PRIVILEGED_BROWSERS))
    }

    /**
     * A test that answers for the library cannot notice that the library
     * refuses the caller, so no test replaces the caller or its answer.
     */
    @Test
    fun `no test replaces the caller or the library's answer about it`() {
        val replacements = listOf(
            Regex("""\b(mockk|spyk)\s*<\s*CallingAppInfo\s*>"""),
            Regex(""":\s*CallingAppInfo\s*=\s*(mockk|spyk)\b"""),
            Regex("""\bmockk(Constructor|Static|Object)\s*\(\s*CallingAppInfo\b"""),
            Regex("""\bevery\s*\{[^}]*\b(getOrigin|isOriginPopulated)\s*\("""),
        )
        val sources = listOf("src/test/kotlin", "src/androidTest/kotlin").flatMap { root ->
            File(root).walkTopDown().filter { it.isFile && it.extension == "kt" }.toList()
        }
        val replacing = sources
            .filter { file -> file.readText().let { text -> replacements.any { it.containsMatchIn(text) } } }
            .map { it.invariantSeparatorsPath }
            .sorted()

        assertTrue("found no test sources", sources.isNotEmpty())
        assertTrue(
            "these tests answer for the library's caller check; take a caller from TestCallers:\n" +
                replacing.joinToString("\n"),
            replacing.isEmpty()
        )
    }

    // --- Helpers ---

    private class Refused(message: String, cause: Throwable?) : Exception(message, cause)

    private companion object {
        const val ORIGIN = "https://login.example.com"

        /**
         * The public certificate Google signs Chrome with (DER, Base64).
         * Google publishes it in its own Maven repository, inside
         * com.google.android.gms:play-services-basement:18.5.0 (class
         * com.google.android.gms.common.zzh):
         * https://dl.google.com/dl/android/maven2/com/google/android/gms/play-services-basement/18.5.0/play-services-basement-18.5.0.aar
         */
        const val CHROME_CERTIFICATE =
            "MIIEQzCCAyugAwIBAgIJAMLgh0ZkSjCNMA0GCSqGSIb3DQEBBAUAMHQxCzAJBgNVBAYTAlVTMRMwEQYDVQQIEwpDYWxpZm9ybmlhMRYw" +
                "FAYDVQQHEw1Nb3VudGFpbiBWaWV3MRQwEgYDVQQKEwtHb29nbGUgSW5jLjEQMA4GA1UECxMHQW5kcm9pZDEQMA4GA1UEAxMHQW5kcm9p" +
                "ZDAeFw0wODA4MjEyMzEzMzRaFw0zNjAxMDcyMzEzMzRaMHQxCzAJBgNVBAYTAlVTMRMwEQYDVQQIEwpDYWxpZm9ybmlhMRYwFAYDVQQH" +
                "Ew1Nb3VudGFpbiBWaWV3MRQwEgYDVQQKEwtHb29nbGUgSW5jLjEQMA4GA1UECxMHQW5kcm9pZDEQMA4GA1UEAxMHQW5kcm9pZDCCASAw" +
                "DQYJKoZIhvcNAQEBBQADggENADCCAQgCggEBAKtWLgDYO6IIrgqWbxJOKdoR8qtW0I9Y4sypEwPpt1TTcvZApxsdyxMJZ2JORland2qS" +
                "GT2y5b+3JKkedxiLDmpHpDsz2WCbdxgxRczfey5YZnTJ4VZbH0xqWVW/8lGmPav5xVwnIiJS6HXk+BVKZF+JcWjAsb/GEuq/eFdpuzSq" +
                "eYTcfi6idkyugwfYwXFU1+5fZKUaRKYCwkkFQVfcAs1fXA5V+++FGfvjJ/CxURaSxaBvGdGDhfXE28LWuT9ozCl5xw4Yq5OGazvV24mZ" +
                "VSoOO0yZ31j7kYvtwYK6NeADwbSxDdJEqO4k//0zOHKrUiGYXtqw/A0LFFtqoZKFjnkCAQOjgdkwgdYwHQYDVR0OBBYEFMd9jMIhF1Yl" +
                "mn/Tgt9r45jk14alMIGmBgNVHSMEgZ4wgZuAFMd9jMIhF1Ylmn/Tgt9r45jk14aloXikdjB0MQswCQYDVQQGEwJVUzETMBEGA1UECBMK" +
                "Q2FsaWZvcm5pYTEWMBQGA1UEBxMNTW91bnRhaW4gVmlldzEUMBIGA1UEChMLR29vZ2xlIEluYy4xEDAOBgNVBAsTB0FuZHJvaWQxEDAO" +
                "BgNVBAMTB0FuZHJvaWSCCQDC4IdGZEowjTAMBgNVHRMEBTADAQH/MA0GCSqGSIb3DQEBBAUAA4IBAQBt0lLO74UwLDYKqs6Tm8/yzKkE" +
                "u116FmH4rkaymUIE0P9KaMftGlMexFlaYjzmB2OxZyl6euNXEsQH8gjwyxCUKRJNexBiGcCEyj6z+a1fuHHvkiaai+KL8W1EyNmgjmyy" +
                "8AW7P+LLlkR+ho5zEHatRbM/YAnqGcFh5iZBqpknHf1SKMXFh4dd239FJ1jWYfbMDMy3NS5CTMQ2XFI1MvcyUTdZPErjQfTbQe3aDQsQ" +
                "cafEQPD+nqActifKZ0Np0IS9L9kR/wbNvyz6ENwPiTrjV2KRkEjH78ZMcUQXg0L3BYHJ3lc69Vs5Ddf9uUGGMYldX3WfMBEmh/9iFBDA" +
                "aTCK"
    }
}
