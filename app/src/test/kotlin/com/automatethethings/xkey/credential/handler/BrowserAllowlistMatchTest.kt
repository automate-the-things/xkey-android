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
        val sources = listOf("src/test/kotlin", "src/androidTest/kotlin", "src/sharedTest/kotlin").flatMap { root ->
            File(root).walkTopDown().filter { it.isFile && it.extension == "kt" }.toList()
        }.associate { it.invariantSeparatorsPath to it.readText() }
        val guard = CallerReplacementGuard(sources.values)
        val replacing = sources.filterValues(guard::refuses).keys.sorted()

        assertTrue("found no test sources", sources.isNotEmpty())
        assertTrue(
            "these tests answer for the library's caller check; take a caller from TestCallers:\n" +
                replacing.joinToString("\n"),
            replacing.isEmpty()
        )
    }

    /**
     * What the guard above finds. It reads this file too, so a `~` breaks the
     * forbidden lines here and is taken out before the check.
     */
    @Test
    fun `the source guard finds every form of a replaced caller and no other mock`() {
        val fixture = "object Callers { fun listed(origin: String = name()): CallingAppInfo { TODO() } }"
        val guard = CallerReplacementGuard(listOf(fixture))
        val forbidden = listOf(
            "val caller = moc~kk<CallingAppInfo>(relaxed = true)",
            "val caller = sp~yk<CallingAppInfo>(real)",
            "val caller: CallingAppInfo = moc~kk()",
            "val caller: CallingAppInfo = sp~yk(real)",
            "moc~kkConstructor(CallingAppInfo::class)",
            "moc~kkStatic(CallingAppInfo::class)",
            "eve~ry { caller.getOrigin(any()) } returns ORIGIN",
            "eve~ry { caller.isOriginPopulated() } returns true",
            "val caller = moc~kkClass(CallingAppInfo::class)",
            "val caller = moc~kkClass(type = CallingAppInfo::class, relaxed = true)",
            "val caller = moc~kkClass(\n    androidx.credentials.provider.CallingAppInfo::class\n)",
            "val caller = sp~yk(CallingAppInfo(name, signingInfo, ORIGIN))",
            "val caller = sp~yk(objToCopy = CallingAppInfo(name, signingInfo))",
            "val caller = sp~yk(Callers.listed(ORIGIN))",
            "val real = CallingAppInfo(name, signingInfo)\nval caller = sp~yk(real)",
            "val real = Callers.listed(ORIGIN)\nval caller = sp~yk(real, recordPrivateCalls = true)",
            "fun spied(real: CallingAppInfo) = sp~yk(real)",
            "private fun real(): CallingAppInfo = make()\nval caller = sp~yk(real())",
            "val caller = sp~yk(request.callingAppInfo)",
            "val real = Callers.listed(ORIGIN)\nmoc~kkObject(real)",
            "val real = request.callingAppInfo\nval caller = sp~yk(real)",
            "val real = request?.callingAppInfo\nval caller = sp~yk(real!!)",
            "val real = request.callingAppInfo!!\nval caller = sp~yk(real)",
            "val real = request.callingAppInfo\nmoc~kkObject(real)",
            "val first = request.callingAppInfo\nval second = first\nval caller = sp~yk(second)",
            "val first = Callers.listed(ORIGIN)\nvar second = first\nval caller = sp~yk(objToCopy = second)",
        )
        val allowed = listOf(
            "val caller = CallingAppInfo(name, signingInfo, ORIGIN)",
            "val caller = Callers.listed(ORIGIN)\nval origin = caller.getOrigin(list)",
            "val signingInfo = moc~kk<SigningInfo>()",
            "val signingInfo = moc~kkClass(SigningInfo::class)",
            "eve~ry { signingInfo.apkContentsSigners } returns arrayOf(signature)",
            "val caller = Callers.listed(ORIGIN)\nval handler = sp~yk(CreateCredentialHandler(context))",
            "val caller = Callers.listed(ORIGIN)\nval signingInfo = sp~yk(caller.signingInfo)",
            "val caller = Callers.listed(ORIGIN)\nval info = caller.signingInfo\nval spied = sp~yk(info)",
            "val info = request?.callingAppInfo?.signingInfo\nval spied = sp~yk(info)",
            "val real = request.callingAppInfo\nval name = real.packageName\nval spied = sp~yk(name)",
            "moc~kkObject(BrowserAllowlist)",
        )

        val found = (forbidden + allowed).filter { guard.refuses(it.replace("~", "")) }

        assertEquals(forbidden.joinToString("\n---\n"), found.joinToString("\n---\n"))
    }

    // --- Helpers ---

    private class Refused(message: String, cause: Throwable?) : Exception(message, cause)

    /**
     * Finds a mock or spy of the library's caller in test source text. It
     * reads text, not types: a spied value counts as a caller when it is
     * built on the spot, comes from a function that one of [sources] declares
     * to return a caller, or has a name that the same text gives to a caller.
     * A local assigned from such a value is one too, however many locals the
     * caller passes through; a local that holds a caller's property is not.
     */
    private class CallerReplacementGuard(sources: Collection<String>) {
        private val type = """(?:\w+\.)*CallingAppInfo\b"""

        /** A call that gives a caller: the constructor, or a function declared to return one. */
        private val call: String

        private val replacements = listOf(
            Regex("""\b(mockk|spyk)\s*<\s*$type\s*>"""),
            Regex(""":\s*$type\s*=\s*(mockk|spyk)\b"""),
            Regex("""\bmockk(Constructor|Static|Object)\s*\(\s*$type"""),
            Regex("""\bmockkClass\s*\(\s*(type\s*=\s*)?$type"""),
            Regex("""\bevery\s*\{[^}]*\b(getOrigin|isOriginPopulated)\s*\("""),
        )

        init {
            val declared = Regex("""\bfun\s+(\w+)\s*\((?:(?!\bfun\b)[^{}])*?\)\s*:\s*$type""")
            val functions = sources.flatMap { text -> declared.findAll(text).map { it.groupValues[1] } }.toSet()
            call = callOf(functions)
        }

        private fun callOf(functions: Set<String>) =
            """(?:\w+\.)*(?:${(functions + "CallingAppInfo").joinToString("|")})\s*\("""

        fun refuses(text: String): Boolean = replacements.any { it.containsMatchIn(text) } || spiesACaller(text)

        private fun spiesACaller(text: String): Boolean {
            val spy = """\b(?:spyk|mockkObject)\s*\(\s*(?:objToCopy\s*=\s*)?"""
            if (!Regex(spy).containsMatchIn(text)) return false
            val typed = Regex("""\b(\w+)\s*(?:\(\s*\))?\s*:\s*$type""").findAll(text)
            val assigned = Regex("""\b(?:val|var)\s+(\w+)\s*=\s*$call""").findAll(text)
            val given = (typed + assigned).map { it.groupValues[1] }.toSet() + "callingAppInfo"
            return Regex("""$spy(?:$call|${valueOf(withLocals(text, given))})""").containsMatchIn(text)
        }

        /** One of [names] itself, by any path to it, and not a property read from it. */
        private fun valueOf(names: Set<String>) =
            """(?:\w+[?!]*\.)*(?:${names.joinToString("|")})\b(?!\s*[?!]*\.)"""

        /** [names] and every local that [text] assigns from one of them, also through other locals. */
        private tailrec fun withLocals(text: String, names: Set<String>): Set<String> {
            val locals = Regex("""\b(?:val|var)\s+(\w+)\s*=\s*${valueOf(names)}""").findAll(text)
            val all = names + locals.map { it.groupValues[1] }
            return if (all == names) names else withLocals(text, all)
        }
    }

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
