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

package com.automatethethings.xkey.credential.handler

import android.app.Application
import android.content.pm.SigningInfo
import androidx.credentials.provider.CallingAppInfo
import com.automatethethings.xkey.credential.TestCallers
import com.automatethethings.xkey.testing.GateScopeScanner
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

    @Test
    fun `the source guard follows a name only where it stands for the caller`() {
        val fixture = "object Callers { fun listed(origin: String = name()): CallingAppInfo { TODO() } }"
        val guard = CallerReplacementGuard(listOf(fixture))
        val forbidden = listOf(
            // The block of the local, and a block inside it.
            "fun a() { val info = request.callingAppInfo\n sp~yk(info) }",
            "fun a() { val info = Callers.listed(ORIGIN)\n if (late) { run { sp~yk(info) } } }",
            "fun a() { val first = Callers.listed(ORIGIN)\n run { val info = first\n sp~yk(info) } }",
            // Brackets that are no code.
            "fun a() { val info = request.callingAppInfo\n log(\"}\") // }\n log('}') /* } */\n sp~yk(info) }",
            "fun `the caller's } name`() { val info = request.callingAppInfo\n sp~yk(info) }",
            // The inner declaration is the caller, or has ended, or does not count yet.
            "val info = SigningInfo()\nfun a() { val info = request.callingAppInfo\n sp~yk(info) }",
            "fun a() { val info = Callers.listed(ORIGIN)\n run { val info = SigningInfo() }\n sp~yk(info) }",
            "fun a(info: CallingAppInfo) { val info = sp~yk(info) }",
            "fun a(info: CallingAppInfo) { val info = if (late)\n sp~yk(info)\n else null }",
            "val info = Callers.listed(ORIGIN)\nfun a(info: SigningInfo) = info\nfun b() = sp~yk(info)",
            // Parameters and functions.
            "fun a(info: CallingAppInfo): Int {\n return b { sp~yk(info) }\n}",
            "fun a(info: CallingAppInfo) =\n    sp~yk(info)",
            "fun a() { b { info: CallingAppInfo -> sp~yk(info) } }",
            "fun a() { when (val info = request.callingAppInfo) { else -> sp~yk(info) } }",
            // A return type or a header over several lines.
            "fun a(info: CallingAppInfo): Pair<\n    CallingAppInfo,\n    Int\n> {\n return sp~yk(info) to 1\n}",
            "fun a(info: CallingAppInfo): Pair<CallingAppInfo,\n    Int> =\n    sp~yk(info) to 1",
            "fun a(info: CallingAppInfo):\n    Map<String, List<Int?>>? { sp~yk(info) }",
            "fun a(info: CallingAppInfo): suspend (\n    Int\n) -> Map<*,\n    (Int) -> Unit> = { sp~yk(info) }",
            "fun <T> a(info: CallingAppInfo): List<T>\n    where T : Any,\n          T : Comparable<T> { sp~yk(info) }",
            "fun <T> a(info: CallingAppInfo)\n    where T : Any = sp~yk(info)",
            "val info = SigningInfo()\nclass A(info: CallingAppInfo) :\n    B(info),\n    C by c { val spied = sp~yk(info) }",
            // The value of an inner name still uses the outer one.
            "fun a(info: CallingAppInfo) { when (val info = sp~yk(info)) { else -> use(info) } }",
            "fun a(info: CallingAppInfo) { when (val info: Any = make(1)\n + sp~yk(info)) { else -> use(info) } }",
            "fun a(info: CallingAppInfo) { val info: Pair<Any,\n    Int> = sp~yk(info) to 1 }",
            "fun a(info: CallingAppInfo) { val info: () -> Any = { sp~yk(info) } }",
            "fun a(info: CallingAppInfo) { val info by lazy { sp~yk(info) } }",
            "fun a(info: CallingAppInfo) { val info = mapOf<Int, Any>(1 to sp~yk(info)) }",
            "fun a(info: CallingAppInfo) = mapOf<Int, Any>(1 to sp~yk(info))",
            // An inner caller of a loop, a lambda or a declaration of several names hides an outer name.
            "fun a() { val info = SigningInfo()\n for (info: CallingAppInfo in all)\n  sp~yk(info) }",
            "fun a() { val info = SigningInfo()\n for (info: CallingAppInfo in all) { sp~yk(info) } }",
            "fun a() { val info = SigningInfo()\n b { info: CallingAppInfo, n: Int -> sp~yk(info) } }",
            "fun a() { val info = SigningInfo()\n b { info: CallingAppInfo -> spied = sp~yk(info) } }",
            "fun a() { val info = SigningInfo()\n b { (info: CallingAppInfo, n: Int) -> sp~yk(info) } }",
            "fun a() { val info = SigningInfo()\n b { n, (info: CallingAppInfo, m), o -> sp~yk(info) } }",
            "val info = SigningInfo()\nfun a() { val (info: CallingAppInfo, n: Int) = b()\n sp~yk(info) }",
            "val info = SigningInfo()\nclass A { var b = 1\n set(info: CallingAppInfo) { sp~yk(info) } }",
            "class A { fun a() { val real = 1\n sp~yk(real()) }\n fun real(): CallingAppInfo = make() }",
            // Members, which count outside their block too.
            "class A { fun a() { sp~yk(real) }\n val real = Callers.listed(ORIGIN) }",
            "class A { val real = Callers.listed(ORIGIN)\n fun a() { val real = 1\n sp~yk(this.real) } }",
            "open class A { val real = Callers.listed(ORIGIN) }\nclass B : A() { fun b() = sp~yk(real) }",
            "class A(val real: CallingAppInfo)\nfun b(a: A) = sp~yk(a.real)",
        )
        val allowed = listOf(
            "fun a() { val info = request.callingAppInfo }\nfun b() { val info = SigningInfo()\n sp~yk(info) }",
            "fun a() { log(\"{\") /* { */\n val info = request.callingAppInfo }\n" +
                "fun b() { val info = SigningInfo()\n sp~yk(info) }",
            "fun `a caller's { name`() { val info = request.callingAppInfo }\n" +
                "fun b() { val info = SigningInfo()\n sp~yk(info) }",
            "fun a() { val info = request.callingAppInfo }\nfun b() = sp~yk(info)",
            "fun a() { val info = Callers.listed(ORIGIN)\n run { val info = SigningInfo()\n sp~yk(info) } }",
            "val info = Callers.listed(ORIGIN)\nfun a() { val info: SigningInfo = make()\n    .first()\n sp~yk(info) }",
            "val info = Callers.listed(ORIGIN)\nfun a(info: SigningInfo) = sp~yk(info)",
            "fun a(info: CallingAppInfo) { use(info) }\nfun b(info: SigningInfo) { sp~yk(info) }",
            "class A { val info = Callers.listed(ORIGIN) }\n" +
                "class B { val info = SigningInfo()\n fun b() { sp~yk(info) } }",
            "fun a() { val info = request.callingAppInfo\n run { val info = SigningInfo()\n" +
                " val second = info\n sp~yk(second) } }",
            // In the branches the subject's name is the inner one.
            "fun a(info: CallingAppInfo) { when (val info = info.signingInfo) { else -> sp~yk(info) } }",
            "fun a() { val info = SigningInfo()\n b { (info: CallingAppInfo, n: Int) -> use(info) }\n sp~yk(info) }",
            "fun a() { b { (info: CallingAppInfo, n: Int) -> val info = SigningInfo()\n sp~yk(info) } }",
            // A function without a body ends at its own declaration.
            "val info = SigningInfo()\ninterface A { fun a(info: CallingAppInfo): Pair<CallingAppInfo,\n    Int>\n" +
                " fun b() { sp~yk(info) } }",
            "val info = SigningInfo()\nabstract class A { abstract fun a(info: CallingAppInfo)\n fun b() = sp~yk(info) }",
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
     * to return a caller, or has a name that stands for a caller at that
     * place ([CallerNames]). A local assigned from such a value is one too,
     * however many locals the caller passes through; a local that holds a
     * caller's property is not.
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
            if (Regex("$spy$call").containsMatchIn(text)) return true
            val typed = Regex("""\b(\w+)\s*(?:\(\s*\))?\s*:\s*$type""").findAll(text)
            val assigned = Regex("""\b(?:val|var)\s+(\w+)\s*=\s*$call""").findAll(text)
            val names = CallerNames(text, (typed + assigned).map { it.groups[1]!! }.toList())
            return Regex("$spy$VALUE").findAll(text).any { names.isCaller(it.groups["path"]!!, it.groups["name"]!!) }
        }
    }

    /**
     * Which names stand for a caller at which place of [text]. [given] are the
     * declarations known to hold one; a local assigned from such a name holds
     * one too. A local counts from its declaration to the end of its block, a
     * parameter in its function, and the innermost declaration of a name hides
     * the others. A member of a class also counts outside the class, where a
     * path or a subclass can reach it.
     */
    private class CallerNames(private val text: String, given: List<MatchGroup>) {
        private val blocks = Blocks(text)
        private val callers = given.associate { it.range.first to blocks.declaration(it) }.toMutableMap()
        private val declared = blocks.declarations().groupBy { it.name }

        init {
            val links = Regex("""\b(?:val|var)\s+(?<local>\w+)\s*=\s*$VALUE""").findAll(text).toList()
            do {
                val found = links.map { it.groups["local"]!! to it }
                    .filter { (local, link) ->
                        local.range.first !in callers && isCaller(link.groups["path"]!!, link.groups["name"]!!)
                    }
                found.forEach { (local, _) -> callers[local.range.first] = blocks.declaration(local) }
            } while (found.isNotEmpty())
        }

        fun isCaller(path: MatchGroup, use: MatchGroup): Boolean {
            if (use.value == "callingAppInfo") return true
            val at = use.range.first
            val known = callers.values.filter { it.name == use.value }
            val isCall = Regex("""\s*\(""").matchesAt(text, use.range.last + 1)
            // A path names a member and a call names a function; no local hides either.
            if (path.value.isEmpty() && !isCall) {
                val innermost = (known + declared[use.value].orEmpty()).filter { at in it.scope }.maxOfOrNull { it.level }
                if (innermost != null) return known.any { at in it.scope && it.level == innermost }
            }
            return known.any { it.isMember || at in it.scope }
        }
    }

    /** A declared [name] with the places where it counts; of two that count, the one with the higher [level] is the inner one. */
    private class Declaration(val name: String, val level: Int, val scope: IntRange, val isMember: Boolean)

    /** The declarations of a source [text] and the blocks they stand in. */
    private class Blocks(text: String) {
        /** The text without comments and strings; a test's name in backticks can hold quotes and brackets too. */
        private val code = GateScopeScanner.codeOf(
            text.replace(Regex("""\bfun\s+`[^`\n]+`""")) { it.value.replace(Regex("""[^\w\s]"""), "_") }
        )

        /** For each place the bracket that is open there, or -1. */
        private val openings = IntArray(code.length + 1)
        private val closings = mutableMapOf<Int, Int>()

        init {
            val open = ArrayDeque<Int>()
            for (index in openings.indices) {
                openings[index] = open.lastOrNull() ?: -1
                when (code.getOrNull(index)) {
                    '(', '[', '{' -> open.addLast(index)
                    ')', ']', '}' -> open.removeLastOrNull()?.let { closings[it] = index }
                }
            }
        }

        /** Every `val` and `var`, and every parameter of a function. */
        fun declarations(): List<Declaration> {
            val variables = Regex("""\b(?:val|var)\s+(\w+)\b""").findAll(code).map { it.groups[1]!! }
            val parameters = Regex("""\b(\w+)\s*:(?!:)""").findAll(code).map { it.groups[1]!! }
                .filter { isIn('(', it) && FUNCTION.containsMatchIn(heading(openings[it.range.first])) }
            return (variables + parameters).distinctBy { it.range.first }.map(::declaration).toList()
        }

        fun declaration(name: MatchGroup): Declaration {
            val open = openings[name.range.first]
            val from = name.range.last + 1
            val heading = heading(open)
            if (isIn('(', name)) return inBrackets(name.value, open, from, heading)
            val isLocal = isIn('{', name) && !TYPE.containsMatchIn(heading)
            val scope = (if (isLocal) initializerEnd(from) else open + 1) until closing(open)
            return Declaration(name.value, open, scope, !isLocal)
        }

        /** The declaration of a name that ends before [from] in the round brackets at [open], which stand after [heading]. */
        private fun inBrackets(name: String, open: Int, from: Int, heading: String): Declaration {
            val close = closing(open)
            val block = openings[open]
            return when {
                // The subject's own value still uses the outer name.
                WHEN.containsMatchIn(heading) -> Declaration(name, open, close until bodyEnd(close), false)
                FUNCTION.containsMatchIn(heading) -> Declaration(name, open, from until bodyEnd(close), false)
                // The body of a loop can be one statement without brackets.
                LOOP.containsMatchIn(heading) ->
                    Declaration(name, open, from until (bodyEnd(close).takeIf { it > close } ?: expressionEnd(after(close))), false)
                // `val (name: Type, other) = value` counts in its block, like a local.
                SEVERAL.containsMatchIn(heading) ->
                    Declaration(name, block, initializerEnd(after(close)) until closing(block), false)
                // `{ (name: Type, other) -> ... }` counts in the lambda; its level is just outside the lambda's own locals.
                isParameterOfLambda(open, heading) -> Declaration(name, block - 1, from until closing(block), false)
                else -> Declaration(name, open, from until bodyEnd(close), true)
            }
        }

        private fun isParameterOfLambda(open: Int, heading: String): Boolean =
            code.getOrNull(openings[open]) == '{' && (heading.isBlank() || heading.trimEnd().endsWith(',')) &&
                LAMBDA.matchesAt(code, after(closing(open)))

        private fun isIn(bracket: Char, name: MatchGroup) = code.getOrNull(openings[name.range.first]) == bracket

        private fun closing(open: Int): Int = closings[open] ?: code.length

        /** What stands before the bracket at [open], back to the bracket or `;` before it, without what is in brackets. */
        private fun heading(open: Int): String = buildString {
            var index = open - 1
            while (index >= 0 && code[index] !in "({[};") {
                if (code[index] in ")]") index = openings[index] else append(code[index])
                index--
            }
        }.reversed()

        /** The end of the block or the expression that follows the parameters closed at [close]. */
        private fun bodyEnd(close: Int): Int {
            val start = endOf(BODY, headerEnd(after(close)))?.minus(1) ?: return close
            return if (code[start] == '{') closing(start) else expressionEnd(start + 1)
        }

        /**
         * The end of what stands between the parameters that end before [from]
         * and the body: the return type or the supertypes, and a `where`
         * clause. Without them it is [from].
         */
        private fun headerEnd(from: Int): Int {
            var end = from
            var next = endOf(HEADER, from)
            while (next != null) {
                end = typeEnd(next) ?: return end
                end = endOf(DELEGATE, end) ?: end
                end = endOf(CALL, end)?.let { after(closing(it - 1)) } ?: end
                next = endOf(HEADER_GOES_ON, end)
            }
            return end
        }

        /** The end of the type that starts at [from], over line ends too, or null if no type stands there. */
        private fun typeEnd(from: Int): Int? {
            var next: Int? = from
            var end = from
            while (next != null) {
                val start = endOf(TYPE_PREFIX, next) ?: next
                val inBrackets = code.getOrNull(start) == '('
                end = if (inBrackets) {
                    after(closing(start))
                } else {
                    val name = endOf(TYPE_NAME, start) ?: return null
                    typeArgumentsEnd(name) ?: name
                }
                if (code.getOrNull(end) == '?') end++
                // An arrow after a name without brackets belongs to a lambda, not to the type.
                next = endOf(TYPE_GOES_ON, end) ?: if (inBrackets) endOf(ARROW, end) else null
            }
            return end
        }

        /** The end of the type arguments that start at [from], or null if none stand there. */
        private fun typeArgumentsEnd(from: Int): Int? {
            var index = endOf(ARGUMENTS, from) ?: return null
            while (true) {
                endOf(ARGUMENTS_END, index)?.let { return it }
                index = endOf(ANY_TYPE, index) ?: typeEnd(index) ?: return null
                index = endOf(COMMA, index) ?: return endOf(ARGUMENTS_END, index)
            }
        }

        /** The place after what [pattern] matches at [from], or null if it does not match there. */
        private fun endOf(pattern: Regex, from: Int): Int? = pattern.matchAt(code, from)?.let { it.range.last + 1 }

        private fun after(index: Int): Int = minOf(index + 1, code.length)

        /** The end of the value given to the local whose name ends before [from]; in it the name is still an outer one. */
        private fun initializerEnd(from: Int): Int {
            val typed = endOf(COLON, from)?.let(::typeEnd) ?: from
            return endOf(VALUE_FOLLOWS, typed)?.let(::expressionEnd) ?: from
        }

        private fun expressionEnd(from: Int): Int {
            val seen = StringBuilder()
            var index = from
            while (index < code.length) {
                when (val char = code[index]) {
                    ')', ']', '}', ',', ';' -> return index
                    '(', '[', '{' -> {
                        // The value of an `if` can stand on the line after its condition.
                        seen.append(if (Regex("""\bif\s*$""").containsMatchIn(seen)) '=' else '#')
                        index = closing(index)
                    }
                    '<' -> {
                        // A comma between type arguments does not end the value.
                        val end = typeArgumentsEnd(index)
                        seen.append(if (end == null) char else '#')
                        if (end != null) index = end - 1
                    }
                    '\n' -> {
                        val goesOn = seen.isBlank() || UNFINISHED.containsMatchIn(seen) || CONTINUED.matchesAt(code, index)
                        if (!goesOn) return index
                        seen.append(char)
                    }
                    else -> seen.append(char)
                }
                index++
            }
            return code.length
        }

        private companion object {
            val TYPE = Regex("""(?<!:)\b(?:class|interface|object)\b(?:(?!\b(?:fun|val|var|init|get|set)\b)[\s\S])*$""")
            val FUNCTION = Regex("""\bfun\b[^=]*$""")
            val WHEN = Regex("""\bwhen\s*$""")
            val LOOP = Regex("""\bfor\s*$""")
            val SEVERAL = Regex("""\b(?:val|var)\s*$""")
            val LAMBDA = Regex("""\s*(?:,[^{}()=;]*)?->""")
            val UNFINISHED = Regex("""(?:[=+\-*/%&|.:<]|\b(?:else|in|is|as|to|return|throw))\s*$""")
            val CONTINUED = Regex("""\s*(?:\?\.|\.|\?:|&&|\|\||else\b)""")

            // What stands between parameters and a body, and in a type.
            val BODY = Regex("""\s*[{=]""")
            val HEADER = Regex("""\s*(?::|where\s+\w+\s*:)""")
            val HEADER_GOES_ON = Regex("""\s*(?:,|where\b)(?:\s*\w+\s*:)?""")
            val DELEGATE = Regex("""\s*\bby\s+(?:\w+\s*\.\s*)*\w+""")
            val CALL = Regex("""\s*\(""")
            val TYPE_PREFIX = Regex("""\s*(?:@[\w.]+(?:\([^()]*\))?\s+|(?:suspend|in|out)\b\s*)*""")
            val TYPE_NAME = Regex("""\w+|`[^`\n]+`""")
            val TYPE_GOES_ON = Regex("""\s*(?:\.|&(?!&))""")
            val ARROW = Regex("""\s*->""")
            val ARGUMENTS = Regex("""\s*<""")
            val ARGUMENTS_END = Regex("""\s*>""")
            val ANY_TYPE = Regex("""\s*\*""")
            val COMMA = Regex("""\s*,""")
            val COLON = Regex("""\s*:""")
            val VALUE_FOLLOWS = Regex("""\s*(?:=(?!=)|\bby\b)""")
        }
    }

    private companion object {
        const val ORIGIN = "https://login.example.com"

        /** A name by any path to it, and not a property read from it. */
        const val VALUE = """(?<path>(?:\w+[?!]*\.)*)(?<name>\w+)\b(?!\s*[?!]*\.)"""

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
