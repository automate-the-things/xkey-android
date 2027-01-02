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

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * Every Snackbar of the app is shown by a [HeldMessages], and every
 * [HeldMessages] is a field of a class. The library's SnackbarManager holds a
 * waiting Snackbar only by a weak reference, so one shown another way can be
 * lost; one kept in a static field would keep its screen in memory.
 *
 * A `Snackbar.make(...)` is accepted in three forms and refused in any other:
 * inside the `show(...)` of a holder, followed by `.also { holder.show(it) }`,
 * or assigned to a name that a holder shows in the same block. No name of a
 * Snackbar is followed by a `show()` of its own.
 */
class HeldMessagesChokePointTest {

    private val root = listOf(File("src/main/kotlin"), File("app/src/main/kotlin")).first { it.isDirectory }
    private val sources = root.walkTopDown().filter { it.isFile && it.extension == "kt" }.toList()

    @Test
    fun `every Snackbar of the app is shown by the holder of its screen`() {
        // The holder shows the Snackbar it was given.
        val offenders = sources.filter { it.name != "HeldMessages.kt" }
            .flatMap { MessageSource(it.name, it.readText()).offenders() }
        assertEquals(emptyList<String>(), offenders)
        assertTrue("the sources show messages", sources.count { "HeldMessages()" in it.readText() } > 15)
    }

    @Test
    fun `the forms the screens use are accepted`() {
        for (body in listOf(
            """messages.show(Snackbar.make(root, "a", 0))""",
            """messages.show(
                Snackbar.make(root, "a (b", 0).setTextColor(1).setAction("x") { dialog.show() }
            )""",
            """messages.show(when { failed -> Snackbar.make(root, "a", 0); else -> Snackbar.make(root, "b", 0) })""",
            """if (failed) messages.show(if (late) { Snackbar.make(root, "a", 0) } else Snackbar.make(root, "b", 0))""",
            """val notice = Snackbar.make(root, "a", 0)
               notice.setAction("x") { retry() }
               messages.show(notice)
               notice.dismiss()""",
            """shown = Snackbar.make(root, "a", 0)
                .setAction("x") { retry() }
                .also { messages.show(it) }""",
            """shown = com.google.android.material.snackbar.Snackbar.make(root, "a", 0).also { bar -> messages.show(bar) }""",
            """Toast.makeText(this, "a", 0).show(); AlertDialog.Builder(this).show()""",
            """// Snackbar.make(root, "a", 0).show()
               /* Snackbar.make(root, "a", 0).show() */
               log("Snackbar.make(root, 0).show() ${'$'}{name("b")}")"""
        )) {
            assertEquals(body, emptyList<String>(), screen(body))
        }
    }

    @Test
    fun `a Snackbar shown another way is named with its file and line`() {
        for (body in listOf(
            // Directly.
            """Snackbar.make(root, "a", 0).show()""",
            """com.google.android.material.snackbar.Snackbar.make(root, "a", 0).show()""",
            // After another call.
            """Snackbar.make(root, "a (b", 0).setAction("x") { retry() }.show()""",
            """Snackbar.make(root, "a", 0)
                .setTextColor(1)
                .show()""",
            """Snackbar.make(root, "a", 0).apply { show() }""",
            """Snackbar.make(root, "a", 0).also { it.show() }""",
            """messages.show(Snackbar.make(root, "a", 0).apply { show() })""",
            // Out of the holder's sight.
            """messages.show(Snackbar.make(root, "a", 0)); Snackbar.make(root, "b", 0).show()""",
            """log("${'$'}{name("x")}"); Snackbar.make(root, "a", 0).show()""",
            """showLater(Snackbar.make(root, "a", 0))""",
            """dialogs.show(Snackbar.make(root, "a", 0))""",
            """val make = Snackbar::make""",
            // Through a variable.
            """val bar = Snackbar.make(root, "a", 0); bar.show()""",
            """bar = Snackbar.make(root, "a", 0).setAction("x") { retry() }; bar?.show()""",
            """val bar: Snackbar = Snackbar.make(root, "a", 0); bar.setTextColor(1).show()""",
            """val bar = Snackbar.make(root, "a", 0); messages.show(bar); bar.show()""",
            """val bar = Snackbar.make(root, "a", 0); showLater(bar)""",
            """if (failed) { val bar = Snackbar.make(root, "a", 0) } else { messages.show(bar) }""",
            """fun again(bar: Snackbar) = bar.show()""",
            """messages.held?.show()""",
            // With a space or a line end before the parentheses.
            """val bar = Snackbar.make(root, "a", 0); if (keep) messages.show(bar) else bar.show ()""",
            """val bar = Snackbar.make(root, "a", 0); if (keep) messages.show(bar) else bar.show
                ()""",
            """val bar = Snackbar.make(root, "a", 0); messages.show(bar); bar.setTextColor (1).show ()""",
            """messages.show(Snackbar.make (root, "a", 0).apply { show () })""",
            """messages.show(Snackbar.make(root, "a", 0).setTextColor
                (1).show ())"""
        )) {
            val found = screen(body)
            assertTrue("refused: $body", found.isNotEmpty())
            assertTrue("$found", found.all { it.startsWith("Sample.kt:4:") })
        }
        assertEquals(
            "the line of the show() is named",
            listOf("Sample.kt:6: bar.show()"),
            screen("val bar = Snackbar.make(root, 0, 0)\nmessages.show(bar)\nbar.show()")
        )
    }

    @Test
    fun `another name for the Snackbar class is refused`() {
        for (import in listOf("Snackbar as Bar", "Snackbar.make")) {
            val sample = "package a\nimport com.google.android.material.snackbar.$import\n"
            assertEquals(1, MessageSource("Sample.kt", sample).offenders().count { it.startsWith("Sample.kt:2:") })
        }
    }

    @Test
    fun `a holder that is not a field of a class is refused`() {
        val inClass = "class A : B() {\n    private val messages = HeldMessages()\n}"
        assertEquals(emptyList<String>(), MessageSource("Sample.kt", inClass).offenders())
        for (sample in listOf(
            "package a\nprivate val messages = HeldMessages()",
            "class A { companion object {\n private val messages = HeldMessages()\n} }",
            "object A {\n val messages: HeldMessages = HeldMessages()\n}",
            "class A { companion object {\n var messages: HeldMessages? = null\n} }",
            "class A { fun show() {\n val messages = HeldMessages()\n} }",
            "class A; fun show() {\n val messages = HeldMessages()\n}",
            "class A { fun show() {\n HeldMessages().show(bar)\n} }"
        )) {
            val found = MessageSource("Sample.kt", sample).offenders()
            assertTrue("refused: $sample: $found", found.isNotEmpty() && found.all { it.startsWith("Sample.kt:2:") })
        }
    }

    /** What is refused in a screen with a holder that runs [body], which starts on line 4. */
    private fun screen(body: String): List<String> = MessageSource(
        "Sample.kt",
        "class Sample : Activity() {\n    private val messages = HeldMessages()\n    fun run() {\n$body\n    }\n}"
    ).offenders()

    /** One source file, read without its comments and the texts of its strings. */
    private class MessageSource(private val file: String, private val text: String) {

        private class Call(val name: String, val lambda: String?, val end: Int)

        private val code = codeOf(text)

        /** The names that stand for a [HeldMessages] in this file. */
        private val holders: Set<String> =
            (HOLDER_NAME.findAll(code) + HOLDER_TYPE.findAll(code)).map { it.groupValues[1] }.toSet()

        fun offenders(): List<String> =
            (IMPORTS.findAll(code).map { at(it.range.first) } + snackbars() + shownNames() + holderPlaces())
                .distinct().toList()

        private fun at(index: Int): String {
            val line = text.take(index).count { it == '\n' }
            return "$file:${line + 1}: ${text.lines()[line].trim()}"
        }

        private fun snackbars(): Sequence<String> = MAKE.findAll(code)
            .filterNot { isHeld(it.range.first, it.range.last + 1) }
            .map { at(it.range.first) }

        private fun isHeld(start: Int, afterMake: Int): Boolean {
            val open = skipSpace(afterMake)
            if (code.getOrNull(open) != '(') return false
            val chain = chain(closing(open) + 1)
            if (chain.any(::showsItself)) return false
            if (chain.any { it.name == "also" && isHandedOver(it.lambda) }) return true
            val assigned = nameAssignedAt(start)
            if (assigned == null) return isArgumentOfHolder(start)
            val rest = code.substring(chain.lastOrNull()?.end ?: closing(open), blockEnd(start))
            return holderShows(Regex.escape(assigned)).containsMatchIn(rest)
        }

        /** The end of the code before [index]; enough for a name, a type and a `=`. */
        private fun before(index: Int): String = code.substring(0, index).trimEnd().takeLast(200)

        /** The name the value that starts at [index] is assigned to. */
        private fun nameAssignedAt(index: Int): String? = ASSIGNED.find(before(index))?.groupValues?.get(1)

        /** True for a `show()` of the Snackbar, or a scope function that calls one. */
        private fun showsItself(call: Call): Boolean = when (call.name) {
            "show" -> true
            in SCOPES -> call.lambda != null && Regex("""\bshow\s*\(\s*\)""").containsMatchIn(call.lambda)
            else -> false
        }

        /** True for `{ holder.show(it) }` and `{ bar -> holder.show(bar) }`. */
        private fun isHandedOver(lambda: String?): Boolean {
            val name = Regex("""^\s*(\w+)\s*->""").find(lambda.orEmpty())?.groupValues?.get(1) ?: "it"
            return holderShows(name).containsMatchIn(lambda.orEmpty())
        }

        private fun holderShows(name: String) =
            Regex("""\b(${holders.joinToString("|").ifEmpty { "(?!)" }})\s*\.\s*show\s*\(\s*$name\s*\)""")

        /** True inside the `show(...)` of a holder, itself or as the value of a `when` or an `if` there. */
        private fun isArgumentOfHolder(start: Int): Boolean {
            var open = opening(start)
            while (open >= 0) {
                if (code[open] == '(') return SHOW_OF.find(before(open))?.groupValues?.get(1) in holders
                // The keyword stands before the brace, or before the condition in front of it.
                val last = code.take(open).trimEnd().lastIndex
                val branch = before(if (code.getOrNull(last) == ')') opening(last) else open)
                if (!BRANCH.containsMatchIn(branch)) return false
                open = opening(open)
            }
            return false
        }

        /** Each place where a name of a Snackbar is followed by a `show()`. */
        private fun shownNames(): Sequence<String> {
            val assigned = MAKE.findAll(code).mapNotNull { nameAssignedAt(it.range.first) }
            val names = (assigned + SNACKBAR_TYPE.findAll(code).map { it.groupValues[1] } + "held").toSet()
            return Regex("""\b(${names.joinToString("|")})\b""").findAll(code)
                .filter { chain(it.range.last + 1).any(::showsItself) }
                .map { at(it.range.first) }
        }

        /** Each holder that is made or declared outside the body of a class. */
        private fun holderPlaces(): Sequence<String> =
            (HOLDER_MADE.findAll(code).filter { HOLDER_FIELD.find(before(it.range.first)) == null || !inClass(it) } +
                HOLDER_VARIABLE.findAll(code).filterNot(::inClass))
                .map { at(it.range.first) }

        private fun inClass(match: MatchResult): Boolean {
            val open = opening(match.range.first)
            return open >= 0 && code[open] == '{' && CLASS_HEADER.containsMatchIn(code.take(open))
        }

        /** The calls that follow on the value that ends before [from]. */
        private fun chain(from: Int): List<Call> = buildList {
            var index = from
            while (true) {
                val link = LINK.matchAt(code, index) ?: break
                index = link.range.last + 1
                var lambda: String? = null
                val open = skipSpace(index)
                val hasArguments = code.getOrNull(open) == '('
                if (hasArguments) index = closing(open) + 1
                val brace = skipSpace(index)
                if (code.getOrNull(brace) == '{' && '\n' !in code.substring(index, brace)) {
                    val end = closing(brace)
                    lambda = code.substring(brace + 1, end)
                    index = end + 1
                }
                if (hasArguments || lambda != null) add(Call(link.groupValues[1], lambda, index))
            }
        }

        private fun skipSpace(from: Int): Int {
            var index = from
            while (index < code.length && code[index].isWhitespace()) index++
            return index
        }

        private fun closing(open: Int): Int {
            var depth = 0
            for (index in open until code.length) {
                if (code[index] in "({[") depth++
                if (code[index] in ")}]" && --depth == 0) return index
            }
            error("$file: the bracket on line ${code.take(open).count { it == '\n' } + 1} is not closed")
        }

        /** The bracket that is open at [index], or -1. */
        private fun opening(index: Int): Int {
            var depth = 0
            for (before in index - 1 downTo 0) {
                if (code[before] in ")}]") depth++
                if (code[before] in "({[" && depth-- == 0) return before
            }
            return -1
        }

        private fun blockEnd(index: Int): Int = opening(index).let { if (it < 0) code.length else closing(it) }
    }

    private companion object {
        val SCOPES = setOf("apply", "also", "let", "run")
        val MAKE = Regex("""\b(?:com\.google\.android\.material\.snackbar\.)?Snackbar\s*(?:\.|::)\s*make\b""")
        val IMPORTS = Regex("""\bimport\s+[\w.]*\bSnackbar(?:\.\w+|\s+as\s+\w+)""")
        val ASSIGNED = Regex("""(\w+)\s*(?::\s*[\w.]+\??\s*)?(?<![=!<>])=\s*$""")
        val SHOW_OF = Regex("""\b(\w+)\s*\.\s*show$""")
        val BRANCH = Regex("""\b(?:when|if|else|try|catch)$""")
        val LINK = Regex("""\s*(?:\?|!!)?\s*\.\s*(\w+)""")
        val SNACKBAR_TYPE = Regex("""\b(\w+)\s*:\s*[\w.]*\bSnackbar\b""")
        val HOLDER_NAME = Regex("""\bva[lr]\s+(\w+)\s*=\s*HeldMessages\s*\(""")
        val HOLDER_TYPE = Regex("""\b(\w+)\s*:\s*HeldMessages\b""")
        val HOLDER_MADE = Regex("""\bHeldMessages\s*\(""")
        val HOLDER_FIELD = Regex("""\bva[lr]\s+\w+\s*(?::\s*HeldMessages\??\s*)?=\s*$""")
        val HOLDER_VARIABLE = Regex("""\bva[lr]\s+\w+\s*:\s*HeldMessages\b""")
        val CLASS_HEADER = Regex("""\bclass\s+\w+(?:(?!\b(?:fun|object|init|get)\b)[^{}])*$""")

        /** [text] with every character of a comment or a string's text as a space; line breaks stay. */
        fun codeOf(text: String): String {
            val out = StringBuilder(text)
            var index = 0

            fun blank(until: Int) {
                while (index < until.coerceAtMost(text.length)) {
                    if (text[index] != '\n') out.setCharAt(index, ' ')
                    index++
                }
            }

            fun comment() {
                var depth = 0
                do {
                    if (text.startsWith("/*", index)) depth++
                    val close = text.startsWith("*/", index)
                    if (close) depth--
                    blank(index + if (close || text.startsWith("/*", index)) 2 else 1)
                } while (depth > 0 && index < text.length)
            }

            fun code(inTemplate: Boolean) {
                fun string(quote: String) {
                    blank(index + quote.length)
                    while (index < text.length) {
                        when {
                            text.startsWith("\${", index) -> {
                                blank(index + 2)
                                code(inTemplate = true)
                                blank(index + 1)
                            }
                            quote.length == 1 && text[index] == '\\' -> blank(index + 2)
                            text.startsWith(quote, index) -> {
                                blank(index + quote.length)
                                // A raw string may end in quotes of its own.
                                while (quote.length == 3 && text.getOrNull(index) == '"') blank(index + 1)
                                return
                            }
                            else -> blank(index + 1)
                        }
                    }
                }

                var depth = 0
                while (index < text.length) {
                    when {
                        text.startsWith("//", index) ->
                            blank(text.indexOf('\n', index).let { if (it < 0) text.length else it })
                        text.startsWith("/*", index) -> comment()
                        text.startsWith("\"\"\"", index) -> string("\"\"\"")
                        text[index] == '"' -> string("\"")
                        text[index] == '\'' ->
                            blank(text.indexOf('\'', index + if (text[index + 1] == '\\') 3 else 2) + 1)
                        inTemplate && text[index] == '}' && depth == 0 -> return
                        else -> {
                            if (text[index] == '{') depth++
                            if (text[index] == '}') depth--
                            index++
                        }
                    }
                }
            }

            code(inTemplate = false)
            return out.toString()
        }
    }
}
