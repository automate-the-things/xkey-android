// SPDX-License-Identifier: AGPL-3.0-only
package com.automatethethings.xkey.ui

import java.io.IOException
import java.io.InputStream

/**
 * One part built into the app, as the Licences screen shows it.
 *
 * @property name The part and its version.
 * @property licences The names of the licences the app uses it under.
 * @property facts Its project, licences and copyright lines, one a line.
 * @property texts Its notice files and the whole text of each licence.
 */
internal data class PartNotice(
    val name: String,
    val licences: List<String>,
    val facts: List<String>,
    val texts: List<NoticeText>,
)

/** A whole text, with the name of its file or licence. */
internal data class NoticeText(val title: String, val text: String)

/**
 * Reads the notices `scripts/notices.sh` writes: an entry for each part, then
 * each licence text once, which the entries refer to by number. A reference
 * without its text, or a part without a licence, makes the file unreadable
 * rather than leaving the part out.
 */
internal object ThirdPartyNotices {

    private const val FENCE_START = "~~~~text"
    private const val FENCE_END = "~~~~"
    private const val HEADING = "## "
    private const val NOTICE_FILE = "- Notice file: "
    private val LICENCE = Regex("- Licence: (.+), text (\\d+)")
    private val TEXT_HEADING = Regex("Text (\\d+): .+")

    /** A heading, the lines under it, and the texts between fences. */
    private class Section(val title: String) {
        val lines = mutableListOf<String>()
        val texts = mutableListOf<String>()
    }

    /** The parts of the notices in [input], in the order of the file. */
    @Throws(IOException::class)
    fun read(input: InputStream): List<PartNotice> {
        val sections = sections(input)
        val (licenceTexts, parts) = sections.partition { TEXT_HEADING.matches(it.title) }
        val textOf = licenceTexts.associate { section ->
            val number = TEXT_HEADING.matchEntire(section.title)!!.groupValues[1]
            number to (section.texts.singleOrNull() ?: throw IOException("${section.title}: no text"))
        }
        if (parts.isEmpty()) throw IOException("the notices name no part")
        return parts.map { part(it, textOf) }
    }

    private fun part(section: Section, textOf: Map<String, String>): PartNotice {
        val licences = section.lines.mapNotNull { LICENCE.matchEntire(it)?.destructured }
        if (licences.isEmpty()) throw IOException("${section.title}: no licence")
        val files = section.lines.filter { it.startsWith(NOTICE_FILE) }.map { it.removePrefix(NOTICE_FILE) }
        if (files.size != section.texts.size) throw IOException("${section.title}: a notice file without its text")
        return PartNotice(
            name = section.title,
            licences = licences.map { (name) -> name },
            facts = section.lines
                .filterNot { it.startsWith(NOTICE_FILE) }
                .map { line -> (LICENCE.matchEntire(line)?.let { "- Licence: ${it.groupValues[1]}" } ?: line).removePrefix("- ") },
            texts = files.zip(section.texts, ::NoticeText) + licences.map { (name, number) ->
                NoticeText(name, textOf[number] ?: throw IOException("${section.title}: text $number is missing"))
            },
        )
    }

    /** The sections of the file. What stands between two fences is text, whatever it looks like. */
    private fun sections(input: InputStream): List<Section> {
        val sections = mutableListOf<Section>()
        var text: StringBuilder? = null
        input.bufferedReader().forEachLine { line ->
            val open = text
            when {
                open != null && line == FENCE_END -> {
                    sections.last().texts += open.toString()
                    text = null
                }
                open != null -> open.append(line).append('\n')
                line.startsWith(HEADING) -> sections += Section(line.removePrefix(HEADING))
                sections.isEmpty() -> Unit
                line == FENCE_START -> text = StringBuilder()
                line.startsWith("- ") -> sections.last().lines += line
            }
        }
        if (text != null) throw IOException("the notices end inside a text")
        return sections
    }
}
