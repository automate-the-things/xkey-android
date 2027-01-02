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

package com.automatethethings.xkey.ui

/**
 * A raw string, a string or a character. The repeats are possessive: they run
 * in a loop, so a long literal does not overflow the stack.
 */
private const val LITERAL =
    "\"\"\"(?s:.*?)\"\"\"+|\"[^\"\\\\\\n]*+(?:\\\\.[^\"\\\\\\n]*+)*+\"|'(?:\\\\.[^'\\n]*|[^'\\\\\\n])'"

private const val COMMENT = "(?s:/\\*.*?\\*/)|//[^\\n]*"

private val literal = Regex(LITERAL)

/** Whichever comes first, so a comment mark in a literal and a quote in a comment are both plain text. */
private val literalOrComment = Regex("($LITERAL)|$COMMENT")

/**
 * Kotlin [source] without its comments and with every literal whole.
 *
 * Known limits: a string template that holds another string ends the outer
 * one, so a comment mark in the inner string is taken for a comment; and a
 * comment inside a comment ends the outer one.
 */
internal fun withoutComments(source: String): String = literalOrComment.replace(source) { it.groupValues[1] }

/** [source], which holds no comments, with every string and character empty. */
internal fun withoutLiteralContents(source: String): String =
    literal.replace(source) { if (it.value.startsWith("'")) "''" else "\"\"" }
