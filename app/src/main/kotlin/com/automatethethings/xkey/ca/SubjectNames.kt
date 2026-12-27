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
package com.automatethethings.xkey.ca

import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x500.X500NameBuilder
import org.bouncycastle.asn1.x500.style.BCStyle

/**
 * The certificate subject with [commonName] and, when not blank,
 * [organisation], in that order. Each value is taken as typed: a comma, a
 * quote or a `+` in it is text, never the start of another attribute.
 *
 * @throws IllegalArgumentException if [commonName] is longer than 64
 *   characters (RFC 5280 ub-common-name).
 */
fun subjectName(commonName: String, organisation: String = ""): X500Name {
    val name = X500NameBuilder(BCStyle.INSTANCE).addRDN(BCStyle.CN, literal(commonName))
    if (organisation.isNotBlank()) name.addRDN(BCStyle.O, literal(organisation))
    return name.build()
}

/**
 * [value] so that BCStyle encodes it unchanged: it reads a leading `#` as hex
 * and drops one leading backslash, and looks at no other character.
 */
private fun literal(value: String): String =
    if (value.startsWith("#") || value.startsWith("\\")) "\\$value" else value
