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
package com.automatethethings.xkey.ca

import javax.security.auth.x500.X500Principal
import org.bouncycastle.asn1.ASN1String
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
 * The common name in [name], a distinguished name string as
 * `X500Principal.name` writes it, or null when the string is no such name,
 * has no common name or a blank one. The name is parsed, never searched: a
 * comma or a quote in the common name is part of it. Of several common names
 * this is the first in the string, the last in the encoding.
 */
fun commonNameOf(name: String): String? {
    val encoded = try {
        X500Principal(name).encoded
    } catch (_: IllegalArgumentException) {
        return null
    }
    val commonName = X500Name.getInstance(encoded).getRDNs(BCStyle.CN).lastOrNull()
        ?.typesAndValues?.first { it.type == BCStyle.CN }?.value
    return (commonName as? ASN1String)?.string?.takeIf { it.isNotBlank() }
}

/**
 * [value] so that BCStyle encodes it unchanged: it reads a leading `#` as hex
 * and drops one leading backslash, and looks at no other character.
 */
private fun literal(value: String): String =
    if (value.startsWith("#") || value.startsWith("\\")) "\\$value" else value
