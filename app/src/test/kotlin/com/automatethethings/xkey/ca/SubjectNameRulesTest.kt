// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Copyright (c) 2025 Jeremy Hahn
 * Copyright (c) 2025 Automate The Things, LLC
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
import org.bouncycastle.asn1.DERUTF8String
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x500.X500NameBuilder
import org.bouncycastle.asn1.x500.style.BCStyle
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

/**
 * The X.500 name rules the enrollment paths have relied on since Bouncy Castle 1.85.
 *
 * BCStyle refuses, when a name is built from strings, a common name longer than
 * 64 characters (RFC 5280 ub-common-name) and a country that is not exactly two
 * characters. Three inputs reach that check: the desktop's pairing device name
 * becomes the IAK/IDevID common name, falling back to its Noise key in hex
 * (GattServer.enrollmentSubject); the desktop's enrollment `subject` is parsed
 * with X500Name(String) (Handler, local enrollment request); and the CA subject
 * comes from Settings. Decoding DER skips the check, so certificates already
 * stored with an over-length name must keep loading.
 */
class SubjectNameRulesTest {

    private fun commonName(name: X500Name): String =
        (name.getRDNs(BCStyle.CN).first().first.value as ASN1String).string

    @Test
    fun `a common name of 64 characters is accepted and one of 65 refused`() {
        assertEquals(64, commonName(X500Name("CN=${"d".repeat(64)}, O=xKey")).length)

        assertThrows(IllegalArgumentException::class.java) {
            X500Name("CN=${"d".repeat(65)}, O=xKey")
        }
        assertThrows(IllegalArgumentException::class.java) {
            X500NameBuilder(BCStyle.INSTANCE).addRDN(BCStyle.CN, "d".repeat(65))
        }
    }

    @Test
    fun `a CA subject country must be two characters`() {
        val name = CASubject(cn = "Acme Root", country = "US").toX500Name("unused")
        assertEquals("Acme Root", commonName(name))

        assertThrows(IllegalArgumentException::class.java) {
            CASubject(cn = "Acme Root", country = "USA").toX500Name("unused")
        }
    }

    /** Each attribute of [name] after a round trip through its encoding, in order. */
    private fun attributes(name: X500Name): List<Pair<String, String>> =
        X500Name.getInstance(name.encoded).rdNs.flatMap { it.typesAndValues.toList() }
            .map { it.type.id to (it.value as ASN1String).string }

    private val typedValues = listOf(
        "Acme, Inc.", "a, O=Other", "a+b", "a+OU=Other", "say \"hi\"", "\"quoted\"",
        "back\\slash", "\\leading", "\\\\two", "\\,", "trailing\\", "a;b", "a=b", "=",
        "#leading", "#0c0141", "\\#both", "mid#dle", "<a>", " padded ", "Zoë", "CN=x"
    )

    @Test
    fun `a subject says exactly what was typed`() {
        val wrong = typedValues.filter { value ->
            val expected = listOf(BCStyle.CN.id to value, BCStyle.O.id to value)
            runCatching { attributes(subjectName(value, value)) }.getOrNull() != expected
        }
        assertEquals(emptyList<String>(), wrong)
    }

    /** [name] as a certificate row stores it. */
    private fun stored(name: X500Name): String = X500Principal(name.encoded).name

    @Test
    fun `the common name read from a stored name is the one typed`() {
        val wrong = typedValues.filter { commonNameOf(stored(subjectName(it, "x, CN=y"))) != it }
        assertEquals(emptyList<String>(), wrong)
    }

    @Test
    fun `a name without a common name and text that is no name have none`() {
        val none = listOf("O=Acme,C=US", "O=CN\\=x", "", "CN=", "Acme, Inc.", "CN=a,b").filter { commonNameOf(it) != null }
        assertEquals(emptyList<String>(), none)
    }

    @Test
    fun `of several common names the first in the string is read`() {
        assertEquals("one", commonNameOf("CN=one,O=Acme,CN=two"))
        assertEquals("one", commonNameOf("O=Acme+cn=one,CN=two"))
    }

    @Test
    fun `an ordinary subject keeps its encoding`() {
        assertEquals(
            X500Name("CN=Pixel 9, O=xKey").encoded.toList(),
            subjectName("Pixel 9", "xKey").encoded.toList()
        )
        assertEquals(
            X500Name("CN=leaf.example.com").encoded.toList(),
            subjectName("leaf.example.com").encoded.toList()
        )
        assertEquals(listOf(BCStyle.CN.id to "a"), attributes(subjectName("a", " ")))
    }

    @Test
    fun `a subject keeps the 64 character limit, also for escaped values`() {
        for (first in listOf("d", "#", "\\")) {
            val longest = first + "d".repeat(63)
            assertEquals(longest, commonName(subjectName(longest, "xKey")))
            assertThrows(IllegalArgumentException::class.java) { subjectName(longest + "d", "xKey") }
        }
    }

    @Test
    fun `a stored name with an over-length common name still decodes`() {
        val longCn = "d".repeat(80)
        val der = X500NameBuilder(BCStyle.INSTANCE)
            .addRDN(BCStyle.CN, DERUTF8String(longCn))
            .build()
            .encoded

        assertEquals(longCn, commonName(X500Name.getInstance(der)))
    }
}
