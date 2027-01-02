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

package com.automatethethings.xkey.crypto

import com.automatethethings.xkey.crypto.AlgorithmClass.CLASSICAL
import com.automatethethings.xkey.crypto.AlgorithmClass.HYBRID
import com.automatethethings.xkey.crypto.AlgorithmUse.CERTIFICATE
import com.automatethethings.xkey.crypto.AlgorithmUse.FILE
import com.automatethethings.xkey.crypto.AlgorithmUse.SIGNATURE
import com.automatethethings.xkey.crypto.AlgorithmUse.SSH_CERTIFICATE
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Test

/** [FormatAlgorithms] holds the contract's names, each with its uses and its class. */
class FormatAlgorithmsTest {

    private data class Row(val name: String, val algorithmClass: AlgorithmClass, val uses: Set<AlgorithmUse>)

    /** The names written out here, so that a change of a name in the app fails the test. */
    private val table = listOf(
        Row("ECDSA-SHA384+ML-DSA-65", HYBRID, setOf(SIGNATURE, CERTIFICATE)),
        Row("ECDSA-SHA256+ML-DSA-44", HYBRID, setOf(SIGNATURE, CERTIFICATE)),
        Row("ECDSA-SHA384+ML-DSA-87", HYBRID, setOf(SIGNATURE, CERTIFICATE)),
        Row("ECDSA-SHA256", CLASSICAL, setOf(SIGNATURE, CERTIFICATE)),
        Row("ECDSA-SHA384", CLASSICAL, setOf(SIGNATURE, CERTIFICATE)),
        Row("ECDSA-SHA512", CLASSICAL, setOf(SIGNATURE, CERTIFICATE)),
        Row("SHA256-RSA", CLASSICAL, setOf(SIGNATURE)),
        Row("SHA384-RSA", CLASSICAL, setOf(SIGNATURE)),
        Row("SHA512-RSA", CLASSICAL, setOf(SIGNATURE)),
        Row("DHKEM-P-256+ML-KEM-768/HKDF-SHA-256/AES-256-GCM", HYBRID, setOf(FILE)),
        Row("DHKEM-P-256/HKDF-SHA-256/AES-256-GCM", CLASSICAL, setOf(FILE)),
        Row("ecdsa-sha2-nistp256-cert-v01@openssh.com", CLASSICAL, setOf(SSH_CERTIFICATE))
    )

    private fun assertRefused(name: String, use: AlgorithmUse) {
        val refusal = assertThrows("'$name' for $use", UnsupportedAlgorithmException::class.java) {
            FormatAlgorithms.require(name, use)
        }
        assertEquals(name, refusal.algorithm)
    }

    @Test
    fun `each name has the class the contract gives it`() {
        for (row in table) for (use in row.uses) {
            val algorithm = FormatAlgorithms.require(row.name, use)
            assertEquals(row.name, algorithm.contractName)
            assertEquals(row.name, row.algorithmClass, algorithm.algorithmClass)
        }
    }

    @Test
    fun `the app holds the names of the contract and no other`() {
        assertEquals(table.map { it.name }.toSet(), FormatAlgorithm.entries.map { it.contractName }.toSet())
        assertEquals(table.size, FormatAlgorithm.entries.size)
    }

    @Test
    fun `a name valid for one use is refused for another`() {
        for (row in table) for (use in AlgorithmUse.entries - row.uses) assertRefused(row.name, use)
    }

    @Test
    fun `a name written in another way is refused`() {
        for (row in table) for (use in row.uses) {
            val variants = setOf(
                row.name.lowercase(), row.name.uppercase(),
                row.name.replace('-', '_'), row.name.replace("-", ""),
                row.name.replace('+', '-'), row.name.replace('/', '+'),
                " ${row.name}", "${row.name} ", "\t${row.name}", "${row.name}\n"
            ) - row.name
            for (variant in variants) assertRefused(variant, use)
        }
    }

    @Test
    fun `a name that is not in the table is refused`() {
        val names = listOf(
            "", " ", "ES256", "RS256", "SHA256withECDSA", "SHA384-RSA-PSS", "SHA512-RSA-PSS", "ML-DSA-65",
            "ML-DSA-65+ECDSA-SHA384", "ECDSA-SHA256+ML-DSA-65", "ECDSA-SHA1", "none"
        )
        for (name in names) for (use in AlgorithmUse.entries) assertRefused(name, use)
    }

    @Test
    fun `each use has its default`() {
        assertEquals("ECDSA-SHA384+ML-DSA-65", FormatAlgorithms.default(SIGNATURE).contractName)
        assertEquals("ECDSA-SHA384+ML-DSA-65", FormatAlgorithms.default(CERTIFICATE).contractName)
        assertEquals(
            "DHKEM-P-256+ML-KEM-768/HKDF-SHA-256/AES-256-GCM",
            FormatAlgorithms.default(FILE).contractName
        )
        assertEquals(
            "ecdsa-sha2-nistp256-cert-v01@openssh.com",
            FormatAlgorithms.default(SSH_CERTIFICATE).contractName
        )
        for (use in AlgorithmUse.entries) assertEquals(true, use in FormatAlgorithms.default(use).uses)
    }

    @Test
    fun `a key algorithm maps to its contract name`() {
        assertEquals("ECDSA-SHA256", FormatAlgorithms.forKeyAlgorithm("ES256")?.contractName)
        assertEquals("ECDSA-SHA384", FormatAlgorithms.forKeyAlgorithm("ES384")?.contractName)
        assertEquals("ECDSA-SHA512", FormatAlgorithms.forKeyAlgorithm("ES512")?.contractName)
        assertEquals("SHA256-RSA", FormatAlgorithms.forKeyAlgorithm("RS256")?.contractName)
        assertEquals("SHA384-RSA", FormatAlgorithms.forKeyAlgorithm("RS384")?.contractName)
        assertEquals("SHA512-RSA", FormatAlgorithms.forKeyAlgorithm("RS512")?.contractName)
    }

    @Test
    fun `a key algorithm without a contract name maps to none`() {
        for (key in listOf("PS256", "PS384", "PS512", "EdDSA", "es256", " ES256", "rs384", "")) {
            assertNull(key, FormatAlgorithms.forKeyAlgorithm(key))
        }
    }

    @Test
    fun `an ECDSA signature OID of a certificate maps to its contract name`() {
        assertEquals("ECDSA-SHA256", FormatAlgorithms.forCertificateOid("1.2.840.10045.4.3.2")?.contractName)
        assertEquals("ECDSA-SHA384", FormatAlgorithms.forCertificateOid("1.2.840.10045.4.3.3")?.contractName)
        assertEquals("ECDSA-SHA512", FormatAlgorithms.forCertificateOid("1.2.840.10045.4.3.4")?.contractName)
    }

    @Test
    fun `any other signature OID of a certificate maps to none`() {
        // ECDSA with SHA-1 and SHA-224, RSA with SHA-256, Ed25519, ML-DSA-65.
        val oids = listOf(
            "1.2.840.10045.4.1", "1.2.840.10045.4.3.1", "1.2.840.113549.1.1.11",
            "1.3.101.112", "2.16.840.1.101.3.4.3.18", ""
        )
        for (oid in oids) assertNull(oid, FormatAlgorithms.forCertificateOid(oid))
    }

    @Test
    fun `a certificate signed with ECDSA or with RSA and SHA-2 is classical`() {
        // ECDSA with SHA-256, SHA-384 and SHA-512, then RSA: PSS, SHA-256, SHA-384 and SHA-512.
        val oids = listOf(
            "1.2.840.10045.4.3.2", "1.2.840.10045.4.3.3", "1.2.840.10045.4.3.4",
            "1.2.840.113549.1.1.10", "1.2.840.113549.1.1.11", "1.2.840.113549.1.1.12", "1.2.840.113549.1.1.13"
        )
        for (oid in oids) assertEquals(oid, CLASSICAL, FormatAlgorithms.certificateClass(oid))
    }

    @Test
    fun `a certificate signed with any other algorithm has no class`() {
        // RSA with SHA-1 and SHA-224, a plain RSA key, ECDSA with SHA-1 and SHA-224, Ed25519, ML-DSA-65.
        val oids = listOf(
            "1.2.840.113549.1.1.5", "1.2.840.113549.1.1.14", "1.2.840.113549.1.1.1",
            "1.2.840.10045.4.1", "1.2.840.10045.4.3.1",
            "1.3.101.112", "2.16.840.1.101.3.4.3.18", ""
        )
        for (oid in oids) assertNull(oid, FormatAlgorithms.certificateClass(oid))
    }
}
