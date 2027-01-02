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

/** What an algorithm withstands. */
enum class AlgorithmClass {
    /** A classical and a post-quantum algorithm together: both must be broken. */
    HYBRID,

    /** A classical algorithm alone, which a quantum computer breaks. */
    CLASSICAL
}

/** The format an algorithm is named in. */
enum class AlgorithmUse { SIGNATURE, CERTIFICATE, FILE, SSH_CERTIFICATE }

/**
 * The algorithms of the phone's own formats.
 *
 * The names are those of the cryptographic agility contract of go-xkms
 * (`docs/crypto-agility/engineering.md`). The phone defines none of its own.
 *
 * @property contractName The name as it is written in a format, matched exactly.
 * @property algorithmClass The class shown to the user.
 * @property uses The formats the name is valid in.
 */
enum class FormatAlgorithm(
    val contractName: String,
    val algorithmClass: AlgorithmClass,
    val uses: Set<AlgorithmUse>
) {
    ECDSA_SHA384_ML_DSA_65("ECDSA-SHA384+ML-DSA-65", HYBRID, setOf(SIGNATURE, CERTIFICATE)),
    ECDSA_SHA256_ML_DSA_44("ECDSA-SHA256+ML-DSA-44", HYBRID, setOf(SIGNATURE, CERTIFICATE)),
    ECDSA_SHA384_ML_DSA_87("ECDSA-SHA384+ML-DSA-87", HYBRID, setOf(SIGNATURE, CERTIFICATE)),
    ECDSA_SHA256("ECDSA-SHA256", CLASSICAL, setOf(SIGNATURE, CERTIFICATE)),
    ECDSA_SHA384("ECDSA-SHA384", CLASSICAL, setOf(SIGNATURE, CERTIFICATE)),
    ECDSA_SHA512("ECDSA-SHA512", CLASSICAL, setOf(SIGNATURE, CERTIFICATE)),
    RSA_SHA256("SHA256-RSA", CLASSICAL, setOf(SIGNATURE)),
    RSA_SHA384("SHA384-RSA", CLASSICAL, setOf(SIGNATURE)),
    RSA_SHA512("SHA512-RSA", CLASSICAL, setOf(SIGNATURE)),
    HPKE_P256_ML_KEM_768("DHKEM-P-256+ML-KEM-768/HKDF-SHA-256/AES-256-GCM", HYBRID, setOf(FILE)),
    HPKE_P256("DHKEM-P-256/HKDF-SHA-256/AES-256-GCM", CLASSICAL, setOf(FILE)),
    SSH_ECDSA_P256("ecdsa-sha2-nistp256-cert-v01@openssh.com", CLASSICAL, setOf(SSH_CERTIFICATE))
}

/** Looks up a [FormatAlgorithm] by its name, its use, a key algorithm or a certificate's OID. */
object FormatAlgorithms {

    /**
     * The algorithm [name] names in the format [use]. A name that is accepted here, or
     * returned by [default], does not mean that the app can already produce that form.
     *
     * @throws UnsupportedAlgorithmException when [name] is not exactly a name of the
     *   contract, or is one that is not valid for [use].
     */
    fun require(name: String, use: AlgorithmUse): FormatAlgorithm =
        FormatAlgorithm.entries.firstOrNull { it.contractName == name && use in it.uses }
            ?: throw UnsupportedAlgorithmException(name)

    /** The algorithm used for [use] when none is chosen. */
    fun default(use: AlgorithmUse): FormatAlgorithm = when (use) {
        SIGNATURE, CERTIFICATE -> FormatAlgorithm.ECDSA_SHA384_ML_DSA_65
        FILE -> FormatAlgorithm.HPKE_P256_ML_KEM_768
        SSH_CERTIFICATE -> FormatAlgorithm.SSH_ECDSA_P256
    }

    /** The algorithm a key of [keyAlgorithm] signs with, or null when the contract names none. */
    fun forKeyAlgorithm(keyAlgorithm: String): FormatAlgorithm? = when (keyAlgorithm) {
        "ES256" -> FormatAlgorithm.ECDSA_SHA256
        "ES384" -> FormatAlgorithm.ECDSA_SHA384
        "ES512" -> FormatAlgorithm.ECDSA_SHA512
        "RS256" -> FormatAlgorithm.RSA_SHA256
        "RS384" -> FormatAlgorithm.RSA_SHA384
        "RS512" -> FormatAlgorithm.RSA_SHA512
        else -> null
    }

    /**
     * The algorithm of a certificate signed with the signature algorithm [oid], or null
     * when the app does not know it. A null has no class and must never be shown as one.
     */
    fun forCertificateOid(oid: String): FormatAlgorithm? = when (oid) {
        "1.2.840.10045.4.3.2" -> FormatAlgorithm.ECDSA_SHA256
        "1.2.840.10045.4.3.3" -> FormatAlgorithm.ECDSA_SHA384
        "1.2.840.10045.4.3.4" -> FormatAlgorithm.ECDSA_SHA512
        else -> null
    }

    /**
     * The class of a certificate signed with the signature algorithm [oid], or null when
     * the app does not know it. RSA with SHA-2 has a class here and no [FormatAlgorithm]:
     * an imported certificate can be signed with it, but no format of the app names it
     * for certificates.
     */
    fun certificateClass(oid: String): AlgorithmClass? = when (oid) {
        "1.2.840.113549.1.1.10", // RSASSA-PSS
        "1.2.840.113549.1.1.11", // RSA with SHA-256
        "1.2.840.113549.1.1.12", // RSA with SHA-384
        "1.2.840.113549.1.1.13" -> CLASSICAL // RSA with SHA-512
        else -> forCertificateOid(oid)?.algorithmClass
    }
}
