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
package com.automatethethings.xkey.truststore

import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate

internal const val PEM_CERT_BEGIN = "-----BEGIN CERTIFICATE-----"
private const val PEM_CERT_END = "-----END CERTIFICATE-----"

/** What an import reports for each certificate block of a bundle that does not parse. */
internal const val MALFORMED_CERTIFICATE = "Malformed certificate in the bundle"

/**
 * The certificates of a PEM bundle.
 *
 * @property certificates those that parse, in the order of the bundle
 * @property malformed the number of blocks that do not, one without an END line included
 */
internal class PemCertificates(val certificates: List<X509Certificate>, val malformed: Int)

/**
 * Parses every certificate block of [pem]. A block ends at the next BEGIN line
 * at the latest, so one that was cut off does not take the next one with it.
 *
 * @param checkBlocks gets the number of blocks before any is parsed; it throws
 *   to refuse the bundle
 */
internal fun parsePemCertificates(pem: String, checkBlocks: (Int) -> Unit = {}): PemCertificates {
    val blocks = pem.split(PEM_CERT_BEGIN).drop(1)
    checkBlocks(blocks.size)

    val certFactory = CertificateFactory.getInstance("X.509")
    val certificates = blocks.mapNotNull { block ->
        val end = block.indexOf(PEM_CERT_END)
        if (end < 0) return@mapNotNull null
        val certPem = PEM_CERT_BEGIN + block.substring(0, end) + PEM_CERT_END
        try {
            certFactory.generateCertificate(certPem.byteInputStream()) as X509Certificate
        } catch (_: Exception) {
            null
        }
    }
    return PemCertificates(certificates, malformed = blocks.size - certificates.size)
}
