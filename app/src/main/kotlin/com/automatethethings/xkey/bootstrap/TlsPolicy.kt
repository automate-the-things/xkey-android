/*
 * Copyright (c) 2025 Jeremy Hahn
 * Copyright (c) 2025 Automate The Things, LLC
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
package com.automatethethings.xkey.bootstrap

import okhttp3.ConnectionSpec
import okhttp3.OkHttpClient
import okhttp3.TlsVersion

/**
 * The one TLS policy every client in the app uses: TLS 1.3 and nothing else.
 *
 * There is no fallback to TLS 1.2. A platform without TLS 1.3 (Android 9,
 * API 28, has none in its platform provider) cannot open a TLS connection at
 * all: OkHttp refuses the socket with an `UnknownServiceException` before any
 * handshake, and the DNS-over-TLS resolver throws a [DaneTlsaException].
 *
 * Plain `http://` URLs are unchanged by this policy: [CONNECTION_SPECS] keeps
 * [ConnectionSpec.CLEARTEXT], OkHttp's default, so whether cleartext is allowed
 * is still decided by the platform's network security policy.
 */
internal object TlsPolicy {

    /** The JSSE protocol name of TLS 1.3. */
    const val TLS_1_3 = "TLSv1.3"

    /** OkHttp's modern cipher suites, restricted to TLS 1.3. */
    val TLS_1_3_ONLY: ConnectionSpec = ConnectionSpec.Builder(ConnectionSpec.MODERN_TLS)
        .tlsVersions(TlsVersion.TLS_1_3)
        .build()

    /** The connection specs every OkHttp client sets: TLS 1.3 only, plus cleartext. */
    val CONNECTION_SPECS: List<ConnectionSpec> = listOf(TLS_1_3_ONLY, ConnectionSpec.CLEARTEXT)

    /** Restricts this builder's TLS connections to TLS 1.3. */
    fun OkHttpClient.Builder.tls13Only(): OkHttpClient.Builder = connectionSpecs(CONNECTION_SPECS)
}
