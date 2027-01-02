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
package com.automatethethings.xkey.bootstrap

import okhttp3.ConnectionSpec
import okhttp3.OkHttpClient
import okhttp3.TlsVersion
import java.net.UnknownServiceException
import java.security.GeneralSecurityException
import javax.net.ssl.SSLException
import javax.net.ssl.SSLPeerUnverifiedException

/**
 * The TLS policy of the app's own TLS clients: TLS 1.3 and nothing else. They
 * are the bootstrap clients (direct, DANE, SPKI-pinned), the CA bundle fetcher
 * and the DNS-over-TLS resolver. Connections a third-party library makes for
 * itself do not pass through here and follow the platform's TLS defaults.
 *
 * There is no fallback to TLS 1.2. On a platform whose provider has no TLS 1.3
 * these clients cannot open a TLS connection: OkHttp refuses the socket with an `UnknownServiceException`
 * before any handshake, and the DNS-over-TLS resolver throws a
 * [DaneTlsaException]. [failureMessage] turns either, and a server's refusal of
 * TLS 1.3, into words for the user.
 *
 * Plain `http://` URLs are unchanged by this policy: [CONNECTION_SPECS] keeps
 * [ConnectionSpec.CLEARTEXT], OkHttp's default, so whether cleartext is allowed
 * is still decided by the platform's network security policy. A client a caller
 * supplies is held to TLS 1.3 as well ([narrowedToTls13]), and keeps its own
 * choice about cleartext.
 */
internal object TlsPolicy {

    private const val MAX_CAUSE_DEPTH = 16

    /**
     * How the TLS providers word a peer that does not speak TLS 1.3: the JVM's
     * alert and ServerHello checks, then the same two in Android's BoringSSL.
     * A general handshake failure is not listed, since it has other causes.
     */
    private val SERVER_REFUSALS = listOf(
        "fatal alert: protocol_version",
        "is not accepted by client preferences",
        "ALERT_PROTOCOL_VERSION",
        "OPENSSL_internal:UNSUPPORTED_PROTOCOL"
    )

    /** The JSSE protocol name of TLS 1.3. */
    const val TLS_1_3 = "TLSv1.3"

    /** OkHttp's modern cipher suites, restricted to TLS 1.3. */
    val TLS_1_3_ONLY: ConnectionSpec = ConnectionSpec.Builder(ConnectionSpec.MODERN_TLS)
        .tlsVersions(TlsVersion.TLS_1_3)
        .build()

    /** The connection specs every default OkHttp client sets: TLS 1.3 only, plus cleartext. */
    val CONNECTION_SPECS: List<ConnectionSpec> = listOf(TLS_1_3_ONLY, ConnectionSpec.CLEARTEXT)

    /** Restricts this builder's TLS connections to TLS 1.3. */
    fun OkHttpClient.Builder.tls13Only(): OkHttpClient.Builder = connectionSpecs(CONNECTION_SPECS)

    /**
     * This client, which a caller supplied, with its TLS connections restricted
     * to TLS 1.3. [TLS_1_3_ONLY] takes the place of its TLS specs, and cleartext
     * stays allowed only if the client allowed it: an HTTPS-only client remains
     * HTTPS-only, a cleartext-only one opens no TLS connection. Everything else
     * (trust manager, timeouts, interceptors) is kept.
     */
    fun OkHttpClient.narrowedToTls13(): OkHttpClient {
        val (tls, cleartext) = connectionSpecs.partition { it.isTls }
        val narrowed = if (tls.isEmpty()) cleartext else listOf(TLS_1_3_ONLY) + cleartext
        return newBuilder().connectionSpecs(narrowed).build()
    }

    /**
     * [message], with the reason added when [failure] or one of its causes is a
     * failed lookup of an [EncryptedDns], or a missing or refused TLS 1.3: this
     * Android version, or [server], lacks it. Any other failure returns [message]
     * unchanged.
     */
    fun failureMessage(message: String, failure: Throwable, server: String = "the server"): String {
        return when {
            // First, since a failure on the way to the DNS server would otherwise
            // be told of [server].
            lookupFailure(failure) != null -> lookupFailureMessage(message, failure)
            // A rejected certificate is no version problem, and its message can
            // quote names the peer chose, so nothing in it is matched.
            isCertificateFailure(failure) -> message
            causes(failure).any(::isPlatformWithoutTls13) ->
                "$message: the connection needs TLS 1.3, which this Android version does not support"
            isServerWithoutTls13(failure) ->
                "$message: the connection needs TLS 1.3, which $server does not offer"
            else -> message
        }
    }

    /** [message], with the reason added when [failure] comes from a failed lookup of an [EncryptedDns]. */
    fun lookupFailureMessage(message: String, failure: Throwable): String =
        lookupFailure(failure)?.let { "$message: ${it.message}" } ?: message

    /** Whether [failure] or one of its causes is a failed lookup of an [EncryptedDns]. */
    fun isLookupFailure(failure: Throwable): Boolean = lookupFailure(failure) != null

    private fun lookupFailure(failure: Throwable): EncryptedDnsException? =
        causes(failure).filterIsInstance<EncryptedDnsException>().firstOrNull()

    private fun isPlatformWithoutTls13(failure: Throwable): Boolean {
        val text = failure.message ?: return false
        return when (failure) {
            // OkHttp also uses this type for refused cleartext, and lists the
            // protocols the socket does have.
            is UnknownServiceException ->
                text.startsWith("Unable to find acceptable protocols") &&
                    TLS_1_3 !in text.substringAfter("supported protocols=", TLS_1_3)
            is DaneTlsaException -> text.startsWith("DNS-over-TLS needs TLS 1.3")
            else -> false
        }
    }

    /** Whether [failure] or one of its causes is a certificate that was not accepted. */
    fun isCertificateFailure(failure: Throwable): Boolean =
        causes(failure).any { it is GeneralSecurityException || it is SSLPeerUnverifiedException }

    /** Whether [failure] or one of its causes is a server's refusal of TLS 1.3. */
    fun isServerWithoutTls13(failure: Throwable): Boolean = causes(failure).any { cause ->
        cause is SSLException && SERVER_REFUSALS.any { it in cause.message.orEmpty() }
    }

    private fun causes(failure: Throwable): Sequence<Throwable> =
        generateSequence(failure) { it.cause }.take(MAX_CAUSE_DEPTH)
}
