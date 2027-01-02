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

import android.util.Log
import com.automatethethings.xkey.bootstrap.NameLookup
import com.automatethethings.xkey.bootstrap.NameLookupException
import com.automatethethings.xkey.bootstrap.TlsPolicy
import com.automatethethings.xkey.bootstrap.TlsPolicy.narrowedToTls13
import com.automatethethings.xkey.bootstrap.TlsPolicy.tls13Only
import com.automatethethings.xkey.bootstrap.lookingUpThrough
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.Response
import java.io.ByteArrayOutputStream
import java.security.cert.X509Certificate
import java.util.concurrent.TimeUnit

/**
 * Result of fetching a CA bundle from a remote server.
 *
 * @property pemBundle The raw PEM-encoded certificate chain bytes
 * @property certificates The parsed X509 certificates from the bundle
 * @property cacheControl The Cache-Control header value from the response, if present
 * @property malformed The number of certificate blocks in the bundle that do not parse
 */
data class CABundleResult(
    val pemBundle: ByteArray,
    val certificates: List<X509Certificate>,
    val cacheControl: String?,
    val malformed: Int = 0
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is CABundleResult) return false
        return pemBundle.contentEquals(other.pemBundle) &&
                certificates == other.certificates &&
                cacheControl == other.cacheControl &&
                malformed == other.malformed
    }

    override fun hashCode(): Int {
        var result = pemBundle.contentHashCode()
        result = 31 * result + certificates.hashCode()
        result = 31 * result + (cacheControl?.hashCode() ?: 0)
        result = 31 * result + malformed
        return result
    }
}

/**
 * Exception thrown when CA bundle fetching fails.
 *
 * @property message Description of the failure
 * @property cause The underlying exception that caused this failure, if any
 */
class CABundleFetchException(message: String, cause: Throwable? = null) : Exception(message, cause)

/**
 * Fetches CA certificate bundles from remote servers.
 *
 * This class provides functionality to retrieve PEM-encoded certificate chains
 * from CA servers compatible with go-xkms and go-trusted-ca endpoints.
 *
 * Compatible endpoints:
 * - go-xkms: GET /acme/ca-bundle or GET /v1/ca/bundle
 * - go-trusted-ca: GET /acme/ca-bundle
 *
 * The endpoints return PEM-encoded certificate chains with
 * Content-Type: application/pem-certificate-chain
 *
 * Limits, the same as `BootstrapClient` applies to `/v1/ca/bootstrap`:
 * - the response body is read up to [MAX_RESPONSE_SIZE] (1 MB), counted on
 *   the decoded stream so a compressed reply is bounded too;
 * - a bundle with more than [MAX_BUNDLE_CERTIFICATES] (64) certificate
 *   blocks is refused before any block is parsed.
 * Either failure raises [CABundleFetchException].
 *
 * Example usage:
 * ```kotlin
 * val fetcher = CABundleFetcher { NameLookup.of(settings, context) }
 * val result = fetcher.fetchBundle("https://ca.example.com")
 * result.certificates.forEach { cert ->
 *     println("Subject: ${cert.subjectDN}")
 * }
 * ```
 *
 * @param httpClient The OkHttpClient instance used for HTTP requests. Its TLS
 *   connections are restricted to TLS 1.3 ([TlsPolicy]); the rest of it is used
 *   as supplied.
 * @param lookup Gives the lookup to use for every name of one download, in
 *   place of [httpClient]'s own, or null to keep that. It is called once at the
 *   start of each download; if it throws, the download fails. A lookup that fails
 *   is the download's failure; the name is not looked up in another way.
 */
class CABundleFetcher internal constructor(
    httpClient: OkHttpClient,
    private val lookup: (suspend () -> NameLookup?)? = null
) {
    /** A fetcher that looks each name up as [lookup] says at the start of the download. */
    constructor(lookup: suspend () -> NameLookup) : this(defaultHttpClient(), lookup)

    /** Narrowed here, so that no path can use the client as it was supplied. */
    private val httpClient: OkHttpClient = httpClient.narrowedToTls13()

    companion object {
        /** The client the app uses: TLS 1.3 only ([TlsPolicy]). */
        internal fun defaultHttpClient(): OkHttpClient = OkHttpClient.Builder()
            .tls13Only()
            .connectTimeout(DEFAULT_TIMEOUT_SECONDS, TimeUnit.SECONDS)
            .readTimeout(DEFAULT_TIMEOUT_SECONDS, TimeUnit.SECONDS)
            .build()

        private const val TAG = "CABundleFetcher"
        private const val EXPECTED_CONTENT_TYPE = "application/pem-certificate-chain"
        private const val ENDPOINT_PATH = "/acme/ca-bundle"
        private const val DEFAULT_TIMEOUT_SECONDS = 30L
        private const val READ_CHUNK_SIZE = 8192

        // Same limits as BootstrapClient.MAX_RESPONSE_SIZE and
        // BootstrapClient.MAX_BUNDLE_CERTIFICATES: both endpoints serve a
        // trust bundle and get the same bounds.

        /** Largest decoded response body accepted, in bytes. */
        internal const val MAX_RESPONSE_SIZE = 1 * 1024 * 1024 // 1 MB

        /** Most certificate blocks accepted in one bundle. */
        internal const val MAX_BUNDLE_CERTIFICATES = 64
    }

    /**
     * Fetch CA bundle from the specified URL.
     *
     * This method performs a GET request to the CA bundle endpoint and parses
     * the returned PEM-encoded certificate chain into X509Certificate objects.
     *
     * @param baseUrl The base URL of the CA server (e.g., "https://ca.example.com")
     * @return CABundleResult containing the PEM bundle and parsed certificates
     * @throws CABundleFetchException if the fetch fails, response is invalid,
     *         or no valid certificates are found in the response
     */
    suspend fun fetchBundle(baseUrl: String): CABundleResult = withContext(Dispatchers.IO) {
        val url = normalizeUrl(baseUrl) + ENDPOINT_PATH

        val request = Request.Builder()
            .url(url)
            .get()
            .header("Accept", EXPECTED_CONTENT_TYPE)
            .build()

        val client = clientForOneDownload()
        val response = try {
            client.newCall(request).execute()
        } catch (e: Exception) {
            throw CABundleFetchException(
                TlsPolicy.failureMessage("Network error fetching CA bundle from $url", e),
                e
            )
        }

        response.use { resp ->
            if (!resp.isSuccessful) {
                throw CABundleFetchException(
                    "Failed to fetch CA bundle: HTTP ${resp.code} from $url"
                )
            }

            val contentType = resp.header("Content-Type")
            if (contentType != null && !contentType.startsWith(EXPECTED_CONTENT_TYPE)) {
                Log.w(TAG, "Unexpected Content-Type: $contentType (expected $EXPECTED_CONTENT_TYPE)")
            }

            val pemBundle = readBoundedBody(resp, url)

            val parsed = parsePEMBundle(pemBundle)
            if (parsed.certificates.isEmpty()) {
                throw CABundleFetchException("No valid certificates found in response from $url")
            }

            CABundleResult(
                pemBundle = pemBundle,
                certificates = parsed.certificates,
                cacheControl = resp.header("Cache-Control"),
                malformed = parsed.malformed
            )
        }
    }

    /** The client with the lookup to use, whose queries share one time limit. */
    private suspend fun clientForOneDownload(): OkHttpClient {
        val dns = try {
            lookup?.invoke()?.forOneRun(DEFAULT_TIMEOUT_SECONDS * 1000)
        } catch (e: CancellationException) {
            throw e
        } catch (e: NameLookupException) {
            throw CABundleFetchException("The CA bundle was not fetched: ${e.message}", e)
        } catch (e: Exception) {
            throw CABundleFetchException("The DNS servers to use could not be read", e)
        }
        return httpClient.lookingUpThrough(dns)
    }

    /**
     * Parses the certificates of [pemData]. A bundle declaring more than
     * [MAX_BUNDLE_CERTIFICATES] blocks is refused before any is parsed; blocks
     * that do not parse are logged and counted.
     *
     * @throws CABundleFetchException if the bundle has too many certificate blocks
     */
    private fun parsePEMBundle(pemData: ByteArray): PemCertificates {
        val parsed = parsePemCertificates(String(pemData, Charsets.UTF_8)) { blocks ->
            if (blocks > MAX_BUNDLE_CERTIFICATES) {
                throw CABundleFetchException(
                    "CA bundle contains $blocks certificates, limit is $MAX_BUNDLE_CERTIFICATES"
                )
            }
        }
        if (parsed.malformed > 0) {
            Log.w(TAG, "${parsed.malformed} certificate(s) in the bundle could not be parsed")
        }
        return parsed
    }

    /**
     * Reads the response body, refusing to buffer more than [MAX_RESPONSE_SIZE]
     * bytes so a hostile endpoint cannot exhaust memory. The limit is applied
     * to the decoded stream, which also bounds a compressed reply.
     *
     * @throws CABundleFetchException if the body is empty or too large
     */
    private fun readBoundedBody(response: Response, url: String): ByteArray {
        val stream = response.body?.byteStream()
            ?: throw CABundleFetchException("Empty response body from $url")
        val buffer = ByteArrayOutputStream()
        val chunk = ByteArray(READ_CHUNK_SIZE)
        stream.use { input ->
            while (true) {
                val read = input.read(chunk)
                if (read < 0) break
                if (buffer.size() + read > MAX_RESPONSE_SIZE) {
                    throw CABundleFetchException(
                        "CA bundle response too large: exceeds $MAX_RESPONSE_SIZE bytes from $url"
                    )
                }
                buffer.write(chunk, 0, read)
            }
        }
        if (buffer.size() == 0) throw CABundleFetchException("Empty response body from $url")
        return buffer.toByteArray()
    }

    /**
     * Normalize URL by removing trailing slash.
     *
     * @param url The URL to normalize
     * @return The normalized URL without trailing slash
     */
    private fun normalizeUrl(url: String): String {
        return url.trimEnd('/')
    }
}
