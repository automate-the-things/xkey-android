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

import android.content.Context
import android.util.Log
import com.automatethethings.xkey.bootstrap.TlsPolicy.narrowedToTls13
import com.automatethethings.xkey.bootstrap.TlsPolicy.tls13Only
import com.automatethethings.xkey.ble.X25519
import com.automatethethings.xkey.settings.BootstrapMethod
import com.automatethethings.xkey.settings.BootstrapSettingsData
import com.automatethethings.xkey.truststore.PemCertificates
import com.automatethethings.xkey.truststore.parsePemCertificates
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import okhttp3.Dns
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.Response
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.IOException
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.SocketTimeoutException
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.cert.X509Certificate
import java.util.Base64
import java.util.concurrent.TimeUnit
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec
import javax.net.ssl.SSLContext
import javax.net.ssl.TrustManager
import javax.net.ssl.X509TrustManager

/**
 * Client for fetching CA certificate bundles using secure bootstrap mechanisms.
 *
 * This client implements the same trust mechanisms as go-xkms's SDK bootstrap
 * service, supporting multiple verification methods in priority order:
 *
 * 1. **DANE**: DNS-based Authentication of Named Entities using TLSA records
 * 2. **Noise**: Noise_NK protocol with pre-shared server public key
 * 3. **SPKI**: SPKI-pinned TLS verification
 * 4. **Direct**: Standard HTTPS with system trust store
 *
 * Example usage:
 * ```kotlin
 * val settings = BootstrapSettingsData(
 *     autoBootstrap = true,
 *     noiseEnabled = true,
 *     noiseConfig = NoiseConfig(
 *         serverAddress = "kms.example.com:8445",
 *         serverStaticKey = "0102030405..." // 64 hex chars
 *     )
 * )
 * val client = BootstrapClient(settings, context)
 * val result = client.fetchCABundle()
 * println("Fetched ${result.certificates.size} certificates via ${result.method}")
 * ```
 *
 * @property settings The bootstrap configuration.
 * @param httpClient The client for the HTTPS connections. Its TLS connections are
 *   restricted to TLS 1.3 ([TlsPolicy]); the rest of it is used as supplied.
 * @param lookup Every method uses it for every name, in place of [httpClient]'s own.
 *   All lookups of one method share the method's time limit. A lookup that fails
 *   ends the whole download: the name is not looked up in another way, and
 *   [fetchCABundle] tries no other method. DANE runs with the lookup over TLS only.
 *   Without a lookup the names are looked up by [httpClient], and DANE does not run.
 */
class BootstrapClient internal constructor(
    private val settings: BootstrapSettingsData,
    httpClient: OkHttpClient,
    private val lookup: NameLookup? = null
) {
    /** A client that looks names up as [settings] say; [context] tells the phone's Private DNS server. */
    constructor(settings: BootstrapSettingsData, context: Context) :
        this(settings, defaultHttpClient(settings.timeoutSeconds), NameLookup.of(settings, context))

    /**
     * Narrowed here, so that no path can use the client as it was supplied. The
     * DANE and SPKI clients are built from it and inherit its connection specs.
     */
    private val httpClient: OkHttpClient = httpClient.narrowedToTls13()

    /** What one method uses to reach the network, until [deadline]. */
    private class Run(val httpClient: OkHttpClient, val dns: Dns?, val deadline: Deadline)

    private fun startRun(limitMs: Long): Run {
        val dns = lookup?.forOneRun(limitMs)
        return Run(httpClient.lookingUpThrough(dns), dns, Deadline.after(limitMs))
    }

    companion object {
        private const val TAG = "BootstrapClient"
        private const val BOOTSTRAP_PATH = "/v1/ca/bootstrap"
        private const val MAX_RESPONSE_SIZE = 1 * 1024 * 1024 // 1 MB
        private const val READ_CHUNK_SIZE = 8192
        private const val FRAME_HEADER_SIZE = 2
        private const val MAX_FRAME_SIZE = 65535
        private const val KEY_SIZE = 32
        private const val TAG_SIZE = 16
        private const val MAX_CAUSE_DEPTH = 16

        /**
         * Upper bound on certificates accepted from a bootstrap bundle. A trust
         * bundle is a handful of anchors; anything larger is a hostile endpoint
         * trying to make the client parse certificates indefinitely.
         */
        internal const val MAX_BUNDLE_CERTIFICATES = 64

        /** The client the app uses: TLS 1.3 only ([TlsPolicy]). */
        internal fun defaultHttpClient(timeoutSeconds: Int): OkHttpClient {
            return OkHttpClient.Builder()
                .tls13Only()
                .connectTimeout(timeoutSeconds.toLong(), TimeUnit.SECONDS)
                .readTimeout(timeoutSeconds.toLong(), TimeUnit.SECONDS)
                .writeTimeout(timeoutSeconds.toLong(), TimeUnit.SECONDS)
                .build()
        }

        /**
         * Parses every PEM certificate block in [pemData]. Bundles declaring
         * more than [maxCertificates] blocks are rejected before any parsing
         * work is done; blocks that fail to decode are counted, and callers
         * treat a result without a certificate as a failure.
         */
        internal fun parsePemBundle(
            pemData: ByteArray,
            maxCertificates: Int = MAX_BUNDLE_CERTIFICATES
        ): PemCertificates = parsePemCertificates(String(pemData, Charsets.UTF_8)) { blocks ->
            if (blocks > maxCertificates) {
                throw CertificateParseException(
                    "bundle contains $blocks certificates, limit is $maxCertificates"
                )
            }
        }
    }

    /**
     * Fetch CA bundle using auto-bootstrap mechanism.
     *
     * Tries each enabled bootstrap method in priority order (DANE, Noise, SPKI, Direct)
     * and returns the first successful result. If all methods fail, throws
     * [BootstrapFailedException] containing errors from all attempts.
     *
     * A failed lookup of the [NameLookup], also of a name that does not exist,
     * ends the download with a [BootstrapFailedException] of the attempts so far:
     * another method would ask again, or go on without the answer. If methods
     * were left over, the exception says so and not that all methods failed.
     *
     * @return The CA bundle result from the first successful method.
     * @throws NoMethodsConfiguredException If no methods are enabled.
     * @throws BootstrapFailedException If all methods fail, or a lookup does.
     */
    suspend fun fetchCABundle(): CABundleResult = withContext(Dispatchers.IO) {
        val enabledMethods = settings.getEnabledMethods()
        if (enabledMethods.isEmpty()) {
            throw NoMethodsConfiguredException()
        }

        val attempts = mutableListOf<MethodAttemptError>()

        for (method in enabledMethods) {
            try {
                Log.i(TAG, "Attempting bootstrap method: $method")
                val result = fetchWithMethod(method)
                Log.i(TAG, "Bootstrap succeeded with method: $method")
                return@withContext result
            } catch (e: Exception) {
                Log.w(TAG, "Bootstrap method $method failed: ${e.message}")
                attempts.add(MethodAttemptError(method, e))
                if (lookup != null && TlsPolicy.isLookupFailure(e)) {
                    throw BootstrapFailedException(
                        attempts,
                        lookupEndedDownload = attempts.size < enabledMethods.size
                    )
                }
            }
        }

        throw BootstrapFailedException(attempts)
    }

    /**
     * Fetch CA bundle using a specific bootstrap method.
     *
     * @param method The bootstrap method to use.
     * @return The CA bundle result.
     * @throws BootstrapException If the fetch fails.
     * @throws NameLookupException If the stored DNS servers cannot be read.
     */
    suspend fun fetchWithMethod(method: BootstrapMethod): CABundleResult = withContext(Dispatchers.IO) {
        val timeoutMillis = settings.timeoutSeconds * 1000L

        withTimeout(timeoutMillis) {
            val run = startRun(timeoutMillis)
            when (method) {
                BootstrapMethod.DANE -> fetchWithDANE(run)
                BootstrapMethod.NOISE -> fetchWithNoise(run)
                BootstrapMethod.SPKI -> fetchWithSPKI(run)
                BootstrapMethod.DIRECT -> fetchWithDirect(run)
            }
        }
    }

    /**
     * Fetch CA bundle using DANE/TLSA verification (RFC 6698/7671).
     *
     * Resolves TLSA records for `_<port>._tcp.<host>` through the lookup over
     * TLS (optionally requiring the DNSSEC AD flag), which also gives the
     * address of the host, and fetches the bundle over TLS whose sole
     * certificate verification is DANE validation of the presented chain.
     * Records that came in clear text could be anybody's, and the phone's
     * resolver gives none, so without the lookup over TLS nothing is asked and
     * no connection is made. The verification is the same custom-verifier
     * pattern and policy as go-xkms/go-truststrap
     * (`NewVerifiedTLSConfigFromRecords`): DANE-EE (usage 3) matches the leaf
     * with no name check; DANE-TA (usage 2) requires the anchor in the chain,
     * PKIX validation, and a hostname check.
     */
    private suspend fun fetchWithDANE(run: Run): CABundleResult = withContext(Dispatchers.IO) {
        val config = settings.daneConfig
        if (config.serverUrl.isBlank()) {
            throw DANEException("DANE server URL not configured")
        }

        val url = normalizeUrl(config.serverUrl) + BOOTSTRAP_PATH
        val parsedUrl = try {
            java.net.URL(if ("://" in url) url else "https://$url")
        } catch (e: Exception) {
            throw DANEException("Invalid DANE server URL: ${config.serverUrl}", e)
        }
        val host = parsedUrl.host
        val port = if (parsedUrl.port > 0) parsedUrl.port else 443

        val dns = run.dns as? EncryptedDns ?: throw DANEException(
            "DANE needs DNS over TLS, which the setting \"Name lookup\" does not use now"
        )

        val records = try {
            DnsTlsaResolver(dns, config.requireDnssec).lookupTlsa(host, port)
        } catch (e: Exception) {
            throw DANEException(
                TlsPolicy.failureMessage("TLSA lookup failed for $host:$port", e, server = "the DNS server"),
                e
            )
        }
        Log.i(TAG, "DANE: resolved ${records.size} TLSA record(s) for _$port._tcp.$host")

        val daneClient = createDaneHttpClient(run.httpClient, records, host)

        val request = Request.Builder()
            .url(url)
            .get()
            .build()

        val response = try {
            daneClient.newCall(request).execute()
        } catch (e: Exception) {
            throw DANEException(TlsPolicy.failureMessage("Network error fetching from $url", e), e)
        }

        response.use { resp ->
            if (!resp.isSuccessful) {
                throw DANEException("HTTP ${resp.code} from $url")
            }

            val body = readBoundedBody(resp) { DANEException("$it from $url") }

            val parsed = parsePEMCertificates(body)
            if (parsed.certificates.isEmpty()) {
                throw DANEException("No valid certificates in response")
            }

            CABundleResult(
                bundlePEM = body,
                certificates = parsed.certificates.map { it.encoded },
                method = BootstrapMethod.DANE,
                malformed = parsed.malformed
            )
        }
    }

    /**
     * Fetch CA bundle using Noise_NK protocol.
     *
     * Uses the Noise protocol with a pre-shared server public key for encrypted
     * CA bundle retrieval. The handshake pattern is Noise_NK:
     *   -> e (initiator sends ephemeral)
     *   <- e, ee (responder sends ephemeral, performs DH)
     */
    private suspend fun fetchWithNoise(run: Run): CABundleResult = withContext(Dispatchers.IO) {
        val config = settings.noiseConfig
        if (config.serverAddress.isBlank()) {
            throw NoiseBootstrapException("Noise server address not configured")
        }
        if (config.serverStaticKey.isBlank()) {
            throw NoiseBootstrapException("Noise server static key not configured")
        }

        val serverKey = try {
            hexToBytes(config.serverStaticKey)
        } catch (e: Exception) {
            throw NoiseBootstrapException("Invalid server static key: ${e.message}", e)
        }

        if (serverKey.size != KEY_SIZE) {
            throw NoiseBootstrapException(
                "Server static key must be $KEY_SIZE bytes, got ${serverKey.size}"
            )
        }

        // Parse host:port
        val parts = config.serverAddress.split(":")
        if (parts.size != 2) {
            throw NoiseBootstrapException("Invalid server address format: ${config.serverAddress}")
        }
        val host = parts[0]
        val port = parts[1].toIntOrNull()
            ?: throw NoiseBootstrapException("Invalid port: ${parts[1]}")

        // Create socket and perform Noise_NK handshake
        val socket = try {
            val connected = if (run.dns != null) {
                connectToFirst(run.dns.lookup(host), port, run.deadline)
            } else {
                Socket(host, port)
            }
            connected.apply { soTimeout = settings.timeoutSeconds * 1000 }
        } catch (e: Exception) {
            throw NoiseBootstrapException(
                TlsPolicy.lookupFailureMessage("Failed to connect to $host:$port", e),
                e
            )
        }

        try {
            val session = NoiseNKSession(serverKey)
            val dataIn = DataInputStream(socket.getInputStream())
            val dataOut = DataOutputStream(socket.getOutputStream())

            // NK Handshake: initiator sends (e)
            val msg1 = session.createHandshakeMessage1()
            writeFrame(dataOut, msg1)

            // Read server response (e, ee)
            val msg2 = readFrame(dataIn)
            session.processHandshakeMessage2(msg2)

            // Send CA bundle request
            val request = JSONObject().apply {
                put("method", "get_ca_bundle")
            }
            val encryptedRequest = session.encrypt(request.toString().toByteArray())
            writeFrame(dataOut, encryptedRequest)

            // Read response
            val encryptedResponse = readFrame(dataIn)
            val responseBytes = session.decrypt(encryptedResponse)
            val response = JSONObject(String(responseBytes))

            if (response.has("error") && response.getString("error").isNotEmpty()) {
                throw NoiseBootstrapException("Server error: ${response.getString("error")}")
            }

            val bundlePEM = response.optString("bundle_pem", "")
            val certsArray = response.optJSONArray("certificates")

            val derCerts = mutableListOf<ByteArray>()
            var malformed = 0
            if (certsArray != null) {
                if (certsArray.length() > MAX_BUNDLE_CERTIFICATES) {
                    throw NoiseBootstrapException(
                        "Bundle contains ${certsArray.length()} certificates, " +
                            "limit is $MAX_BUNDLE_CERTIFICATES"
                    )
                }
                for (i in 0 until certsArray.length()) {
                    val certB64 = certsArray.getString(i)
                    try {
                        derCerts.add(Base64.getDecoder().decode(certB64))
                    } catch (e: Exception) {
                        malformed++
                        Log.w(TAG, "Skipping malformed certificate at index $i")
                    }
                }
            }

            CABundleResult(
                bundlePEM = bundlePEM.toByteArray(),
                certificates = derCerts,
                method = BootstrapMethod.NOISE,
                malformed = malformed
            )
        } catch (e: BootstrapException) {
            throw e
        } catch (e: kotlin.coroutines.cancellation.CancellationException) {
            throw e
        } catch (e: Exception) {
            // A tampered or truncated exchange surfaces from the AEAD, the
            // stream or the JSON parser; report it as the method's failure.
            throw NoiseBootstrapException(
                "Noise exchange with $host:$port failed: ${e.javaClass.simpleName}",
                e
            )
        } finally {
            socket.close()
        }
    }

    /**
     * Connects to the first of [addresses] that accepts, giving each a share of
     * the time that is left.
     */
    private fun connectToFirst(addresses: List<InetAddress>, port: Int, deadline: Deadline): Socket {
        var failure: IOException? = null
        addresses.forEachIndexed { index, address ->
            val remainingMs = deadline.remainingMs()
            if (remainingMs == 0) throw SocketTimeoutException("no time was left to connect")
            val endpoint = InetSocketAddress(address, port)
            val socket = Socket()
            try {
                socket.connect(endpoint, (remainingMs / (addresses.size - index)).coerceAtLeast(1))
                return socket
            } catch (e: IOException) {
                socket.close()
                failure?.let(e::addSuppressed)
                failure = e
            }
        }
        throw failure ?: IOException("no address to connect to")
    }

    /**
     * Fetch CA bundle using SPKI-pinned TLS.
     *
     * Verifies the server certificate against a SHA-256 hash of its
     * Subject Public Key Info (SPKI).
     */
    private suspend fun fetchWithSPKI(run: Run): CABundleResult = withContext(Dispatchers.IO) {
        val config = settings.spkiConfig
        if (config.serverUrl.isBlank()) {
            throw SPKIException("", "SPKI server URL not configured")
        }
        if (config.spkiPinSha256.isBlank()) {
            throw SPKIException("", "SPKI pin not configured")
        }

        val expectedPin = config.spkiPinSha256.lowercase()
        if (expectedPin.length != 64) {
            throw BootstrapConfigException("SPKI pin must be 64 hex characters (SHA-256)")
        }

        val pinnedClient = createSPKIPinnedHttpClient(run.httpClient, expectedPin)
        val url = normalizeUrl(config.serverUrl) + BOOTSTRAP_PATH

        val request = Request.Builder()
            .url(url)
            .get()
            .build()

        val response = try {
            pinnedClient.newCall(request).execute()
        } catch (e: SPKIException) {
            throw e
        } catch (e: Exception) {
            // The TLS stack wraps the trust manager's SPKIException (JSSE in an
            // SSLException), so look for it before reporting a transport failure.
            generateSequence(e.cause) { it.cause }
                .take(MAX_CAUSE_DEPTH)
                .filterIsInstance<SPKIException>()
                .firstOrNull()
                ?.let { throw it }
            throw DirectException(TlsPolicy.failureMessage("SPKI fetch failed from $url", e), cause = e)
        }

        response.use { resp ->
            if (!resp.isSuccessful) {
                throw DirectException("HTTP error", resp.code)
            }

            val body = readBoundedBody(resp) { DirectException("$it from $url") }

            val parsed = parsePEMCertificates(body)
            if (parsed.certificates.isEmpty()) {
                throw CertificateParseException("No valid certificates in response")
            }

            CABundleResult(
                bundlePEM = body,
                certificates = parsed.certificates.map { it.encoded },
                method = BootstrapMethod.SPKI,
                malformed = parsed.malformed
            )
        }
    }

    /**
     * Fetch CA bundle using direct HTTPS with system trust store.
     *
     * This is the fallback method that uses standard HTTPS verification.
     */
    private suspend fun fetchWithDirect(run: Run): CABundleResult = withContext(Dispatchers.IO) {
        val config = settings.directConfig
        if (config.serverUrl.isBlank()) {
            throw DirectException("Direct server URL not configured")
        }

        val url = normalizeUrl(config.serverUrl) + BOOTSTRAP_PATH

        val request = Request.Builder()
            .url(url)
            .get()
            .build()

        val response = try {
            run.httpClient.newCall(request).execute()
        } catch (e: Exception) {
            throw DirectException(TlsPolicy.failureMessage("Network error fetching from $url", e), cause = e)
        }

        response.use { resp ->
            if (!resp.isSuccessful) {
                throw DirectException("Server returned error", resp.code)
            }

            val body = readBoundedBody(resp) { DirectException("$it from $url") }

            val parsed = parsePEMCertificates(body)
            if (parsed.certificates.isEmpty()) {
                throw CertificateParseException("No valid certificates in response")
            }

            CABundleResult(
                bundlePEM = body,
                certificates = parsed.certificates.map { it.encoded },
                method = BootstrapMethod.DIRECT,
                malformed = parsed.malformed
            )
        }
    }

    /**
     * Reads the response body, refusing to buffer more than [MAX_RESPONSE_SIZE]
     * bytes so a hostile bootstrap endpoint cannot exhaust memory. The limit is
     * applied to the decoded stream, which also bounds a compressed reply.
     * [onError] supplies the method-specific failure to raise.
     */
    private fun readBoundedBody(
        response: Response,
        onError: (String) -> BootstrapException
    ): ByteArray {
        val stream = response.body?.byteStream() ?: throw onError("Empty response body")
        val buffer = ByteArrayOutputStream()
        val chunk = ByteArray(READ_CHUNK_SIZE)
        stream.use { input ->
            while (true) {
                val read = input.read(chunk)
                if (read < 0) break
                if (buffer.size() + read > MAX_RESPONSE_SIZE) {
                    throw onError("Response too large: exceeds $MAX_RESPONSE_SIZE bytes")
                }
                buffer.write(chunk, 0, read)
            }
        }
        if (buffer.size() == 0) throw onError("Empty response body")
        return buffer.toByteArray()
    }

    /**
     * Parse PEM-encoded certificates from raw bytes, bounded by
     * [MAX_BUNDLE_CERTIFICATES].
     */
    private fun parsePEMCertificates(pemData: ByteArray): PemCertificates {
        val parsed = parsePemBundle(pemData)
        if (parsed.malformed > 0) {
            Log.w(TAG, "Skipped ${parsed.malformed} malformed certificate(s) in bundle")
        }
        return parsed
    }

    /**
     * Create an OkHttpClient whose sole certificate verification is DANE/TLSA
     * validation of the presented chain. WebPKI hostname verification is
     * disabled because [DaneVerifier] applies the RFC 7671 name-check rules
     * itself (none for DANE-EE, PKIX + hostname for DANE-TA) — the same
     * custom-verifier pattern go-truststrap uses.
     */
    private fun createDaneHttpClient(
        base: OkHttpClient,
        records: List<TlsaRecord>,
        hostname: String
    ): OkHttpClient {
        val daneTrustManager = DaneVerifier.trustManager(records, hostname)
        val sslContext = SSLContext.getInstance("TLS")
        sslContext.init(null, arrayOf<TrustManager>(daneTrustManager), SecureRandom())
        return base.newBuilder()
            .sslSocketFactory(sslContext.socketFactory, daneTrustManager)
            .hostnameVerifier { _, _ -> true }
            .build()
    }

    /**
     * Create an OkHttpClient that verifies SPKI pin.
     */
    private fun createSPKIPinnedHttpClient(base: OkHttpClient, expectedPin: String): OkHttpClient {
        val spkiTrustManager = object : X509TrustManager {
            override fun checkClientTrusted(chain: Array<X509Certificate>, authType: String) {}

            override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String) {
                if (chain.isEmpty()) {
                    throw SPKIException(expectedPin)
                }

                // A pin on chain[i] counts only when the leaf really chains up to
                // it: the pinned certificate is public, so a server could
                // otherwise append it after a leaf of its own.
                for (index in chain.indices) {
                    if (computeSPKIPin(chain[index]) == expectedPin && leafChainsTo(chain, index)) {
                        return // Pin matched
                    }
                }

                throw SPKIException(expectedPin, computeSPKIPin(chain[0]))
            }

            override fun getAcceptedIssuers(): Array<X509Certificate> = arrayOf()
        }

        val sslContext = SSLContext.getInstance("TLS")
        sslContext.init(null, arrayOf<TrustManager>(spkiTrustManager), SecureRandom())

        return base.newBuilder()
            .sslSocketFactory(sslContext.socketFactory, spkiTrustManager)
            .build()
    }

    /**
     * Compute SHA-256 hash of certificate's SubjectPublicKeyInfo.
     */
    private fun computeSPKIPin(cert: X509Certificate): String {
        val spki = cert.publicKey.encoded
        val digest = MessageDigest.getInstance("SHA-256")
        val hash = digest.digest(spki)
        return bytesToHex(hash)
    }

    /**
     * True when every certificate from the leaf up to `chain[index]` names the
     * next one as its issuer and carries a signature that verifies under the
     * next one's key. A pin on the leaf itself (index 0) needs no signature.
     */
    private fun leafChainsTo(chain: Array<X509Certificate>, index: Int): Boolean {
        for (i in 0 until index) {
            val child = chain[i]
            val parent = chain[i + 1]
            if (child.issuerX500Principal != parent.subjectX500Principal) return false
            try {
                child.verify(parent.publicKey)
            } catch (_: Exception) {
                return false
            }
        }
        return true
    }

    /**
     * Normalize URL by removing trailing slash.
     */
    private fun normalizeUrl(url: String): String = url.trimEnd('/')

    /**
     * Write a length-prefixed frame to the output stream.
     */
    private fun writeFrame(out: DataOutputStream, data: ByteArray) {
        if (data.size > MAX_FRAME_SIZE) {
            throw NoiseBootstrapException("Frame too large: ${data.size} > $MAX_FRAME_SIZE")
        }
        out.writeShort(data.size)
        out.write(data)
        out.flush()
    }

    /**
     * Read a length-prefixed frame from the input stream.
     */
    private fun readFrame(input: DataInputStream): ByteArray {
        val length = input.readUnsignedShort()
        if (length > MAX_FRAME_SIZE) {
            throw NoiseBootstrapException("Frame too large: $length > $MAX_FRAME_SIZE")
        }
        val data = ByteArray(length)
        input.readFully(data)
        return data
    }

    /**
     * Convert hex string to byte array.
     */
    private fun hexToBytes(hex: String): ByteArray {
        val cleanHex = hex.replace(" ", "").lowercase()
        if (cleanHex.length % 2 != 0) {
            throw IllegalArgumentException("Hex string must have even length")
        }
        return ByteArray(cleanHex.length / 2) { i ->
            val index = i * 2
            cleanHex.substring(index, index + 2).toInt(16).toByte()
        }
    }

    /**
     * Convert byte array to hex string.
     */
    private fun bytesToHex(bytes: ByteArray): String {
        return bytes.joinToString("") { "%02x".format(it) }
    }

    /**
     * Noise_NK session for initiator (client) side.
     *
     * Implements the NK handshake pattern where the initiator knows
     * the responder's static public key beforehand:
     *   -> e (initiator sends ephemeral)
     *   <- e, ee (responder sends ephemeral, performs DH)
     */
    private inner class NoiseNKSession(private val serverStaticKey: ByteArray) {
        private val PROTOCOL_NAME = "Noise_NK_25519_ChaChaPoly_SHA256"

        private val secureRandom = SecureRandom()

        // Ephemeral keypair
        private var ephemeralPrivateKey: ByteArray = ByteArray(KEY_SIZE)
        private var ephemeralPublicKey: ByteArray = ByteArray(KEY_SIZE)

        // Symmetric state
        private var chainingKey: ByteArray = ByteArray(KEY_SIZE)
        private var handshakeHash: ByteArray = ByteArray(KEY_SIZE)
        private var encryptionKey: ByteArray? = null
        private var handshakeNonce: Long = 0

        // Transport keys
        private var sendKey: ByteArray? = null
        private var recvKey: ByteArray? = null
        private var sendNonce: Long = 0
        private var recvNonce: Long = 0

        init {
            initializeSymmetricState()
            generateEphemeralKey()
        }

        private fun initializeSymmetricState() {
            // h = SHA256(protocol_name) padded to 32 bytes
            val protocolBytes = PROTOCOL_NAME.toByteArray()
            if (protocolBytes.size <= KEY_SIZE) {
                handshakeHash = ByteArray(KEY_SIZE)
                System.arraycopy(protocolBytes, 0, handshakeHash, 0, protocolBytes.size)
            } else {
                handshakeHash = sha256(protocolBytes)
            }
            chainingKey = handshakeHash.copyOf()

            // MixHash(prologue) - empty prologue
            mixHash(ByteArray(0))

            // MixHash(server's static public key) - NK pattern pre-message
            mixHash(serverStaticKey)

            encryptionKey = ByteArray(KEY_SIZE)
            handshakeNonce = 0
        }

        private fun generateEphemeralKey() {
            ephemeralPrivateKey = ByteArray(KEY_SIZE).also { secureRandom.nextBytes(it) }
            // Clamp per X25519 spec
            ephemeralPrivateKey[0] = (ephemeralPrivateKey[0].toInt() and 248).toByte()
            ephemeralPrivateKey[31] = (ephemeralPrivateKey[31].toInt() and 127).toByte()
            ephemeralPrivateKey[31] = (ephemeralPrivateKey[31].toInt() or 64).toByte()
            ephemeralPublicKey = x25519ScalarMultBase(ephemeralPrivateKey)
        }

        /**
         * Create first handshake message: -> e, es
         */
        fun createHandshakeMessage1(): ByteArray {
            // Send ephemeral public key
            mixHash(ephemeralPublicKey)

            // es - DH(e, rs)
            val esSecret = x25519(ephemeralPrivateKey, serverStaticKey)
            mixKey(esSecret)

            return ephemeralPublicKey.copyOf()
        }

        /**
         * Process second handshake message: <- e, ee
         */
        fun processHandshakeMessage2(message: ByteArray) {
            if (message.size < KEY_SIZE) {
                throw NoiseBootstrapException("Message too short: ${message.size}")
            }

            // Extract server ephemeral key
            val serverEphemeralKey = message.copyOfRange(0, KEY_SIZE)
            mixHash(serverEphemeralKey)

            // ee - DH(e, re)
            val eeSecret = x25519(ephemeralPrivateKey, serverEphemeralKey)
            mixKey(eeSecret)

            // Decrypt empty payload if present (may have auth tag)
            if (message.size > KEY_SIZE) {
                val encryptedPayload = message.copyOfRange(KEY_SIZE, message.size)
                decryptAndHash(encryptedPayload)
            }

            // Split into transport keys
            splitSymmetricState()
        }

        fun encrypt(plaintext: ByteArray): ByteArray {
            val key = sendKey ?: throw NoiseBootstrapException("Session not established")
            val nonce = createNonce(sendNonce++)
            return chacha20Poly1305Encrypt(key, nonce, plaintext, ByteArray(0))
        }

        fun decrypt(ciphertext: ByteArray): ByteArray {
            val key = recvKey ?: throw NoiseBootstrapException("Session not established")
            val nonce = createNonce(recvNonce++)
            return chacha20Poly1305Decrypt(key, nonce, ciphertext, ByteArray(0))
        }

        private fun mixHash(data: ByteArray) {
            val digest = MessageDigest.getInstance("SHA-256")
            digest.update(handshakeHash)
            digest.update(data)
            handshakeHash = digest.digest()
        }

        private fun mixKey(inputKeyMaterial: ByteArray) {
            val (ck, k) = hkdf2(chainingKey, inputKeyMaterial)
            chainingKey = ck
            encryptionKey = k
            handshakeNonce = 0
        }

        private fun decryptAndHash(ciphertext: ByteArray): ByteArray {
            val nonce = createNonce(handshakeNonce)
            val key = encryptionKey ?: throw NoiseBootstrapException("No encryption key")
            val plaintext = chacha20Poly1305Decrypt(key, nonce, ciphertext, handshakeHash)
            mixHash(ciphertext)
            handshakeNonce++
            return plaintext
        }

        private fun splitSymmetricState() {
            val (k1, k2) = hkdf2(chainingKey, ByteArray(0))
            // Initiator: k1 for sending, k2 for receiving
            sendKey = k1
            recvKey = k2
            sendNonce = 0
            recvNonce = 0
        }

        private fun sha256(data: ByteArray): ByteArray {
            return MessageDigest.getInstance("SHA-256").digest(data)
        }

        private fun hkdf2(salt: ByteArray, ikm: ByteArray): Pair<ByteArray, ByteArray> {
            val mac = Mac.getInstance("HmacSHA256")
            mac.init(SecretKeySpec(salt, "HmacSHA256"))
            val prk = mac.doFinal(ikm)

            mac.init(SecretKeySpec(prk, "HmacSHA256"))
            mac.update(byteArrayOf(0x01))
            val t1 = mac.doFinal()

            mac.init(SecretKeySpec(prk, "HmacSHA256"))
            mac.update(t1)
            mac.update(byteArrayOf(0x02))
            val t2 = mac.doFinal()

            return Pair(t1, t2)
        }

        private fun createNonce(n: Long): ByteArray {
            return ByteBuffer.allocate(12)
                .order(ByteOrder.LITTLE_ENDIAN)
                .putInt(0)
                .putLong(n)
                .array()
        }

        private fun x25519ScalarMultBase(scalar: ByteArray): ByteArray = X25519.scalarMultBase(scalar)

        /** DH through the shared helper, which refuses an all-zero result. */
        private fun x25519(privateKey: ByteArray, publicKey: ByteArray): ByteArray =
            X25519.dh(privateKey, publicKey)

        private fun chacha20Poly1305Encrypt(
            key: ByteArray,
            nonce: ByteArray,
            plaintext: ByteArray,
            aad: ByteArray
        ): ByteArray {
            val cipher = Cipher.getInstance("ChaCha20-Poly1305")
            val keySpec = SecretKeySpec(key, "ChaCha20")
            val ivSpec = IvParameterSpec(nonce)
            cipher.init(Cipher.ENCRYPT_MODE, keySpec, ivSpec)
            cipher.updateAAD(aad)
            return cipher.doFinal(plaintext)
        }

        private fun chacha20Poly1305Decrypt(
            key: ByteArray,
            nonce: ByteArray,
            ciphertext: ByteArray,
            aad: ByteArray
        ): ByteArray {
            val cipher = Cipher.getInstance("ChaCha20-Poly1305")
            val keySpec = SecretKeySpec(key, "ChaCha20")
            val ivSpec = IvParameterSpec(nonce)
            cipher.init(Cipher.DECRYPT_MODE, keySpec, ivSpec)
            cipher.updateAAD(aad)
            return cipher.doFinal(ciphertext)
        }
    }
}
