// SPDX-License-Identifier: AGPL-3.0-only
package com.automatethethings.xkey.tlsproof

import java.net.Socket
import java.security.KeyPairGenerator
import java.security.Principal
import java.security.PrivateKey
import java.security.Signature
import java.security.cert.CertificateException
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLEngine
import javax.net.ssl.SSLSocket
import javax.net.ssl.X509ExtendedKeyManager
import javax.net.ssl.X509ExtendedTrustManager

/** What one end proves itself with. */
class Identity(val key: PrivateKey, val chain: List<X509Certificate>) {
    val spki: ByteArray get() = chain[0].publicKey.encoded

    companion object {
        /** A P-256 key in memory with a certificate it signed itself: the end whose key is not under test. */
        fun inMemory(): Identity {
            val pair = KeyPairGenerator.getInstance("EC").run {
                initialize(ECGenParameterSpec("secp256r1"))
                generateKeyPair()
            }
            val certificate = Certificates.issue(pair.public, "tlsproof peer", "tlsproof peer") { body ->
                Signature.getInstance("SHA256withECDSA").run {
                    initSign(pair.private)
                    update(body)
                    sign()
                }
            }
            return Identity(pair.private, listOf(certificate))
        }
    }
}

/** TLS 1.3 with a certificate from both ends. */
object Tls {
    private val PROTOCOLS = arrayOf("TLSv1.3")

    // A client engine looks a session up by this name; it is never resolved.
    private const val PEER_NAME = "tlsproof.invalid"
    private const val PEER_PORT = 443

    /**
     * [peerSpkiHash] is the SHA-256 of the one peer key that is accepted. Null
     * takes any peer that has a certificate: the proof then measures a connection
     * whose peer nobody checked, and sends nothing but test lines over it.
     */
    fun context(own: Identity, peerSpkiHash: ByteArray?): SSLContext =
        SSLContext.getInstance("TLSv1.3").apply { init(arrayOf(OneKey(own)), arrayOf(OnePeer(peerSpkiHash)), null) }

    fun engine(context: SSLContext, client: Boolean): SSLEngine =
        context.createSSLEngine(PEER_NAME, PEER_PORT).apply {
            useClientMode = client
            enabledProtocols = PROTOCOLS
            if (!client) needClientAuth = true
        }

    /** An SSLSocket over the connected socket [plain]. */
    fun socket(context: SSLContext, plain: Socket, client: Boolean): SSLSocket =
        (context.socketFactory.createSocket(plain, PEER_NAME, PEER_PORT, true) as SSLSocket).apply {
            useClientMode = client
            enabledProtocols = PROTOCOLS
            if (!client) needClientAuth = true
        }

    /** Offers its one key for every EC key type and leaves the rest to the platform. */
    private class OneKey(private val own: Identity) : X509ExtendedKeyManager() {
        private fun alias(types: Array<out String>?) = ALIAS.takeIf { types.orEmpty().any { it.startsWith("EC") } }

        override fun getPrivateKey(alias: String?): PrivateKey = own.key
        override fun getCertificateChain(alias: String?): Array<X509Certificate> = own.chain.toTypedArray()
        override fun getClientAliases(type: String?, issuers: Array<out Principal>?) = arrayOf(ALIAS)
        override fun getServerAliases(type: String?, issuers: Array<out Principal>?) = arrayOf(ALIAS)
        override fun chooseClientAlias(types: Array<out String>?, issuers: Array<out Principal>?, socket: Socket?) =
            alias(types)

        override fun chooseServerAlias(type: String?, issuers: Array<out Principal>?, socket: Socket?) =
            alias(type?.let { arrayOf(it) })

        override fun chooseEngineClientAlias(
            types: Array<out String>?, issuers: Array<out Principal>?, engine: SSLEngine?
        ) = alias(types)

        override fun chooseEngineServerAlias(type: String?, issuers: Array<out Principal>?, engine: SSLEngine?) =
            alias(type?.let { arrayOf(it) })
    }

    private class OnePeer(private val spkiHash: ByteArray?) : X509ExtendedTrustManager() {
        private fun check(chain: Array<out X509Certificate>?) {
            val key = chain?.firstOrNull()?.publicKey ?: throw CertificateException("the peer sent no certificate")
            if (spkiHash != null && !Exporters.sha256(key.encoded).contentEquals(spkiHash)) {
                throw CertificateException("the peer's key is not the expected one")
            }
        }

        override fun checkClientTrusted(chain: Array<out X509Certificate>?, type: String?) = check(chain)
        override fun checkServerTrusted(chain: Array<out X509Certificate>?, type: String?) = check(chain)
        override fun checkClientTrusted(chain: Array<out X509Certificate>?, type: String?, socket: Socket?) =
            check(chain)

        override fun checkServerTrusted(chain: Array<out X509Certificate>?, type: String?, socket: Socket?) =
            check(chain)

        override fun checkClientTrusted(chain: Array<out X509Certificate>?, type: String?, engine: SSLEngine?) =
            check(chain)

        override fun checkServerTrusted(chain: Array<out X509Certificate>?, type: String?, engine: SSLEngine?) =
            check(chain)

        override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
    }

    private const val ALIAS = "own"
}
