// SPDX-License-Identifier: AGPL-3.0-only
package com.automatethethings.xkey.tlsproof

import android.net.ssl.SSLEngines
import android.net.ssl.SSLSockets
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.SecureRandom
import java.security.Signature
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec
import javax.net.ssl.SSLEngine
import javax.net.ssl.SSLSocket

object PlatformExporters : ExporterSource {
    override fun supports(engine: SSLEngine) = SSLEngines.isSupportedEngine(engine)
    override fun of(engine: SSLEngine): Exporter =
        { label, context, length -> SSLEngines.exportKeyingMaterial(engine, label, context, length) }

    override fun of(socket: SSLSocket): Exporter =
        { label, context, length -> SSLSockets.exportKeyingMaterial(socket, label, context, length) }
}

/** How a key under test is made. */
class KeySetting(
    val curve: String, val strongBox: Boolean, val purposes: Int, val allowDigests: KeyGenParameterSpec.Builder.() -> Unit
) {
    /** The digests as the finished specification names them. */
    private val digests =
        KeyGenParameterSpec.Builder("names only", purposes).apply(allowDigests).build().digests.toList()

    fun fields(): Map<String, Any> = mapOf(
        "key_curve" to if (curve == P256) "P-256" else "P-384",
        "key_asked_location" to if (strongBox) "StrongBox" else "trusted environment",
        "key_purposes" to if (purposes == KeyProperties.PURPOSE_SIGN) "sign" else "sign and verify",
        "key_digests" to digests,
    )

    companion object {
        const val P256 = "secp256r1"
        private const val P384 = "secp384r1"

        private val DIGESTS = listOf<KeyGenParameterSpec.Builder.() -> Unit>(
            { setDigests(KeyProperties.DIGEST_SHA256) },
            { setDigests(KeyProperties.DIGEST_SHA384) },
            { setDigests(KeyProperties.DIGEST_SHA256, KeyProperties.DIGEST_SHA384, KeyProperties.DIGEST_SHA512) },
            { setDigests(KeyProperties.DIGEST_NONE) },
            { setDigests(KeyProperties.DIGEST_NONE, KeyProperties.DIGEST_SHA256) },
        )

        val ALL: List<KeySetting> = listOf(P256, P384).flatMap { curve ->
            listOf(false, true).flatMap { strongBox ->
                listOf(KeyProperties.PURPOSE_SIGN, KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_VERIFY)
                    .flatMap { purposes -> DIGESTS.map { KeySetting(curve, strongBox, purposes, it) } }
            }
        }

        /** The setting of the runs that vary something else than the key. */
        val PLAIN = KeySetting(P256, false, KeyProperties.PURPOSE_SIGN, DIGESTS.last())
    }
}

/** A key pair in the Keystore with its attestation chain. */
class TestKey(val private: PrivateKey, val chain: List<X509Certificate>, val location: String, val challenge: ByteArray) {

    /** What [form] of certificate the key goes with. */
    fun identity(form: String): Identity = when (form) {
        ATTESTATION_CHAIN -> Identity(private, chain)
        else -> Identity(private, listOf(TestKeys.issue(chain[0])))
    }

    companion object {
        const val ONE_CERTIFICATE = "one certificate"
        const val ATTESTATION_CHAIN = "attestation chain"
        val FORMS = listOf(ONE_CERTIFICATE, ATTESTATION_CHAIN)
    }
}

/** The keys this app makes in the Keystore. Every alias starts with [PREFIX]. */
object TestKeys {
    private const val PREFIX = "tlsproof_"
    private const val ISSUER = PREFIX + "issuer"
    private const val ISSUER_NAME = "tlsproof issuer"
    private const val STORE = "AndroidKeyStore"
    private const val CHALLENGE_SIZE = 32

    private val store: KeyStore get() = KeyStore.getInstance(STORE).apply { load(null) }

    /** Deletes every key of this app, also those a crashed run left. Returns how many there were. */
    fun deleteAll(): Int {
        val store = store
        val left = store.aliases().toList().filter { it.startsWith(PREFIX) }
        left.forEach(store::deleteEntry)
        return left.size
    }

    fun delete(name: String) = store.deleteEntry(PREFIX + name)

    fun create(setting: KeySetting, name: String): TestKey =
        create(KeyProperties.KEY_ALGORITHM_EC, name, setting.purposes, setting.strongBox) {
            setAlgorithmParameterSpec(ECGenParameterSpec(setting.curve))
            apply(setting.allowDigests)
        }

    fun create(
        algorithm: String, name: String, purposes: Int, strongBox: Boolean, set: KeyGenParameterSpec.Builder.() -> Unit
    ): TestKey {
        val challenge = ByteArray(CHALLENGE_SIZE).also(SecureRandom()::nextBytes)
        val alias = PREFIX + name
        val pair = generate(
            algorithm,
            KeyGenParameterSpec.Builder(alias, purposes).apply(set)
                .setAttestationChallenge(challenge)
                .setUserAuthenticationRequired(false)
                .apply { if (strongBox) setIsStrongBoxBacked(true) }
                .build()
        )
        val chain = store.getCertificateChain(alias).map { it as X509Certificate }
        return TestKey(pair.private, chain, location(pair.private), challenge)
    }

    private fun generate(algorithm: String, spec: KeyGenParameterSpec): KeyPair =
        KeyPairGenerator.getInstance(algorithm, STORE).run {
            initialize(spec)
            generateKeyPair()
        }

    /** Where the key is, as the platform reports it for the key itself. */
    private fun location(key: PrivateKey): String {
        val info = KeyFactory.getInstance(key.algorithm, STORE).getKeySpec(key, KeyInfo::class.java)
        return when (val level = info.securityLevel) {
            KeyProperties.SECURITY_LEVEL_SOFTWARE -> "software"
            KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT -> "trusted environment"
            KeyProperties.SECURITY_LEVEL_STRONGBOX -> "StrongBox"
            KeyProperties.SECURITY_LEVEL_UNKNOWN_SECURE -> "secure, not known where"
            else -> "level $level"
        }
    }

    /** One certificate for the key in [leaf], signed by a second key of this app, which is made on first use. */
    @Synchronized
    fun issue(leaf: X509Certificate): X509Certificate {
        val issuer = store.getKey(ISSUER, null) as PrivateKey? ?: generate(
            KeyProperties.KEY_ALGORITHM_EC,
            KeyGenParameterSpec.Builder(ISSUER, KeyProperties.PURPOSE_SIGN)
                .setAlgorithmParameterSpec(ECGenParameterSpec(KeySetting.P256))
                .setDigests(KeyProperties.DIGEST_SHA256)
                .build()
        ).private
        return Certificates.issue(leaf.publicKey, "tlsproof", ISSUER_NAME) { sign("SHA256withECDSA", issuer, it) }
    }

    fun sign(algorithm: String, key: PrivateKey, data: ByteArray): ByteArray = Signature.getInstance(algorithm).run {
        initSign(key)
        update(data)
        sign()
    }

    /** SHA-256 of the SubjectPublicKeyInfo of the keys at https://android.googleapis.com/attestation/root. */
    private val GOOGLE_ROOTS = setOf(
        "feb2ea7551ee316ed4bb443c8293b884dbfdea40b603ee3e4f4a897e4580fbae",
        "3ee44512a1af2beb39c889490c60ea3f82e43f5d5a5532f5ab9419f676cd07ec",
        "448683040b314116a2de8d318812da1d14ee2102a661859d8a8750ab1e4234c1",
    )

    /** What the attestation chain of [key] shows. A value that could not be read is null. */
    fun describe(key: TestKey): Map<String, Any?> {
        val attestation = runCatching { Attestation.of(key.chain[0]) }.getOrNull()
        val root = Exporters.sha256(key.chain.last().publicKey.encoded).toHexString()
        return mapOf(
            "chain_sizes" to key.chain.map { it.encoded.size },
            "chain_signatures_verify" to runCatching {
                for ((child, issuer) in key.chain.zipWithNext()) child.verify(issuer.publicKey)
                true
            }.getOrElse { "not verified: ${ResultFile.errorText(it)}" },
            "chain_root" to key.chain.last().subjectX500Principal.name,
            "chain_root_spki_sha256" to root,
            "chain_ends_at_google_root" to (root in GOOGLE_ROOTS),
            "attestation_version" to attestation?.version,
            "attestation_level" to attestation?.attestationLevel,
            "attestation_key_level" to attestation?.keyLevel,
            "attestation_has_challenge" to attestation?.challenge?.contentEquals(key.challenge),
        )
    }
}
