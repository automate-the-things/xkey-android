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
package com.automatethethings.xkey.ui

import android.security.keystore.KeyGenParameterSpec
import java.io.InputStream
import java.io.OutputStream
import java.security.Key
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.KeyPairGeneratorSpi
import java.security.KeyStoreSpi
import java.security.Provider
import java.security.SecureRandom
import java.security.Security
import java.security.cert.Certificate
import java.security.spec.AlgorithmParameterSpec
import java.util.Collections
import java.util.Date
import java.util.Enumeration
import java.util.concurrent.ConcurrentHashMap
import javax.crypto.KeyGenerator
import javax.crypto.KeyGeneratorSpi
import javax.crypto.SecretKey

/**
 * A software stand-in for the AndroidKeyStore provider, which the JVM lacks:
 * AES keys by alias, enough for the encrypted preferences the home screen
 * opens and for the app's own wrap keys. It enforces no key policy; it keeps
 * the spec each key was generated with in [specs] for a test to check.
 */
object FakeAndroidKeyStore {
    private const val NAME = "AndroidKeyStore"
    internal val keys: MutableMap<String, Key> = ConcurrentHashMap()

    /** The spec each alias was last generated with. */
    internal val specs: MutableMap<String, KeyGenParameterSpec> = ConcurrentHashMap()

    fun install() {
        // Security is shared by every Robolectric sandbox in the JVM; a provider
        // another sandbox loaded casts its specs to that sandbox's classes.
        val current = Security.getProvider(NAME)
        if (current != null && current.javaClass == FakeProvider::class.java) return
        if (current != null) Security.removeProvider(NAME)
        Security.addProvider(FakeProvider())
    }

    /** Forgets every key and spec. */
    fun clear() {
        keys.clear()
        specs.clear()
    }

    class FakeProvider : Provider(NAME, 1.0, "Software AndroidKeyStore for JVM tests") {
        init {
            put("KeyStore.$NAME", Store::class.java.name)
            put("KeyGenerator.AES", AesGenerator::class.java.name)
            put("KeyPairGenerator.RSA", RsaGenerator::class.java.name)
        }
    }

    class Store : KeyStoreSpi() {
        override fun engineGetKey(alias: String, password: CharArray?): Key? = keys[alias]
        override fun engineGetCertificateChain(alias: String): Array<Certificate>? = null
        override fun engineGetCertificate(alias: String): Certificate? = null
        override fun engineGetCreationDate(alias: String): Date? = if (alias in keys) Date(0) else null
        override fun engineSetKeyEntry(alias: String, key: Key, password: CharArray?, chain: Array<Certificate>?) {
            keys[alias] = key
        }
        override fun engineSetKeyEntry(alias: String, key: ByteArray, chain: Array<Certificate>?) =
            throw UnsupportedOperationException()
        override fun engineSetCertificateEntry(alias: String, cert: Certificate) =
            throw UnsupportedOperationException()
        override fun engineDeleteEntry(alias: String) {
            keys.remove(alias)
        }
        override fun engineAliases(): Enumeration<String> = Collections.enumeration(keys.keys.toList())
        override fun engineContainsAlias(alias: String): Boolean = alias in keys
        override fun engineSize(): Int = keys.size
        override fun engineIsKeyEntry(alias: String): Boolean = alias in keys
        override fun engineIsCertificateEntry(alias: String): Boolean = false
        override fun engineGetCertificateAlias(cert: Certificate): String? = null
        override fun engineStore(stream: OutputStream?, password: CharArray?) = Unit
        override fun engineLoad(stream: InputStream?, password: CharArray?) = Unit
    }

    class AesGenerator : KeyGeneratorSpi() {
        private var spec: KeyGenParameterSpec? = null
        private var bits = 256

        override fun engineInit(random: SecureRandom?) = Unit
        override fun engineInit(params: AlgorithmParameterSpec, random: SecureRandom?) {
            val spec = params as KeyGenParameterSpec
            this.spec = spec
            if (spec.keySize > 0) bits = spec.keySize
        }
        override fun engineInit(keysize: Int, random: SecureRandom?) {
            bits = keysize
        }
        override fun engineGenerateKey(): SecretKey {
            val key = KeyGenerator.getInstance("AES", "SunJCE").apply { init(bits) }.generateKey()
            spec?.let {
                keys[it.keystoreAlias] = key
                specs[it.keystoreAlias] = it
            }
            return key
        }
    }

    /** RSA pairs: the private key is kept by alias, the public key only returned. */
    class RsaGenerator : KeyPairGeneratorSpi() {
        private var spec: KeyGenParameterSpec? = null
        private var bits = 2048

        override fun initialize(keysize: Int, random: SecureRandom?) {
            bits = keysize
        }
        override fun initialize(params: AlgorithmParameterSpec, random: SecureRandom?) {
            val spec = params as KeyGenParameterSpec
            this.spec = spec
            if (spec.keySize > 0) bits = spec.keySize
        }
        override fun generateKeyPair(): KeyPair {
            val pair = KeyPairGenerator.getInstance("RSA", "SunRsaSign").apply { initialize(bits) }.generateKeyPair()
            spec?.let {
                keys[it.keystoreAlias] = pair.private
                specs[it.keystoreAlias] = it
            }
            return pair
        }
    }
}
