// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Copyright (c) 2027 Jeremy Hahn
 * Copyright (c) 2027 Automate The Things, LLC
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
package com.automatethethings.xkey.ca

import android.content.Context
import com.automatethethings.xkey.settings.InMemorySharedPreferences
import io.mockk.every
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.BasicConstraints
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import java.math.BigInteger
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec
import java.util.Base64
import java.util.Date

/**
 * A real [AndroidCA] with its keys in memory, for tests that read the
 * certificates it signs. [context] is the caller's mock; the caller also mocks
 * `android.util.Log`, `android.util.Base64` and `AuditLogger` and releases
 * them all.
 */
internal class InMemoryAuthority(context: Context) {

    private val rootKeys = ecKeyPair()
    private val intermediateKeys = ecKeyPair()

    val root: X509Certificate = signCA("CN=Test Root", 1, rootKeys, rootKeys.private)
    val intermediate: X509Certificate = signCA("CN=Test Intermediate", 0, intermediateKeys, rootKeys.private)
    val ca: AndroidCA

    init {
        val prefs = InMemorySharedPreferences()
        prefs.edit()
            .putString("root_ca_cert_der", Base64.getEncoder().encodeToString(root.encoded))
            .putString("intermediate_ca_cert_der", Base64.getEncoder().encodeToString(intermediate.encoded))
            .apply()
        every { context.getSharedPreferences("xkey_ca", Context.MODE_PRIVATE) } returns prefs

        val keys = AndroidCAIssuanceValidityTest.InMemoryKeyStoreSpi()
        keys.put(AndroidCA.ROOT_CA_ALIAS, rootKeys.private, root)
        keys.put(AndroidCA.INTERMEDIATE_CA_ALIAS, intermediateKeys.private, intermediate)
        val keyStore = object : KeyStore(keys, null, "in-memory") {}
        keyStore.load(null)
        ca = AndroidCA(context) { keyStore }
    }

    private fun ecKeyPair(): KeyPair = KeyPairGenerator.getInstance("EC")
        .apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()

    private fun signCA(subject: String, pathLength: Int, keys: KeyPair, signer: PrivateKey): X509Certificate {
        val now = System.currentTimeMillis()
        val day = 24L * 60 * 60 * 1000
        val holder = JcaX509v3CertificateBuilder(
            X500Name("CN=Test Root"), BigInteger.valueOf(System.nanoTime()),
            Date(now - day), Date(now + 1000 * day), X500Name(subject), keys.public
        ).addExtension(Extension.basicConstraints, true, BasicConstraints(pathLength))
            .build(JcaContentSignerBuilder("SHA256withECDSA").build(signer))
        return JcaX509CertificateConverter().getCertificate(holder)
    }
}
