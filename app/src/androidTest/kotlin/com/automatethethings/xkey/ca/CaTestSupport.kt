// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Copyright (c) 2026 Jeremy Hahn
 * Copyright (c) 2026 Automate The Things, LLC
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
import com.automatethethings.xkey.audit.AuditLogger
import com.automatethethings.xkey.audit.AuditOperationType
import com.automatethethings.xkey.crypto.KeystoreManager
import com.automatethethings.xkey.storage.XKeyDatabase
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeoutOrNull
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import org.bouncycastle.pkcs.jcajce.JcaPKCS10CertificationRequestBuilder
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec
import java.util.UUID

/**
 * Shared helpers for the [AndroidCA] instrumented suites.
 *
 * The CA signs with Android Keystore keys, but the *requesters* in these tests
 * are ordinary software key pairs: a CSR only needs a public key and a self
 * signature, and keeping the subject key off the Keystore means there is one
 * less alias to clean up per test.
 */
internal object CaTestSupport {

    const val SIGNATURE_ALGORITHM = "SHA256withECDSA"

    /** X.509 extension OIDs asserted by the profile tests. */
    const val OID_KEY_USAGE = "2.5.29.15"
    const val OID_BASIC_CONSTRAINTS = "2.5.29.19"
    const val OID_SUBJECT_KEY_IDENTIFIER = "2.5.29.14"
    const val OID_AUTHORITY_KEY_IDENTIFIER = "2.5.29.35"
    const val OID_EXTENDED_KEY_USAGE = "2.5.29.37"
    const val OID_SUBJECT_ALT_NAME = "2.5.29.17"

    /** `KeyUsage` bit positions as returned by [X509Certificate.getKeyUsage]. */
    const val KU_DIGITAL_SIGNATURE = 0
    const val KU_NON_REPUDIATION = 1
    const val KU_KEY_ENCIPHERMENT = 2
    const val KU_KEY_CERT_SIGN = 5
    const val KU_CRL_SIGN = 6

    /** `GeneralName` tag numbers used by [X509Certificate.getSubjectAlternativeNames]. */
    const val SAN_RFC822 = 1
    const val SAN_DNS = 2
    const val SAN_IP = 7

    fun softwareKeyPair(): KeyPair =
        KeyPairGenerator.getInstance("EC")
            .apply { initialize(ECGenParameterSpec("secp256r1")) }
            .generateKeyPair()

    /** Builds a valid, self-signed PKCS#10 request for [subject]. */
    fun csr(subject: String, keyPair: KeyPair = softwareKeyPair()): ByteArray =
        JcaPKCS10CertificationRequestBuilder(X500Name(subject), keyPair.public)
            .build(JcaContentSignerBuilder(SIGNATURE_ALGORITHM).build(keyPair.private))
            .encoded

    /**
     * Builds a CSR whose signature no longer matches its content.
     *
     * A byte of the subject CN is flipped after signing. Because the mutation is
     * length-preserving and inside a printable string, the DER still parses --
     * only the signature check can catch it, which is exactly the guard under
     * test.
     */
    fun csrWithBrokenSignature(): ByteArray {
        val marker = "TAMPERTARGET"
        val der = csr("CN=$marker")
        val markerBytes = marker.toByteArray(Charsets.US_ASCII)
        val index = indexOf(der, markerBytes)
        require(index >= 0) { "CN marker not found in the encoded CSR" }
        der[index] = 'X'.code.toByte()
        return der
    }

    private fun indexOf(haystack: ByteArray, needle: ByteArray): Int {
        outer@ for (i in 0..haystack.size - needle.size) {
            for (j in needle.indices) {
                if (haystack[i + j] != needle[j]) continue@outer
            }
            return i
        }
        return -1
    }

    /** Whole days spanned by a certificate's validity window. */
    fun validityDays(cert: X509Certificate): Long =
        (cert.notAfter.time - cert.notBefore.time) / 86_400_000L

    /**
     * Fails the calling suite when the CA cannot be created on this device.
     *
     * [AndroidCA] asks for a StrongBox key and falls back to the TEE, so a
     * failure here is a real one: the device has a Keystore that makes no key.
     */
    fun requireCaGenerated(result: CAInitResult, stage: String) {
        if (result is CAInitResult.Error) {
            throw AssertionError(
                "$stage failed on this device: ${result.message}. AndroidCA requests a " +
                    "StrongBox-backed key and falls back to the TEE, so a failure here " +
                    "means neither is usable and CA tests cannot run."
            )
        }
    }

    /**
     * Ensures the hierarchy of [ca] exists, building it if it does not, and
     * fails the calling suite when this device cannot host one.
     *
     * [ca] is the caller's own authority, never the app's. Skipping this is what
     * makes issuance fail silently: the UI answers an uninitialised CA with a
     * dialog and writes no certificate, so the test sees nothing rather than an
     * error.
     */
    fun ensureInitialized(ca: AndroidCA, subject: CASubject = DEFAULT_CA_SUBJECT) {
        if (ca.isInitialized()) {
            return
        }
        runBlocking {
            requireCaGenerated(ca.generateRootCA(subject), "Root CA generation")
            requireCaGenerated(ca.generateIntermediateCA(subject), "Intermediate CA generation")
        }
    }

    /** Subject used when a suite does not care what the CA is called. */
    val DEFAULT_CA_SUBJECT = CASubject(cn = "xKey Test CA", org = "xKey Tests")
}

/**
 * An authority that belongs to one run of one test class: every name it is kept
 * under starts with [name], and so does the common name of its certificates. The
 * app's own authority has none of these names, so [remove] cannot reach it.
 */
internal class RunAuthority(label: String) {

    private val id = UUID.randomUUID().toString()

    /** The prefix of every name of this authority. */
    val name = "${label}_$id"

    /** The subject of both of its certificates, so the issuer of all it signs. */
    val subject = CASubject(cn = "xKey Test CA $id", org = "Automate The Things", country = "US")

    /** A new handle on this authority. */
    fun open(context: Context): AndroidCA = AndroidCA(
        context,
        rootAlias = "${name}_root",
        intermediateAlias = "${name}_intermediate",
        prefsName = "${name}_ca",
        sshAlias = "${name}_ssh",
        sshRecordName = "${name}_ssh_record"
    )

    /** Removes the keys and the preferences of this authority. */
    suspend fun remove(context: Context) {
        try {
            open(context).reset()
        } finally {
            context.deleteSharedPreferences("${name}_ca")
        }
    }

    /** The stored certificates this authority signed. */
    suspend fun issued(context: Context): List<CertificateEntity> =
        XKeyDatabase.getInstance(context).certificateDao().getAll()
            .filter { commonNameOf(it.issuerDN) == subject.cn }

    /** Removes the stored certificates this authority signed, and the audit row of each. */
    suspend fun removeIssued(context: Context) {
        val database = XKeyDatabase.getInstance(context)
        for (certificate in issued(context)) {
            database.certificateDao().deleteBySerial(certificate.serialNumber)
            removeAudit {
                database.openHelper.writableDatabase.delete(
                    "audit_logs",
                    "operation_type = ? AND details LIKE ?",
                    arrayOf(
                        AuditOperationType.CERTIFICATE_ISSUED.name,
                        "%\"serialNumber\":\"${certificate.serialNumber}\"%"
                    )
                )
            }
        }
    }
}

/**
 * The keys the certificate screen made for a common name that holds an id of the
 * run. The key's label starts with that common name, in its row and in the audit
 * log.
 */
internal object RunKeys {

    /** The ids of all of them, also of those whose row is gone again. */
    suspend fun idsOf(context: Context, runId: String): Set<String> {
        val database = XKeyDatabase.getInstance(context)
        val stored = database.keyDao().getAll().filter { runId in it.label }.map { it.keyId }
        val audited = database.auditLogDao().getByOperationType(AuditOperationType.KEY_CREATED)
            .filter { runId in it.keyLabel.orEmpty() }
            .mapNotNull { it.keyId }
        return (stored + audited).toSet()
    }

    /** Removes the row, the Keystore entry and the audit rows of each. */
    suspend fun remove(context: Context, runId: String) {
        val database = XKeyDatabase.getInstance(context)
        val keyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        for (keyId in idsOf(context, runId)) {
            database.keyDao().deleteByKeyId(keyId)
            keyStore.deleteEntry(KeystoreManager.generalKeyAlias(keyId))
            removeAudit { database.auditLogDao().deleteByKeyId(keyId) }
        }
    }
}

/** How long to wait for the audit log, which is written in the background. */
private const val AUDIT_WAIT_MS = 5_000L

/** Runs [delete] until it removed a row. */
private suspend fun removeAudit(delete: suspend () -> Int) {
    if (!AuditLogger.isInitialized()) return
    withTimeoutOrNull(AUDIT_WAIT_MS) {
        while (delete() == 0) delay(20)
    }
}
