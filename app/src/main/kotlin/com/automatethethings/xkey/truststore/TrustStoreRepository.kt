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

import android.content.Context
import android.util.Log
import com.automatethethings.xkey.audit.AuditLogger
import com.automatethethings.xkey.bootstrap.NameLookup
import com.automatethethings.xkey.util.sha256
import com.automatethethings.xkey.util.toLowerHex
import org.json.JSONArray
import org.json.JSONException
import org.json.JSONObject
import java.io.ByteArrayInputStream
import java.io.File
import java.io.IOException
import java.security.GeneralSecurityException
import java.security.KeyStore
import java.security.cert.CertPathValidator
import java.security.cert.CertificateException
import java.security.cert.CertificateFactory
import java.security.cert.PKIXParameters
import java.security.cert.TrustAnchor
import java.security.cert.X509Certificate
import java.util.concurrent.ConcurrentHashMap
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/**
 * Represents a trusted CA certificate stored in the trust store.
 */
public data class TrustedCA(
    val fingerprint: String,
    val subjectDN: String,
    val issuerDN: String,
    val notBefore: Long,
    val notAfter: Long,
    val label: String?,
    val importedAt: Long,
    val source: String,
    val systemInstalled: Boolean = false
)

/**
 * Result of certificate chain verification.
 */
public sealed class VerificationResult {
    public data class Valid(val trustLevel: String) : VerificationResult()
    public data class Invalid(val error: String) : VerificationResult()
    public data object SelfSigned : VerificationResult()
    public data object NoTrustAnchors : VerificationResult()
}

/**
 * Result of importing certificates. [skipped] counts every certificate left
 * out without a storage failure; [rejected] says how many of those were
 * refused as self-signed rather than already present. [errors] names every
 * certificate that was not stored, [failures] only those that were not
 * refused: the storage failures, then the blocks that do not parse.
 */
public data class ImportResult(
    val imported: Int,
    val skipped: Int,
    val errors: List<String>,
    val rejected: Int,
    val failures: List<String>
)

/**
 * Result of [TrustStoreRepository.clearAll]: the fingerprints actually
 * removed, those whose file or metadata row could not be removed (still
 * trusted), and whether the store directory could not be listed for files
 * no metadata row names.
 */
public data class ClearResult(
    val removed: List<String>,
    val failed: List<String>,
    val unlisted: Boolean = false
) {
    val complete: Boolean get() = failed.isEmpty() && !unlisted
}

/**
 * Repository for managing trusted CA certificates.
 *
 * Certificates are stored in the app's private directory and used
 * to verify IDevID certificate chains from paired devices.
 *
 * IMPORTANT: Self-signed certificates are NEVER accepted.
 */
public class TrustStoreRepository(
    private val context: Context,
    /** Looks the CA server up as the stored settings say at the time of the download. */
    private val caFetcher: CABundleFetcher = CABundleFetcher { NameLookup.stored(context) },
    /** Deletes one file; tests inject a deleter that refuses. */
    private val fileDeleter: (File) -> Boolean = { it.delete() },
    /** Writes text to one file; tests inject a writer that fails part-way. */
    private val fileWriter: (File, String) -> Unit = { file, text -> file.writeText(text) },
    /** Keeps a copy of damaged metadata; tests inject a copier that fails. */
    private val fileCopier: (File, File) -> Unit = { from, to -> from.copyTo(to) }
) {
    private val trustStoreDir: File by lazy {
        context.getDir("trust_store", Context.MODE_PRIVATE)
    }

    private val storeLock: Any by lazy { lockFor(trustStoreDir) }

    /**
     * Run [block], which reads, modifies or writes the trust store, as the
     * only writer of this directory in the process. [block] must not suspend.
     */
    private inline fun <T> withStoreLock(block: () -> T): T = synchronized(storeLock, block)

    private val certFactory: CertificateFactory by lazy {
        CertificateFactory.getInstance("X.509")
    }

    /**
     * Import CA bundle from a URL.
     *
     * @param url The URL to fetch the CA bundle from
     * @param label Optional label for the imported certificates
     * @return ImportResult with counts of imported/skipped certificates
     */
    public suspend fun importFromURL(url: String, label: String? = null): ImportResult =
        withContext(Dispatchers.IO) {
            val bundle = caFetcher.fetchBundle(url)
            val source = "url:${redactedUrl(url)}"
            var imported = 0
            var skipped = 0
            var rejected = 0
            val errors = mutableListOf<String>()
            val failures = mutableListOf<String>()

            for (cert in bundle.certificates) {
                if (isSelfSigned(cert)) {
                    errors.add("Skipped self-signed certificate: ${cert.subjectX500Principal}")
                    skipped++
                    rejected++
                    continue
                }

                try {
                    if (storeIfAbsent(cert, label, source) != null) {
                        imported++
                    } else {
                        skipped++
                    }
                } catch (e: Exception) {
                    failures.add("Failed to store certificate: ${e.message}")
                }
            }
            repeat(bundle.malformed) { failures.add(MALFORMED_CERTIFICATE) }

            ImportResult(imported, skipped, errors + failures, rejected, failures)
        }

    /**
     * Import a single DER-encoded certificate.
     *
     * @param certDER The DER-encoded certificate bytes
     * @param label Optional label for the certificate
     * @return The TrustedCA entry if successful, null if rejected
     * @throws IllegalArgumentException if certificate is self-signed
     */
    public suspend fun importCertificate(certDER: ByteArray, label: String? = null): TrustedCA? =
        withContext(Dispatchers.IO) {
            val cert = certFactory.generateCertificate(
                ByteArrayInputStream(certDER)
            ) as X509Certificate

            if (isSelfSigned(cert)) {
                throw IllegalArgumentException("Self-signed certificates are not accepted")
            }

            storeIfAbsent(cert, label, "manual")
        }

    /**
     * Store a certificate a paired desktop sent through sync.
     *
     * The entry is stored with source [SOURCE_SYNC]: it is shown in the trust
     * store and synced back out, but never anchors [verifyIDevIDChain]. Only a
     * certificate added on the phone does.
     *
     * Never throws for a bad certificate: an unparsable or self-signed
     * certificate returns null, as does one already present.
     *
     * @return the stored entry, or null if skipped
     */
    public suspend fun importSyncedCertificate(certDER: ByteArray, label: String? = null): TrustedCA? =
        withContext(Dispatchers.IO) {
            val cert = try {
                certFactory.generateCertificate(ByteArrayInputStream(certDER)) as X509Certificate
            } catch (e: Exception) {
                return@withContext null
            }
            if (isSelfSigned(cert)) {
                return@withContext null
            }
            storeIfAbsent(cert, label, SOURCE_SYNC)
        }

    /**
     * Verify an IDevID certificate chain.
     *
     * @param chain List of DER-encoded certificates (leaf first, root last)
     * @return VerificationResult indicating validity
     */
    public suspend fun verifyIDevIDChain(chain: List<ByteArray>): VerificationResult =
        withContext(Dispatchers.IO) {
            if (chain.isEmpty()) {
                return@withContext VerificationResult.Invalid("Empty certificate chain")
            }

            val certs = chain.map { certDER ->
                certFactory.generateCertificate(
                    ByteArrayInputStream(certDER)
                ) as X509Certificate
            }

            val leafCert = certs.first()
            if (isSelfSigned(leafCert)) {
                return@withContext VerificationResult.SelfSigned
            }

            // A certificate that arrived through sync never anchors: a paired
            // desktop must not be able to make the phone trust an endorsement key.
            val trustedCAs = getAllCertificates().filterNot { isSyncedSource(it.source) }
            if (trustedCAs.isEmpty()) {
                return@withContext VerificationResult.NoTrustAnchors
            }

            val trustAnchors = trustedCAs.mapNotNull { trustedCA ->
                try {
                    val certFile = getCertificateFile(trustedCA.fingerprint)
                    val cert = certFile.inputStream().use {
                        certFactory.generateCertificate(it) as X509Certificate
                    }
                    if (canAnchor(cert)) TrustAnchor(cert, null) else null
                } catch (e: Exception) {
                    null
                }
            }.toSet()

            if (trustAnchors.isEmpty()) {
                return@withContext VerificationResult.NoTrustAnchors
            }

            try {
                val pkixParams = PKIXParameters(trustAnchors).apply {
                    isRevocationEnabled = false
                }

                val anchorCerts = trustAnchors.map { it.trustedCert }
                val certPath = certFactory.generateCertPath(pathBelowAnchor(certs, anchorCerts))
                CertPathValidator.getInstance("PKIX").validate(certPath, pkixParams)

                VerificationResult.Valid(determineTrustLevel(certs))
            } catch (e: Exception) {
                VerificationResult.Invalid(e.message ?: "Certificate chain validation failed")
            }
        }

    /**
     * Whether a chain may end at the stored [cert]: it is a CA, may sign
     * certificates when it carries a KeyUsage extension, and is valid now. The
     * store decides this because the PKIX validator takes an anchor as given
     * and does not look at the anchor's own CA flag, KeyUsage or dates.
     */
    private fun canAnchor(cert: X509Certificate): Boolean {
        val keyUsage = cert.keyUsage
        val maySign = cert.basicConstraints >= 0 &&
            (keyUsage == null || keyUsage.getOrElse(KEY_CERT_SIGN) { false })
        return maySign && try {
            cert.checkValidity()
            true
        } catch (e: CertificateException) {
            false
        }
    }

    /**
     * The part of the sent chain [certs] the PKIX validator checks. It looks
     * for the anchor that issued the last certificate of a path, so a last
     * certificate that is itself one of [anchors] is left out. One that an
     * anchor issued, such as a root that issued itself, stays, so that its
     * path length and extensions are checked. The path is never empty.
     */
    private fun pathBelowAnchor(
        certs: List<X509Certificate>,
        anchors: List<X509Certificate>
    ): List<X509Certificate> {
        if (certs.size == 1) return certs
        val last = certs.last()
        val lastEncoded = last.encoded
        val endsAtAnchor = anchors.any { it.encoded.contentEquals(lastEncoded) } &&
            anchors.none { isIssuedBy(last, it) }
        return if (endsAtAnchor) certs.dropLast(1) else certs
    }

    /** Whether [cert] names [issuer] as its issuer and carries its signature. */
    private fun isIssuedBy(cert: X509Certificate, issuer: X509Certificate): Boolean =
        cert.issuerX500Principal == issuer.subjectX500Principal && try {
            cert.verify(issuer.publicKey)
            true
        } catch (e: GeneralSecurityException) {
            false
        }

    /**
     * Get all stored trusted CA certificates.
     */
    public suspend fun getAllCertificates(): List<TrustedCA> = withContext(Dispatchers.IO) {
        readMetadataSync()
    }

    /**
     * Reads the metadata on the calling thread, for the synchronous write paths.
     * They cannot call [getAllCertificates]: blocking on a nested IO dispatch
     * from a thread that is already on the IO dispatcher is a deadlock shape.
     */
    private fun readMetadataSync(): List<TrustedCA> = try {
        readStoredMetadata().rows
    } catch (e: IOException) {
        emptyList()
    }

    /**
     * What metadata.json holds: the [rows] that can be read, and whether it is
     * [damaged], that is, holds anything that is not such a row.
     */
    private class StoredMetadata(val rows: List<TrustedCA>, val damaged: Boolean)

    /**
     * Reads metadata.json; a missing file has no rows and is not damaged.
     *
     * @throws IOException if the file exists and cannot be read
     */
    private fun readStoredMetadata(): StoredMetadata {
        val metadataFile = File(trustStoreDir, "metadata.json")
        if (!metadataFile.exists()) return StoredMetadata(emptyList(), damaged = false)
        return parseMetadata(metadataFile.readText())
    }

    /**
     * Reads the metadata for a caller that is about to replace it. Every
     * writer reads through here, under the store lock.
     *
     * A damaged document would lose what it still holds when it is replaced,
     * so its bytes are kept in a file of their own first, and the certificates
     * whose rows are lost get new ones from their files. Nothing else is
     * written: the caller saves the rows.
     *
     * Over sound metadata, a certificate file that no row names was left by an
     * import that failed and could not remove it again: it gets a row too, so
     * that it can be seen and deleted. One that cannot be read, or all of them
     * when the store cannot be listed, wait for a later write, since the rows
     * that are there lose nothing by it.
     *
     * @throws IOException if the metadata cannot be read, or if it is damaged
     *   and its bytes cannot be kept, the store cannot be listed or a
     *   certificate file cannot be read; the caller must then change nothing
     */
    private fun readMetadataForWrite(): MetadataForWrite {
        val stored = readStoredMetadata()
        if (!stored.damaged) {
            return MetadataForWrite(stored.rows + rebuiltRowsOrNone(stored.rows), stored)
        }
        keepDamagedMetadata()
        return MetadataForWrite(stored.rows + rebuiltRows(stored.rows), stored)
    }

    /** The [rows] a writer starts from, next to what is [stored] now. */
    private class MetadataForWrite(val rows: List<TrustedCA>, private val stored: StoredMetadata) {
        /** Whether metadata.json must be written for it to hold [wanted]. */
        fun differsFrom(wanted: List<TrustedCA>): Boolean = stored.damaged || stored.rows != wanted

        /**
         * Whether [wanted] changes a row that can be read in metadata.json,
         * damaged or not. Rows it only adds do not count: those are repairs.
         */
        fun changesStoredRow(wanted: List<TrustedCA>): Boolean = !wanted.containsAll(stored.rows)
    }

    /** Copies metadata.json to the first free name, unless an earlier copy holds the same bytes. */
    private fun keepDamagedMetadata() {
        val metadataFile = File(trustStoreDir, "metadata.json")
        val bytes = metadataFile.readBytes()
        val names = generateSequence(1) { it + 1 }.map { File(trustStoreDir, "$DAMAGED_COPY_PREFIX$it") }
        for (copy in names) {
            if (!copy.exists()) {
                try {
                    fileCopier(metadataFile, copy)
                } catch (e: IOException) {
                    copy.delete()
                    throw e
                }
                return
            }
            if (readOrNull(copy)?.contentEquals(bytes) == true) return
        }
    }

    /**
     * New rows for the certificate files that no row in [rows] names. A file
     * that is not the certificate it is named after gets none.
     *
     * Where such a certificate came from is lost, so its source is
     * [SOURCE_RECOVERED]: it is listed, but it anchors no chain until it is
     * added on the phone again.
     *
     * [read] gives a file's bytes, or null to leave the file out. The default
     * throws instead: a file that cannot be read may well be a certificate,
     * and a list saved without it would lose it.
     *
     * @throws IOException if the store cannot be listed, or from [read]
     */
    private fun rebuiltRows(
        rows: List<TrustedCA>,
        read: (File) -> ByteArray? = File::readBytes
    ): List<TrustedCA> {
        val known = rows.map { it.fingerprint }.toSet()
        val files = trustStoreDir.listFiles() ?: throw IOException("cannot list the trust store")
        return files.sortedBy { it.name }
            .filter { it.name.endsWith(".der") && it.name.removeSuffix(".der") !in known }
            .mapNotNull { file ->
                val bytes = read(file) ?: return@mapNotNull null
                val cert = try {
                    certFactory.generateCertificate(ByteArrayInputStream(bytes)) as? X509Certificate
                } catch (e: Exception) {
                    null
                }
                cert?.takeIf { computeFingerprint(it) == file.name.removeSuffix(".der") }
                    ?.let { rowOf(it, label = null, source = SOURCE_RECOVERED, importedAt = file.lastModified()) }
            }
    }

    /**
     * Get a certificate by fingerprint.
     *
     * @param fingerprint The SHA-256 fingerprint of the certificate
     * @return The TrustedCA if found, null otherwise
     */
    public suspend fun getCertificate(fingerprint: String): TrustedCA? =
        getAllCertificates().find { it.fingerprint == fingerprint }

    /**
     * Get the raw DER-encoded certificate bytes by fingerprint.
     *
     * @param fingerprint The SHA-256 fingerprint of the certificate
     * @return The DER-encoded certificate bytes, null if not found or if
     *   [fingerprint] is not a fingerprint
     */
    public suspend fun getCertificateDER(fingerprint: String): ByteArray? =
        withContext(Dispatchers.IO) {
            if (!FINGERPRINT.matches(fingerprint)) return@withContext null
            val certFile = getCertificateFile(fingerprint)
            if (certFile.exists()) {
                certFile.readBytes()
            } else {
                null
            }
        }

    /**
     * Delete a certificate from the trust store.
     *
     * Records a successful deletion only when the certificate's file and
     * metadata row are both gone; a removal that fails is recorded as a
     * failure and leaves the certificate trusted.
     *
     * @param fingerprint The SHA-256 fingerprint of the certificate to delete
     * @return true if deleted, false if not found, if [fingerprint] is not a
     *   fingerprint, or if it could not be removed
     */
    public suspend fun deleteCertificate(fingerprint: String): Boolean =
        withContext(Dispatchers.IO) { withStoreLock { deleteCertificateLocked(fingerprint) } }

    private fun deleteCertificateLocked(fingerprint: String): Boolean {
        if (!FINGERPRINT.matches(fingerprint)) return false
        val certFile = getCertificateFile(fingerprint)
        val fileExisted = certFile.exists()

        // The DER file may already be gone while the metadata row survives.
        // Returning early there would strand the row: it stays listed
        // forever and only clearAll() can remove it.
        if (!fileExisted && readMetadataSync().none { it.fingerprint == fingerprint }) {
            return false
        }
        val metadata = try {
            readMetadataForWrite()
        } catch (e: IOException) {
            auditDelete("", fingerprint, "$METADATA_NOT_UPDATED: ${e.message}")
            return false
        }
        val all = metadata.rows
        val entry = all.firstOrNull { it.fingerprint == fingerprint }
        val subject = entry?.subjectDN ?: ""

        // Read the DER before deleting it, so a failed metadata rewrite can
        // write it back. A file that exists but cannot be read is kept.
        val der = if (fileExisted) readOrNull(certFile) else null
        if (fileExisted && (der == null || !removeFile(certFile))) {
            auditDelete(subject, fingerprint, FILE_NOT_DELETED)
            return false
        }
        val left = all.filter { it.fingerprint != fingerprint }
        if (metadata.differsFrom(left)) {
            try {
                saveMetadataSync(left)
            } catch (e: IOException) {
                val error = "$METADATA_NOT_UPDATED: ${e.message}"
                // The row is still in the metadata: with its file written back
                // the CA stays trusted everywhere (listed and a chain anchor).
                if (der != null && restoreFile(certFile, der)) {
                    auditDelete(subject, fingerprint, error)
                    return false
                }
                // No file on disk: no chain verifies against this CA, so it
                // is removed; its stale row is left for a later delete or clear.
                auditDelete(subject, fingerprint, "$error; $METADATA_ROW_LEFT", removed = true)
                return true
            }
        }
        auditDelete(subject, fingerprint)
        return true
    }

    /**
     * Clear all certificates from the trust store.
     *
     * Each certificate in the metadata is removed on its own. A deletion
     * is recorded as successful only when the certificate's file and its
     * metadata row are both gone; one that could not be removed stays
     * listed and trusted, is recorded as a failure, and is returned in
     * [ClearResult.failed].
     *
     * Copies kept of damaged metadata are removed with the last certificate;
     * while one is left, so are they.
     */
    public suspend fun clearAll(): ClearResult =
        withContext(Dispatchers.IO) { withStoreLock { clearAllLocked() } }

    private fun clearAllLocked(): ClearResult {
        val stored = try {
            readStoredMetadata()
        } catch (e: IOException) {
            StoredMetadata(emptyList(), damaged = false)
        }
        // A certificate whose row is lost must be listed again if its file stays.
        val entries = stored.rows + if (stored.damaged) rebuiltRowsOrNone(stored.rows) else emptyList()
        // Read each DER before deleting it, so a failed metadata rewrite can
        // write it back. A file that exists but cannot be read is kept.
        val backups = entries.associate { it.fingerprint to readOrNull(getCertificateFile(it.fingerprint)) }
        val filesRemoved = entries.filter {
            val file = getCertificateFile(it.fingerprint)
            (!file.exists() || backups[it.fingerprint] != null) && removeFile(file)
        }
        val kept = entries.filter { it !in filesRemoved }

        val metadataFile = File(trustStoreDir, "metadata.json")
        val metadataError: String? = try {
            if (kept.isNotEmpty() || (metadataFile.exists() && !removeFile(metadataFile))) {
                if (stored.damaged) keepDamagedMetadata()
                saveMetadataSync(kept)
            }
            null
        } catch (e: IOException) {
            "$METADATA_NOT_UPDATED: ${e.message}"
        }

        // After a failed rewrite, restore the removed certificates' files so they stay trusted.
        val restored = if (metadataError == null) {
            emptyList()
        } else {
            filesRemoved.filter { entry ->
                backups[entry.fingerprint]?.let { restoreFile(getCertificateFile(entry.fingerprint), it) } == true
            }
        }
        val removed = filesRemoved - restored.toSet()

        // Files no metadata row names (strays): remove them too, except the
        // ones kept or restored above. A directory that cannot be listed is a
        // failure.
        val keepNames = (kept + restored).map { getCertificateFile(it.fingerprint).name }.toSet() +
            metadataFile.name
        val keepCopies = kept.isNotEmpty() || metadataError != null
        val listing = trustStoreDir.listFiles()
        val (strays, strayLeft) = listing.orEmpty()
            .filter { it.name !in keepNames && !(keepCopies && it.name.startsWith(DAMAGED_COPY_PREFIX)) }
            .partition { removeFile(it) }
        // A removed certificate file is a removed certificate even when its
        // metadata row was lost: audit it, with no subject to name.
        val strayRemoved = strays.filter { it.name.endsWith(".der") }.map { it.name.removeSuffix(".der") }
        val strayFailed = strayLeft.map { it.name.removeSuffix(".der") }

        removed.forEach {
            if (metadataError == null) {
                auditDelete(it.subjectDN, it.fingerprint)
            } else {
                auditDelete(it.subjectDN, it.fingerprint, "$metadataError; $METADATA_ROW_LEFT", removed = true)
            }
        }
        restored.forEach { auditDelete(it.subjectDN, it.fingerprint, metadataError) }
        kept.forEach { auditDelete(it.subjectDN, it.fingerprint, FILE_NOT_DELETED) }
        strayRemoved.forEach { auditDelete("", it) }
        strayFailed.forEach { auditDelete("", it, FILE_NOT_DELETED) }

        return ClearResult(
            removed = removed.map { it.fingerprint } + strayRemoved,
            failed = (entries - removed.toSet()).map { it.fingerprint } + strayFailed,
            unlisted = listing == null
        )
    }

    /**
     * [rebuiltRows] without the files that cannot be read, or none when the
     * store cannot be listed. For callers that lose no row by it:
     * [readMetadataForWrite] over sound metadata, and [clearAllLocked], which
     * reports both itself. The log says when the store cannot be listed.
     */
    private fun rebuiltRowsOrNone(rows: List<TrustedCA>): List<TrustedCA> = try {
        rebuiltRows(rows, ::readOrNull)
    } catch (e: IOException) {
        Log.w(TAG, "The trust store cannot be listed: certificate files without a row stay unlisted")
        emptyList()
    }

    /**
     * Get the total count of stored certificates.
     */
    public suspend fun getCertificateCount(): Int = getAllCertificates().size

    /**
     * Check if the store holds the certificate with the given fingerprint:
     * its file and its metadata row.
     *
     * While the metadata is damaged the file alone answers, so that a sync
     * does not take the whole store for missing.
     *
     * @param fingerprint The SHA-256 fingerprint to check
     * @return true if the certificate is stored, false also if [fingerprint]
     *   is not a fingerprint
     */
    public suspend fun hasCertificate(fingerprint: String): Boolean =
        withContext(Dispatchers.IO) {
            if (!FINGERPRINT.matches(fingerprint)) return@withContext false
            val metadata = try {
                readStoredMetadata()
            } catch (e: IOException) {
                return@withContext getCertificateFile(fingerprint).exists()
            }
            if (metadata.damaged) {
                getCertificateFile(fingerprint).exists()
            } else {
                storedRow(metadata.rows, fingerprint) != null
            }
        }

    /**
     * Whether the file of the certificate with [fingerprint] is in the store,
     * also when no metadata row names it. Such a certificate is not trusted,
     * so [hasCertificate] reports it absent, but it is not deleted either.
     *
     * A text that is not a fingerprint names no certificate: the answer is
     * false, and no path is made of it.
     */
    public suspend fun hasCertificateFile(fingerprint: String): Boolean =
        withContext(Dispatchers.IO) {
            FINGERPRINT.matches(fingerprint) && getCertificateFile(fingerprint).exists()
        }

    /**
     * Search certificates by subject DN pattern.
     *
     * @param pattern Substring to search for in subject DN (case-insensitive)
     * @return List of matching TrustedCA entries
     */
    public suspend fun searchBySubject(pattern: String): List<TrustedCA> =
        getAllCertificates().filter {
            it.subjectDN.contains(pattern, ignoreCase = true)
        }

    /**
     * Get certificates that are expiring within the specified days.
     *
     * @param days Number of days to check for expiration
     * @return List of certificates expiring within the timeframe
     */
    public suspend fun getExpiringCertificates(days: Int): List<TrustedCA> {
        val threshold = System.currentTimeMillis() + (days.toLong() * 24 * 60 * 60 * 1000)
        return getAllCertificates().filter { it.notAfter <= threshold }
    }

    /**
     * Get expired certificates.
     *
     * @return List of expired certificates
     */
    public suspend fun getExpiredCertificates(): List<TrustedCA> {
        val now = System.currentTimeMillis()
        return getAllCertificates().filter { it.notAfter < now }
    }

    /**
     * Import an internal CA certificate (e.g., AndroidCA root or intermediate).
     *
     * Unlike [importCertificate], this method accepts self-signed certificates
     * (root CAs are self-signed by definition) and tags the source as "internal-ca".
     * Idempotent: returns existing fingerprint if already imported.
     *
     * @param cert The X509Certificate to import
     * @param label Label for the certificate
     * @return The fingerprint of the imported or existing certificate
     */
    public suspend fun importInternalCACertificate(
        cert: X509Certificate,
        label: String
    ): String = withContext(Dispatchers.IO) {
        storeIfAbsent(cert, label, "internal-ca")
        computeFingerprint(cert)
    }

    /**
     * Refresh the system install status for all trust store certificates.
     *
     * Enumerates the Android system + user trusted CA store and compares
     * SHA-256 fingerprints against our trust store entries, updating the
     * [TrustedCA.systemInstalled] field accordingly.
     *
     * Damaged metadata is rebuilt on the way, and a certificate file without a
     * row gets one, whatever its status is. When such a repair is not possible
     * the store stays as it is: showing it must not fail over that, and a
     * later write tries again.
     *
     * @throws IOException if the status of a certificate that the metadata
     *   lists has changed and is not saved: the metadata cannot be written, or
     *   it is damaged and cannot be repaired first
     */
    public suspend fun refreshSystemInstallStatus(): Unit = withContext(Dispatchers.IO) {
        val systemFingerprints = mutableSetOf<String>()
        try {
            val ks = KeyStore.getInstance("AndroidCAStore")
            ks.load(null)
            val aliases = ks.aliases()
            while (aliases.hasMoreElements()) {
                val alias = aliases.nextElement()
                try {
                    val cert = ks.getCertificate(alias) as? X509Certificate ?: continue
                    systemFingerprints.add(sha256(cert.encoded).toLowerHex())
                } catch (_: Exception) {
                    // Skip unreadable entries
                }
            }
        } catch (_: Exception) {
            // AndroidCAStore not available on this device
            return@withContext
        }

        fun withStatus(rows: List<TrustedCA>): List<TrustedCA> =
            rows.map { it.copy(systemInstalled = it.fingerprint in systemFingerprints) }

        withStoreLock {
            val metadata = try {
                readMetadataForWrite()
            } catch (e: IOException) {
                val readable = readMetadataSync()
                if (withStatus(readable) != readable) throw e
                return@withContext
            }
            val updated = withStatus(metadata.rows)
            if (metadata.differsFrom(updated)) {
                try {
                    saveMetadataSync(updated)
                } catch (e: IOException) {
                    if (metadata.changesStoredRow(updated)) throw e
                }
            }
        }
    }

    /**
     * Repair damaged metadata: keep its bytes, and list again every
     * certificate whose row is lost. Sound metadata is left alone.
     *
     * @throws IOException if the metadata or a certificate file cannot be
     *   read, or the repaired metadata cannot be written
     */
    public suspend fun repairDamagedMetadata(): Unit = withContext(Dispatchers.IO) {
        withStoreLock {
            if (readStoredMetadata().damaged) saveMetadataSync(readMetadataForWrite().rows)
        }
    }

    /**
     * Update the system install status for a single certificate.
     *
     * @param fingerprint The SHA-256 fingerprint of the certificate
     * @param installed Whether the cert is installed in the Android system store
     */
    public suspend fun updateSystemInstalled(
        fingerprint: String,
        installed: Boolean
    ): Unit = withContext(Dispatchers.IO) {
        withStoreLock {
            val updated = readMetadataForWrite().rows.map { cert ->
                if (cert.fingerprint == fingerprint) {
                    cert.copy(systemInstalled = installed)
                } else {
                    cert
                }
            }
            saveMetadataSync(updated)
        }
    }

    private fun isSelfSigned(cert: X509Certificate): Boolean {
        return cert.subjectX500Principal == cert.issuerX500Principal
    }

    private fun computeFingerprint(cert: X509Certificate): String = sha256(cert.encoded).toLowerHex()

    /**
     * The file of the certificate with [fingerprint]. No path is made of a
     * text that is not a fingerprint; the public functions answer before that.
     *
     * @throws IllegalArgumentException if [fingerprint] is not one; the text is not repeated
     */
    private fun getCertificateFile(fingerprint: String): File {
        require(FINGERPRINT.matches(fingerprint)) { "not a certificate fingerprint" }
        return File(trustStoreDir, "$fingerprint.der")
    }

    /**
     * The row in [rows] of the certificate with [fingerprint] when the store
     * holds that certificate, else null. A stored certificate has both its
     * file and its row: a file alone is listed nowhere, a row alone names a
     * certificate that is gone.
     */
    private fun storedRow(rows: List<TrustedCA>, fingerprint: String): TrustedCA? =
        rows.firstOrNull { it.fingerprint == fingerprint }
            ?.takeIf { getCertificateFile(fingerprint).exists() }

    /**
     * Store [cert] unless it is already stored, deciding and writing under
     * the store lock so two imports of one certificate store it once.
     *
     * A certificate first stored through sync is re-stored under [source]
     * when the phone itself adds it, which is what makes it a trust anchor.
     *
     * Damaged metadata is rebuilt also when the certificate is present.
     *
     * @return the stored entry, or null if the certificate was already present
     */
    private fun storeIfAbsent(cert: X509Certificate, label: String?, source: String): TrustedCA? =
        withStoreLock {
            val metadata = readMetadataForWrite()
            val rows = metadata.rows
            val existing = storedRow(rows, computeFingerprint(cert))
            when {
                existing == null -> storeCertificate(cert, label, source, rows)
                !isSyncedSource(source) && isSyncedSource(existing.source) ->
                    storeCertificate(cert, label ?: existing.label, source, rows)
                else -> {
                    if (metadata.differsFrom(rows)) saveMetadataSync(rows)
                    null
                }
            }
        }

    /** The metadata row of [cert]. */
    private fun rowOf(cert: X509Certificate, label: String?, source: String, importedAt: Long) = TrustedCA(
        fingerprint = computeFingerprint(cert),
        subjectDN = cert.subjectX500Principal.name,
        issuerDN = cert.issuerX500Principal.name,
        notBefore = cert.notBefore.time,
        notAfter = cert.notAfter.time,
        label = label,
        importedAt = importedAt,
        source = source,
        systemInstalled = false
    )

    /**
     * Write [cert]'s file, then [rows] with its row added or replaced. When
     * the metadata cannot be written, a file this call created is removed
     * again, so the store never holds a certificate it does not list.
     *
     * @throws IOException also when that file cannot be removed either. No row
     *   names it then, so it anchors nothing, and [readMetadataForWrite] lists
     *   it with the next write.
     */
    private fun storeCertificate(
        cert: X509Certificate,
        label: String?,
        source: String,
        rows: List<TrustedCA>
    ): TrustedCA {
        val fingerprint = computeFingerprint(cert)
        val certFile = getCertificateFile(fingerprint)
        val created = !certFile.exists()
        replaceFile(certFile) { it.writeBytes(cert.encoded) }

        val trustedCA = rowOf(cert, label, source, importedAt = System.currentTimeMillis())

        try {
            saveMetadataSync(rows.filter { it.fingerprint != fingerprint } + trustedCA)
        } catch (e: Exception) {
            if (created && !removeFile(certFile)) throw IOException(NOT_STORED_NOT_REMOVED, e)
            throw e
        }

        if (AuditLogger.isInitialized()) {
            AuditLogger.logTrustStoreImport(trustedCA.subjectDN, fingerprint, source)
        }

        return trustedCA
    }

    /**
     * Record a trust store deletion: a success when [error] is null, else a
     * failure carrying it; [removed] records a success that carries [error]
     * (a certificate gone from disk whose metadata row was left). Only when
     * the audit logger is initialized: its drop path calls `Log.w`, which
     * callers that never initialize it (JVM tests, sync) must not reach.
     */
    private fun auditDelete(
        subject: String,
        fingerprint: String,
        error: String? = null,
        removed: Boolean = error == null
    ) {
        if (AuditLogger.isInitialized()) {
            AuditLogger.logTrustStoreDelete(subject, fingerprint, removed, error)
        }
    }

    /** Delete [file] through [fileDeleter]; true only if it is gone. */
    private fun removeFile(file: File): Boolean {
        fileDeleter(file)
        return !file.exists()
    }

    /** The bytes of [file], or null when it is missing or cannot be read. */
    private fun readOrNull(file: File): ByteArray? = try {
        file.readBytes()
    } catch (e: IOException) {
        null
    }

    /** Write [bytes] back to [file]; true only if it holds them again. */
    private fun restoreFile(file: File, bytes: ByteArray): Boolean = try {
        file.writeBytes(bytes)
        true
    } catch (e: IOException) {
        file.delete()
        false
    }

    private companion object {
        const val TAG = "TrustStoreRepository"

        const val FILE_NOT_DELETED = "could not delete the certificate file"
        const val METADATA_NOT_UPDATED = "could not update the trust store metadata"
        const val METADATA_ROW_LEFT = "certificate file removed, its metadata row left"
        const val NOT_STORED_NOT_REMOVED = "the certificate could not be stored, nor its file removed"

        /** Source of a certificate a paired desktop sent through sync; never a trust anchor. */
        const val SOURCE_SYNC = "sync"

        /** The keyCertSign bit in the array of [X509Certificate.getKeyUsage]. */
        const val KEY_CERT_SIGN = 5

        /**
         * Source of an entry rebuilt from its file after its row was lost, or
         * whose row names no source. It counts as synced: nothing says that
         * the phone itself added it.
         */
        const val SOURCE_RECOVERED = "$SOURCE_SYNC:recovered"

        /** What earlier versions wrote as the source of a row that named none. */
        const val SOURCE_UNKNOWN = "unknown"

        /** A SHA-256 fingerprint as [computeFingerprint] writes it. */
        val FINGERPRINT = Regex("[0-9a-f]{64}")

        /** Name, up to its number, of a kept copy of damaged metadata. */
        const val DAMAGED_COPY_PREFIX = "metadata.json.damaged-"

        fun isSyncedSource(source: String?): Boolean =
            source == SOURCE_SYNC || source?.startsWith("$SOURCE_SYNC:") == true

        /**
         * One lock per trust store directory, shared by every repository
         * instance in the process: SyncEngine and the screens each create
         * their own, and their metadata read/modify/writes must not interleave.
         */
        private val storeLocks = ConcurrentHashMap<String, Any>()

        fun lockFor(dir: File): Any = storeLocks.computeIfAbsent(dir.canonicalPath) { Any() }

        const val UNPARSEABLE_URL = "[unparseable url]"
        const val ILLEGAL_URI_CHARS = " \"<>\\^`{|}"

        /**
         * The import source recorded for [url]: scheme, host, port and path
         * only. Userinfo, the query and the fragment can carry credentials
         * (basic auth, signed-URL tokens), and the source is stored in the
         * metadata and in audit details that the audit log exports, so they
         * are dropped. Characters a URI never allows (quotes, spaces, braces)
         * are percent-encoded before parsing and the path is recorded decoded.
         * A URL that still does not parse as a hierarchical URL with a
         * server-based authority and a host is recorded without its text.
         */
        fun redactedUrl(url: String): String {
            val escaped = buildString {
                url.trim().forEach { c ->
                    if (c < ' ' || c == '\u007f' || c in ILLEGAL_URI_CHARS) {
                        append('%').append("%02X".format(c.code))
                    } else {
                        append(c)
                    }
                }
            }
            val uri = try {
                java.net.URI(escaped)
            } catch (e: java.net.URISyntaxException) {
                return UNPARSEABLE_URL
            }
            val scheme = uri.scheme
            if (uri.isOpaque || scheme == null) return UNPARSEABLE_URL
            // No host: record nothing, since the userinfo may sit in the raw authority or the path.
            val host = uri.host ?: return UNPARSEABLE_URL
            val port = if (uri.port != -1) ":${uri.port}" else ""
            return "$scheme://$host$port${uri.path.orEmpty()}"
        }
    }

    private fun saveMetadataSync(certs: List<TrustedCA>) {
        val array = JSONArray()
        certs.forEach { cert ->
            array.put(
                JSONObject().apply {
                    put("fingerprint", cert.fingerprint)
                    put("subjectDN", cert.subjectDN)
                    put("issuerDN", cert.issuerDN)
                    put("notBefore", cert.notBefore)
                    put("notAfter", cert.notAfter)
                    put("label", cert.label ?: JSONObject.NULL)
                    put("importedAt", cert.importedAt)
                    put("source", cert.source)
                    put("systemInstalled", cert.systemInstalled)
                }
            )
        }
        replaceFile(File(trustStoreDir, "metadata.json")) { fileWriter(it, array.toString()) }
    }

    /**
     * Let [write] fill an exclusive temp file and rename it over [target], so
     * a write that fails leaves [target] as it was. Callers hold the store lock.
     */
    private fun replaceFile(target: File, write: (File) -> Unit) {
        val tempFile = File.createTempFile("${target.name}.", ".tmp", trustStoreDir)
        try {
            write(tempFile)
            if (!tempFile.renameTo(target)) {
                throw IOException("cannot replace ${target.name}")
            }
        } finally {
            tempFile.delete()
        }
    }

    /**
     * Reads the trust-store metadata written by [saveMetadataSync].
     *
     * Uses `org.json` rather than pattern matching. The previous reader split
     * the document on `\{[^}]+\}`, so any value containing a closing brace —
     * a label or a DN — truncated its own object and silently dropped every
     * field after it. Entries that are individually malformed are still skipped
     * rather than failing the whole read; they mark the document as damaged.
     *
     * A row that does not say where its certificate came from is read as
     * [SOURCE_RECOVERED], so it anchors no chain.
     */
    private fun parseMetadata(json: String): StoredMetadata {
        val array = try {
            JSONArray(json)
        } catch (e: JSONException) {
            // Not a JSON array: no row can be read, which must not fail the read.
            return StoredMetadata(emptyList(), damaged = true)
        }

        val result = mutableListOf<TrustedCA>()
        for (i in 0 until array.length()) {
            val obj = array.optJSONObject(i) ?: continue
            val fingerprint = (obj.opt("fingerprint") as? String)?.takeIf { FINGERPRINT.matches(it) } ?: continue
            val source = (obj.opt("source") as? String)?.takeIf { it.isNotBlank() && it != SOURCE_UNKNOWN }
            result += TrustedCA(
                fingerprint = fingerprint,
                subjectDN = obj.optString("subjectDN"),
                issuerDN = obj.optString("issuerDN"),
                notBefore = obj.optLong("notBefore"),
                notAfter = obj.optLong("notAfter"),
                label = if (obj.isNull("label")) null else obj.optString("label"),
                importedAt = obj.optLong("importedAt"),
                source = source ?: SOURCE_RECOVERED,
                systemInstalled = obj.optBoolean("systemInstalled")
            )
        }
        return StoredMetadata(result, damaged = result.size != array.length())
    }

    private fun determineTrustLevel(certs: List<X509Certificate>): String {
        val rootSubject = certs.lastOrNull()?.issuerX500Principal?.name ?: ""
        return when {
            rootSubject.contains("StrongBox", ignoreCase = true) -> "hardware-backed"
            rootSubject.contains("TEE", ignoreCase = true) -> "tee-backed"
            rootSubject.contains("Android", ignoreCase = true) -> "android-ca"
            else -> "external-ca"
        }
    }
}
