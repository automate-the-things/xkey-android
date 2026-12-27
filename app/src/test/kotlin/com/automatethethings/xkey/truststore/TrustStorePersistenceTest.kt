/*
 * Copyright (c) 2026 Jeremy Hahn
 * Copyright (c) 2026 Automate The Things, LLC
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
package com.automatethethings.xkey.truststore

import android.content.Context
import io.mockk.coEvery
import io.mockk.every
import io.mockk.mockk
import com.automatethethings.xkey.testing.releaseMocks
import java.io.File
import java.io.IOException
import java.security.KeyStore
import java.security.Provider
import java.security.Security
import kotlinx.coroutines.test.runTest
import org.json.JSONArray
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

/**
 * Unit tests for how [TrustStoreRepository] persists and re-reads its metadata.
 *
 * `TrustStoreRepositoryTest` covers the trust decisions; this suite covers the
 * storage layer underneath them, which is a hand-rolled JSON writer and a
 * regex-based reader. Everything here is about what survives a restart: the
 * metadata is rewritten in full on every import and delete, so an escaping or
 * parsing bug silently rewrites the operator's trust store rather than failing
 * loudly.
 *
 * Each test gets its own [TemporaryFolder]-backed store through a mocked
 * [Context], and reloads through a *new* repository instance so nothing is
 * served from in-process state.
 */
class TrustStorePersistenceTest {

    @get:Rule
    val tempFolder = TemporaryFolder()

    private lateinit var context: Context
    private lateinit var caFetcher: CABundleFetcher
    private lateinit var repository: TrustStoreRepository
    private lateinit var storeDir: File

    @Before
    fun setUp() {
        storeDir = tempFolder.newFolder("trust_store")
        context = mockk()
        every { context.getDir("trust_store", Context.MODE_PRIVATE) } returns storeDir
        caFetcher = mockk()
        repository = TrustStoreRepository(context, caFetcher)
    }

    @After
    fun tearDown() {
        releaseMocks()
    }

    /** A second repository over the same directory: proves the data is on disk. */
    private fun reloaded() = TrustStoreRepository(context, caFetcher)

    private val metadataFile: File get() = File(storeDir, "metadata.json")

    private fun bundleOf(vararg pems: String): CABundleResult = CABundleResult(
        pemBundle = pems.joinToString("").toByteArray(),
        certificates = pems.map { TestCertificates.cert(it) },
        cacheControl = null
    )

    // -------------------------------------------------------------------------
    // Escaping
    // -------------------------------------------------------------------------

    @Test
    fun `labels and a source URL with JSON delimiters survive a reload`() = runTest {
        // The metadata reader splits objects on braces, so a closing brace inside a
        // value is the worst case for it; quotes, backslashes and control characters
        // must be escaped rather than dropped. Every entry must come back exactly.
        val labels = mapOf(
            TestCertificates.LEAF_A_PEM to """Corp "Root" CA \ archive\path""",
            TestCertificates.LEAF_B_PEM to "corp}team",
            TestCertificates.LEAF_C_PEM to "line one\nline two\tcolumn\rreturn {\"über\"} 日本\\"
        )
        labels.forEach { (pem, label) ->
            repository.importCertificate(TestCertificates.der(pem), label)
        }
        val url = """https://ca.example.com/"odd"/path"""
        coEvery { caFetcher.fetchBundle(url) } returns bundleOf(TestCertificates.LEAF_D_PEM)
        repository.importFromURL(url)
        val before = repository.getAllCertificates().sortedBy { it.fingerprint }

        val store = reloaded()
        val after = store.getAllCertificates().sortedBy { it.fingerprint }

        assertEquals(4, after.size)
        assertEquals(before, after)
        labels.forEach { (pem, label) ->
            val fingerprint = TestCertificates.fingerprint(pem)
            assertEquals(label, after.single { it.fingerprint == fingerprint }.label)
            assertTrue(store.hasCertificate(fingerprint))
        }
        val leafA = after.single {
            it.fingerprint == TestCertificates.fingerprint(TestCertificates.LEAF_A_PEM)
        }
        assertTrue(leafA.subjectDN.startsWith(TestCertificates.LEAF_A_CN))
        assertEquals(TestCertificates.LONG_LIVED_NOT_AFTER_MILLIS, leafA.notAfter)
        assertEquals("manual", leafA.source)
        val fromUrl = TestCertificates.fingerprint(TestCertificates.LEAF_D_PEM)
        assertEquals("url:$url", after.single { it.fingerprint == fromUrl }.source)
        assertTrue(store.hasCertificate(fromUrl))
    }

    // -------------------------------------------------------------------------
    // Full-file rewrites
    // -------------------------------------------------------------------------

    @Test
    fun `deleting one certificate preserves the metadata of the others`() = runTest {
        repository.importCertificate(
            TestCertificates.der(TestCertificates.LEAF_A_PEM),
            label = """first "quoted" label"""
        )
        repository.importCertificate(
            TestCertificates.der(TestCertificates.LEAF_B_PEM),
            label = "second\tlabel"
        )

        repository.deleteCertificate(TestCertificates.fingerprint(TestCertificates.LEAF_A_PEM))

        val remaining = reloaded().getAllCertificates()
        assertEquals(1, remaining.size)
        assertEquals("second\tlabel", remaining[0].label)
        assertEquals("manual", remaining[0].source)
        assertTrue(remaining[0].subjectDN.startsWith("CN=device-b.xkey.test"))
    }

    @Test
    fun `the system-installed flag survives a reload`() = runTest {
        repository.importCertificate(TestCertificates.der(TestCertificates.LEAF_A_PEM), "corp")
        val fingerprint = TestCertificates.fingerprint(TestCertificates.LEAF_A_PEM)

        repository.updateSystemInstalled(fingerprint, true)

        val stored = reloaded().getCertificate(fingerprint)!!
        assertTrue(stored.systemInstalled)
        assertEquals("corp", stored.label)
    }

    @Test
    fun `importing a second certificate keeps the first entry intact`() = runTest {
        repository.importCertificate(TestCertificates.der(TestCertificates.LEAF_A_PEM), "first")

        repository.importCertificate(TestCertificates.der(TestCertificates.LEAF_B_PEM), "second")

        val all = reloaded().getAllCertificates()
        assertEquals(2, all.size)
        assertEquals(
            setOf("first", "second"),
            all.mapNotNull { it.label }.toSet()
        )
    }

    @Test
    fun `clearAll wipes the metadata and the store still accepts imports`() = runTest {
        repository.importCertificate(TestCertificates.der(TestCertificates.LEAF_A_PEM))

        repository.clearAll()
        assertFalse(metadataFile.exists())
        assertEquals(0, reloaded().getCertificateCount())

        repository.importCertificate(TestCertificates.der(TestCertificates.LEAF_B_PEM), "after")

        val all = reloaded().getAllCertificates()
        assertEquals(1, all.size)
        assertEquals("after", all[0].label)
    }

    // -------------------------------------------------------------------------
    // Degraded metadata written by something else
    // -------------------------------------------------------------------------

    @Test
    fun `an entry missing its optional fields falls back to defaults`() = runTest {
        metadataFile.writeText(
            """[{"fingerprint":"${"ab".repeat(32)}","subjectDN":"CN=partial"}]"""
        )

        val all = repository.getAllCertificates()

        assertEquals(1, all.size)
        val entry = all.single()
        assertEquals("ab".repeat(32), entry.fingerprint)
        assertEquals("CN=partial", entry.subjectDN)
        assertEquals("", entry.issuerDN)
        assertEquals(0L, entry.notBefore)
        assertEquals(0L, entry.notAfter)
        assertEquals(0L, entry.importedAt)
        assertEquals("unknown", entry.source)
        assertNull(entry.label)
        assertFalse(entry.systemInstalled)
    }

    @Test
    fun `an entry without a fingerprint is skipped`() = runTest {
        metadataFile.writeText(
            """[{"subjectDN":"CN=no-fingerprint","source":"manual"},""" +
                """{"fingerprint":"${"cd".repeat(32)}","subjectDN":"CN=kept"}]"""
        )

        val all = repository.getAllCertificates()

        assertEquals(1, all.size)
        assertEquals("CN=kept", all.single().subjectDN)
    }

    @Test
    fun `a metadata document that is not an array yields nothing`() = runTest {
        metadataFile.writeText("""{"fingerprint":"${"ef".repeat(32)}"}""")

        assertTrue(repository.getAllCertificates().isEmpty())
    }

    @Test
    fun `an empty metadata array yields nothing`() = runTest {
        metadataFile.writeText("[]")

        assertTrue(repository.getAllCertificates().isEmpty())
        assertEquals(0, repository.getCertificateCount())
    }

    @Test
    fun `a non-boolean system-installed value is read as false`() = runTest {
        metadataFile.writeText(
            """[{"fingerprint":"${"ab".repeat(32)}","systemInstalled":"yes"}]"""
        )

        assertFalse(repository.getAllCertificates().single().systemInstalled)
    }

    @Test
    fun `a non-numeric timestamp is read as zero`() = runTest {
        metadataFile.writeText(
            """[{"fingerprint":"${"ab".repeat(32)}","notAfter":"soon","importedAt":"never"}]"""
        )

        val entry = repository.getAllCertificates().single()
        assertEquals(0L, entry.notAfter)
        assertEquals(0L, entry.importedAt)
        // A zero notAfter is in the past, so the entry shows up as expired.
        assertEquals(1, repository.getExpiredCertificates().size)
    }

    @Test
    fun `an explicit null label is read as null`() = runTest {
        metadataFile.writeText(
            """[{"fingerprint":"${"ab".repeat(32)}","label":null,"source":"manual"}]"""
        )

        assertNull(repository.getAllCertificates().single().label)
    }

    // -------------------------------------------------------------------------
    // A store that has lost its certificate files
    // -------------------------------------------------------------------------

    @Test
    fun `an anchor whose DER file has vanished is not usable for verification`() = runTest {
        repository.importInternalCACertificate(
            TestCertificates.cert(TestCertificates.ROOT_CA_A_PEM),
            "root A"
        )
        val fingerprint = TestCertificates.fingerprint(TestCertificates.ROOT_CA_A_PEM)
        assertTrue(File(storeDir, "$fingerprint.der").delete())

        val result = repository.verifyIDevIDChain(
            listOf(TestCertificates.der(TestCertificates.LEAF_A_PEM))
        )

        // The metadata still lists the anchor, but nothing can be loaded from it.
        assertEquals(1, repository.getAllCertificates().size)
        assertEquals(VerificationResult.NoTrustAnchors, result)
    }

    @Test
    fun `an anchor file that has been corrupted is ignored`() = runTest {
        repository.importInternalCACertificate(
            TestCertificates.cert(TestCertificates.ROOT_CA_A_PEM),
            "root A"
        )
        val fingerprint = TestCertificates.fingerprint(TestCertificates.ROOT_CA_A_PEM)
        File(storeDir, "$fingerprint.der").writeBytes(byteArrayOf(0x30, 0x00, 0x01))

        val result = repository.verifyIDevIDChain(
            listOf(TestCertificates.der(TestCertificates.LEAF_A_PEM))
        )

        assertEquals(VerificationResult.NoTrustAnchors, result)
    }

    @Test
    fun `a certificate listed in the metadata but missing on disk reports absent`() = runTest {
        repository.importCertificate(TestCertificates.der(TestCertificates.LEAF_A_PEM))
        val fingerprint = TestCertificates.fingerprint(TestCertificates.LEAF_A_PEM)
        assertTrue(File(storeDir, "$fingerprint.der").delete())

        assertFalse(repository.hasCertificate(fingerprint))
        assertNull(repository.getCertificateDER(fingerprint))

        // Deleting must still clear the orphaned metadata row. Reporting failure
        // and leaving it behind would strand the entry: it stays listed forever
        // and only clearAll() could remove it.
        assertTrue(repository.deleteCertificate(fingerprint))
        assertNull(repository.getCertificate(fingerprint))

        // Nothing is left to delete the second time round.
        assertFalse(repository.deleteCertificate(fingerprint))
    }

    // -------------------------------------------------------------------------
    // A store that cannot be written
    // -------------------------------------------------------------------------

    @Test
    fun `importFromURL records an error when a certificate cannot be stored`() = runTest {
        // getDir points at a regular file, so every write into it fails.
        val blocked = tempFolder.newFile("not-a-directory")
        val blockedContext = mockk<Context>()
        every { blockedContext.getDir("trust_store", Context.MODE_PRIVATE) } returns blocked
        val blockedFetcher = mockk<CABundleFetcher>()
        coEvery { blockedFetcher.fetchBundle(any()) } returns bundleOf(TestCertificates.LEAF_A_PEM)

        val result = TrustStoreRepository(blockedContext, blockedFetcher)
            .importFromURL("https://ca.example.com")

        assertEquals(0, result.imported)
        assertEquals(0, result.skipped)
        assertEquals(1, result.errors.size)
        assertTrue(result.errors[0], result.errors[0].startsWith("Failed to store certificate"))
    }

    // -------------------------------------------------------------------------
    // Damaged metadata
    // -------------------------------------------------------------------------

    private val leafA = TestCertificates.fingerprint(TestCertificates.LEAF_A_PEM)
    private val leafB = TestCertificates.fingerprint(TestCertificates.LEAF_B_PEM)
    private val leafC = TestCertificates.fingerprint(TestCertificates.LEAF_C_PEM)

    private suspend fun importLeaf(pem: String, label: String? = null, store: TrustStoreRepository = repository) =
        store.importCertificate(TestCertificates.der(pem), label)

    private suspend fun listed(): Set<String> = reloaded().getAllCertificates().map { it.fingerprint }.toSet()

    /** The files that are neither the metadata nor a certificate: the kept copies. */
    private fun keptCopies(): List<String> = storeDir.listFiles().orEmpty()
        .filter { it.name != "metadata.json" && !it.name.endsWith(".der") }
        .map { it.readText() }

    /** Every file of the store with its content. */
    private fun snapshot(): Map<String, String> = storeDir.listFiles().orEmpty()
        .filter { it.isFile }
        .associate { it.name to TestCertificates.sha256Hex(it.readBytes()) }

    /** Puts a directory in the place of metadata.json, so that reading it fails. */
    private fun makeMetadataUnreadable() {
        metadataFile.delete()
        assertTrue(metadataFile.mkdir())
    }

    /** A repository that writes a part of the copy of damaged metadata and then fails. */
    private fun repositoryFailingToCopy() = TrustStoreRepository(
        context,
        caFetcher,
        fileCopier = { _, to ->
            to.writeText("par")
            throw IOException("disk full")
        }
    )

    private suspend fun assertIoFailure(block: suspend () -> Unit) {
        val error = runCatching { block() }.exceptionOrNull()
        assertTrue("expected an IOException but was $error", error is IOException)
    }

    @Test
    fun `an import over metadata that is not JSON lists every certificate and keeps the bytes`() = runTest {
        importLeaf(TestCertificates.LEAF_A_PEM)
        importLeaf(TestCertificates.LEAF_B_PEM)
        metadataFile.writeText("""[{"fingerprint":"$leafA","sub""")

        assertNotNull(importLeaf(TestCertificates.LEAF_C_PEM, "new"))

        assertEquals(setOf(leafA, leafB, leafC), listed())
        assertEquals(listOf("""[{"fingerprint":"$leafA","sub"""), keptCopies())
        val rebuilt = reloaded().getCertificate(leafA)!!
        assertTrue(rebuilt.subjectDN, rebuilt.subjectDN.startsWith(TestCertificates.LEAF_A_CN))
        assertEquals(TestCertificates.LONG_LIVED_NOT_AFTER_MILLIS, rebuilt.notAfter)
        assertEquals("sync:recovered", rebuilt.source)
        assertEquals("manual", reloaded().getCertificate(leafC)!!.source)
    }

    @Test
    fun `an import over metadata that is not an array lists every certificate and keeps the bytes`() = runTest {
        importLeaf(TestCertificates.LEAF_A_PEM)
        metadataFile.writeText("""{"fingerprint":"$leafA"}""")

        importLeaf(TestCertificates.LEAF_B_PEM)

        assertEquals(setOf(leafA, leafB), listed())
        assertEquals(listOf("""{"fingerprint":"$leafA"}"""), keptCopies())
    }

    @Test
    fun `a synced certificate that is present already still rebuilds damaged metadata`() = runTest {
        importLeaf(TestCertificates.LEAF_A_PEM)
        importLeaf(TestCertificates.LEAF_B_PEM)
        metadataFile.writeText("damaged")

        assertNull(repository.importSyncedCertificate(TestCertificates.der(TestCertificates.LEAF_A_PEM)))

        assertEquals(setOf(leafA, leafB), listed())
        assertEquals(listOf("damaged"), keptCopies())
    }

    @Test
    fun `one malformed row is rebuilt and the good rows stay as they are`() = runTest {
        importLeaf(TestCertificates.LEAF_A_PEM, "first")
        importLeaf(TestCertificates.LEAF_B_PEM, "second")
        val goodRow = repository.getCertificate(leafA)
        val rows = JSONArray(metadataFile.readText())
        rows.getJSONObject(1).remove("fingerprint")
        metadataFile.writeText(rows.toString())

        importLeaf(TestCertificates.LEAF_C_PEM)

        assertEquals(setOf(leafA, leafB, leafC), listed())
        assertEquals(goodRow, reloaded().getCertificate(leafA))
        assertEquals("sync:recovered", reloaded().getCertificate(leafB)!!.source)
        assertEquals(listOf(rows.toString()), keptCopies())
    }

    @Test
    fun `updating the system flag over damaged metadata keeps every certificate listed`() = runTest {
        importLeaf(TestCertificates.LEAF_A_PEM)
        importLeaf(TestCertificates.LEAF_B_PEM)
        metadataFile.writeText("damaged")

        repository.updateSystemInstalled(leafA, true)

        assertEquals(setOf(leafA, leafB), listed())
        assertTrue(reloaded().getCertificate(leafA)!!.systemInstalled)
        assertEquals(listOf("damaged"), keptCopies())
    }

    @Test
    fun `deleting a certificate over damaged metadata keeps the others listed`() = runTest {
        importLeaf(TestCertificates.LEAF_A_PEM)
        importLeaf(TestCertificates.LEAF_B_PEM)
        metadataFile.writeText("damaged")

        assertTrue(repository.deleteCertificate(leafA))

        assertEquals(setOf(leafB), listed())
        assertFalse(File(storeDir, "$leafA.der").exists())
        assertEquals(listOf("damaged"), keptCopies())
    }

    @Test
    fun `metadata that cannot be read fails every write and adds or removes no certificate`() = runTest {
        importLeaf(TestCertificates.LEAF_A_PEM)
        makeMetadataUnreadable()
        val before = snapshot()

        assertIoFailure { importLeaf(TestCertificates.LEAF_B_PEM) }
        assertIoFailure { repository.updateSystemInstalled(leafA, true) }
        assertFalse(repository.deleteCertificate(leafA))

        assertEquals(before, snapshot())
        assertTrue(metadataFile.isDirectory)
        assertTrue("a sync would take the store for missing", repository.hasCertificate(leafA))
        assertTrue(repository.getAllCertificates().isEmpty())
    }

    @Test
    fun `a write fails and changes nothing when the damaged metadata cannot be kept`() = runTest {
        importLeaf(TestCertificates.LEAF_A_PEM)
        metadataFile.writeText("damaged")
        val before = snapshot()
        val failing = repositoryFailingToCopy()

        assertIoFailure { importLeaf(TestCertificates.LEAF_B_PEM, store = failing) }
        assertIoFailure { failing.updateSystemInstalled(leafA, true) }
        assertFalse(failing.deleteCertificate(leafA))

        assertEquals(before, snapshot())
    }

    @Test
    fun `a rebuilt entry anchors no chain until the certificate is added on the phone again`() = runTest {
        importLeaf(TestCertificates.INTERMEDIATE_A_PEM, "corp")
        val chain = listOf(TestCertificates.der(TestCertificates.LEAF_VIA_INTERMEDIATE_PEM))
        assertTrue(repository.verifyIDevIDChain(chain) is VerificationResult.Valid)
        metadataFile.writeText("damaged")
        importLeaf(TestCertificates.EXPIRED_LEAF_A_PEM)
        repository.deleteCertificate(TestCertificates.fingerprint(TestCertificates.EXPIRED_LEAF_A_PEM))

        assertEquals(1, repository.getCertificateCount())
        assertEquals(VerificationResult.NoTrustAnchors, repository.verifyIDevIDChain(chain))

        assertNotNull(importLeaf(TestCertificates.INTERMEDIATE_A_PEM))
        assertTrue(repository.verifyIDevIDChain(chain) is VerificationResult.Valid)
    }

    @Test
    fun `metadata damaged a second time does not replace the first copy`() = runTest {
        importLeaf(TestCertificates.LEAF_A_PEM)
        metadataFile.writeText("damaged once")
        importLeaf(TestCertificates.LEAF_B_PEM)
        metadataFile.writeText("damaged twice")
        importLeaf(TestCertificates.LEAF_C_PEM)

        assertEquals(setOf("damaged once", "damaged twice"), keptCopies().toSet())
        assertEquals(setOf(leafA, leafB, leafC), listed())
    }

    @Test
    fun `repeated failed writes over the same damaged metadata keep one copy`() = runTest {
        importLeaf(TestCertificates.LEAF_A_PEM)
        metadataFile.writeText("damaged")
        val failing = TrustStoreRepository(context, caFetcher, fileWriter = { _, _ -> throw IOException("disk full") })

        repeat(2) { assertIoFailure { importLeaf(TestCertificates.LEAF_B_PEM, store = failing) } }

        assertEquals("damaged", metadataFile.readText())
        assertEquals(listOf("damaged"), keptCopies())
        assertFalse(File(storeDir, "$leafB.der").exists())
    }

    @Test
    fun `a file that is not the certificate it is named after is not listed`() = runTest {
        File(storeDir, "$leafA.der").writeBytes(TestCertificates.der(TestCertificates.LEAF_B_PEM))
        File(storeDir, "${"ab".repeat(32)}.der").writeText("no certificate")
        metadataFile.writeText("damaged")

        importLeaf(TestCertificates.LEAF_C_PEM)

        assertEquals(setOf(leafC), listed())
    }

    @Test
    fun `reads of damaged metadata list nothing and write nothing`() = runTest {
        importLeaf(TestCertificates.LEAF_A_PEM)
        metadataFile.writeText("damaged")
        val before = snapshot()

        assertTrue(repository.getAllCertificates().isEmpty())
        assertTrue(repository.hasCertificate(leafA))
        assertFalse(repository.hasCertificate(leafB))

        assertEquals(before, snapshot())
    }

    @Test
    fun `clearAll over damaged metadata removes the certificates and every kept copy`() = runTest {
        importLeaf(TestCertificates.LEAF_A_PEM)
        metadataFile.writeText("damaged once")
        importLeaf(TestCertificates.LEAF_B_PEM)
        metadataFile.writeText("damaged twice")

        val result = repository.clearAll()

        assertTrue(result.complete)
        assertEquals(setOf(leafA, leafB), result.removed.toSet())
        assertEquals(emptyList<String>(), storeDir.list().orEmpty().toList())
    }

    @Test
    fun `clearAll over damaged metadata lists a certificate it cannot remove and keeps the bytes`() = runTest {
        importLeaf(TestCertificates.LEAF_A_PEM)
        importLeaf(TestCertificates.LEAF_B_PEM)
        metadataFile.writeText("damaged")
        val stubborn = TrustStoreRepository(
            context,
            caFetcher,
            fileDeleter = { file -> if (file.name == "$leafB.der") false else file.delete() }
        )

        val result = stubborn.clearAll()

        assertEquals(listOf(leafA), result.removed)
        assertEquals(listOf(leafB), result.failed)
        assertEquals(setOf(leafB), listed())
        assertEquals(listOf("damaged"), keptCopies())
    }

    /** Runs [block] with an empty system certificate store, which a JVM does not have. */
    private suspend fun withSystemStore(block: suspend () -> Unit) {
        val provider = object : Provider("EmptySystemStore", 1.0,"empty AndroidCAStore") {
            init {
                put("KeyStore.AndroidCAStore", "sun.security.pkcs12.PKCS12KeyStore")
            }
        }
        Security.addProvider(provider)
        try {
            assertEquals(provider, KeyStore.getInstance("AndroidCAStore").provider)
            block()
        } finally {
            Security.removeProvider(provider.name)
        }
    }

    @Test
    fun `refreshing the system status rebuilds damaged metadata`() = runTest {
        importLeaf(TestCertificates.LEAF_A_PEM)
        metadataFile.writeText("damaged")

        withSystemStore { repository.refreshSystemInstallStatus() }

        assertEquals(setOf(leafA), listed())
        assertEquals(listOf("damaged"), keptCopies())
    }

    @Test
    fun `refreshing the system status changes nothing when damaged metadata cannot be repaired`() = runTest {
        importLeaf(TestCertificates.LEAF_A_PEM)
        metadataFile.writeText("damaged")
        val before = snapshot()

        withSystemStore {
            repositoryFailingToCopy().refreshSystemInstallStatus()
            assertEquals(before, snapshot())
            makeMetadataUnreadable()
            repository.refreshSystemInstallStatus()
        }

        assertTrue(metadataFile.isDirectory)
        assertTrue(File(storeDir, "$leafA.der").exists())
    }

    // -------------------------------------------------------------------------
    // Default construction
    // -------------------------------------------------------------------------

    @Test
    fun `a repository built without an injected fetcher still stores certificates`() = runTest {
        // This is how the app constructs it: the CA-bundle fetcher (and the
        // OkHttp client behind it) is only built because of the default argument.
        val store = TrustStoreRepository(context)

        val imported = store.importCertificate(
            TestCertificates.der(TestCertificates.LEAF_A_PEM),
            "default construction"
        )

        assertNotNull(imported)
        assertEquals(1, store.getCertificateCount())
        assertTrue(
            store.hasCertificate(TestCertificates.fingerprint(TestCertificates.LEAF_A_PEM))
        )
    }

    // -------------------------------------------------------------------------
    // Expiry queries against reloaded metadata
    // -------------------------------------------------------------------------

    @Test
    fun `expiry queries work against reloaded metadata`() = runTest {
        repository.importCertificate(TestCertificates.der(TestCertificates.LEAF_A_PEM))
        repository.importCertificate(TestCertificates.der(TestCertificates.EXPIRED_LEAF_A_PEM))

        val store = reloaded()

        assertEquals(1, store.getExpiredCertificates().size)
        assertEquals(1, store.getExpiringCertificates(days = 0).size)
        assertEquals(2, store.getExpiringCertificates(days = 40_000).size)
    }
}
