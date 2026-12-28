package com.automatethethings.xkey.enterprise

import android.app.Application
import com.automatethethings.xkey.crypto.AppSealKeyring
import com.automatethethings.xkey.policy.PolicySignatureClass
import com.automatethethings.xkey.ui.FakeAndroidKeyStore
import java.io.File
import java.time.Clock
import java.time.Instant
import java.time.ZoneOffset
import kotlinx.coroutines.runBlocking
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/**
 * The policy file test vector shared with the desktop: signed files, the key
 * they are checked with and the outcome each one has on both sides.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36], application = Application::class)
class PolicyVectorTest {
    @get:Rule
    val temp = TemporaryFolder()

    private class Case(val file: String, val key: String, val verifyAt: Instant, val outcome: String)

    @Before
    fun setUp() {
        FakeAndroidKeyStore.install()
        forgetKeys()
    }

    private fun forgetKeys() {
        FakeAndroidKeyStore.clear()
        AppSealKeyring.uninstallForTest()
    }

    @After
    fun tearDown() {
        AppSealKeyring.uninstallForTest()
        FakeAndroidKeyStore.clear()
    }

    private fun cases(dir: File): List<Case> {
        val cases = JSONObject(File(dir, PolicyVectorWriter.CASES).readText()).getJSONArray("cases")
        return List(cases.length()) { cases.getJSONObject(it) }.map {
            Case(
                it.getString("file"),
                it.getString("key"),
                Instant.parse(it.getString("verify_at")),
                it.getString("outcome"),
            )
        }
    }

    /** Hands the file of [case] to an intake before an empty store, as a first import with the case's key. */
    private fun assertOutcome(dir: File, case: Case) {
        // A seal key of an earlier case without that case's record would read as a lost record.
        forgetKeys()
        val audit = RecordingPolicyAudit()
        val record = File(temp.newFolder(), EnterprisePolicyStore.FILE_NAME)
        val store = EnterprisePolicyStore(record, Clock.fixed(case.verifyAt, ZoneOffset.UTC), audit)
        val key = File(dir, case.key).readText().trim().chunked(2).map { it.toInt(16).toByte() }.toByteArray()
        val delivery = PolicyDelivery(File(dir, case.file).readBytes(), offeredKey = key)

        val result = runBlocking { PolicyIntake.of(store, audit).submitPolicy(PolicySourceKind.USER_IMPORT, delivery) }

        if (case.outcome == PolicyVectorWriter.APPLIED) {
            assertTrue("${case.file}: $result", result is ApplyResult.Applied)
            val applied = store.effectivePolicy.value as EffectivePolicy.Applied
            assertEquals(17L, applied.policy.policySerial)
            assertEquals("example-org", applied.policy.orgId)
            assertEquals(case.file, ACCEPTED[case.file], applied.signatureClass)
            assertEquals(emptyList<Any>(), audit.refusals)
        } else {
            val reason = RefusalReason.valueOf(case.outcome)
            assertEquals(case.file, ApplyResult.Refused(reason), result)
            assertEquals(case.file, listOf(reason), audit.refusals.map { it.first })
            assertEquals(case.file, EffectivePolicy.None, store.effectivePolicy.value)
        }
    }

    private fun assertRefusals(dir: File) {
        val refused = cases(dir).filter { it.outcome != PolicyVectorWriter.APPLIED }
        assertEquals(REFUSED, refused.associate { it.file to it.outcome })
        refused.forEach { assertOutcome(dir, it) }
    }

    private fun assertAccepted(dir: File) {
        val accepted = cases(dir).filter { it.outcome == PolicyVectorWriter.APPLIED }
        assertEquals(ACCEPTED.keys.toList(), accepted.map { it.file })
        accepted.forEach { assertOutcome(dir, it) }
    }

    private fun assertHashes(dir: File) {
        val listed = File(dir, PolicyVectorWriter.SUMS).readLines().associate { line ->
            line.substringAfter("  ") to line.substringBefore("  ")
        }
        val files = dir.listFiles()!!.filter { it.name != PolicyVectorWriter.SUMS }
        assertEquals(files.associate { it.name to PolicyVectorWriter.sha256(it.readBytes()) }, listed)
        val named = cases(dir).flatMap { listOf(it.file, it.key) } + PolicyVectorWriter.CASES
        assertEquals(named.toSet(), listed.keys)
    }

    @Test
    fun `every vector file has its listed hash and the list has the pinned hash`() {
        assertHashes(VECTOR)
        assertEquals(SUMS_SHA256, PolicyVectorWriter.sha256(File(VECTOR, PolicyVectorWriter.SUMS).readBytes()))
    }

    @Test
    fun `each accepted file is applied with the class of its signature`() = assertAccepted(VECTOR)

    @Test
    fun `each refused file gets its listed reason`() = assertRefusals(VECTOR)

    @Test
    fun `a vector written with a fresh key gives the listed outcomes`() {
        val dir = temp.newFolder("vector")
        PolicyVectorWriter.write(dir)

        assertHashes(dir)
        assertAccepted(dir)
        assertRefusals(dir)
    }

    /**
     * Not a check: writes the committed vector again, and is skipped unless
     * XKEY_POLICY_VECTOR_DIR names the directory to write into:
     *
     *     XKEY_POLICY_VECTOR_DIR="$PWD/app/src/test/resources/enterprise-policy/jws-vector" \
     *         ./gradlew :app:testDebugUnitTest --tests '*PolicyVectorTest' --rerun
     *
     * A run makes new keys, so all the files change together, and so does the
     * pinned hash in this class, here and in the desktop project.
     */
    @Test
    fun `write the committed vector when a directory is named`() {
        val dir = System.getenv(OUTPUT_ENV).orEmpty()
        assumeTrue("$OUTPUT_ENV is not set", dir.isNotBlank())
        PolicyVectorWriter.write(File(dir))
    }

    private companion object {
        const val OUTPUT_ENV = "XKEY_POLICY_VECTOR_DIR"

        /** The committed vector, read from the module directory that unit tests run in. */
        val VECTOR = File("src/test/resources/enterprise-policy/jws-vector")

        /** The SHA-256 of the committed hash list; the desktop pins the same value. */
        const val SUMS_SHA256 = "2cc1aca779ebd2c4502a82305794cffef6c21599d86f7551ac5a7fa3c7a35577"

        val ACCEPTED = mapOf(
            PolicyVectorWriter.ACCEPTED to PolicySignatureClass.CLASSICAL,
            PolicyVectorWriter.ACCEPTED_COMPOSITE to PolicySignatureClass.HYBRID,
        )

        val REFUSED = mapOf(
            "refused-header-changed.jws" to "BAD_SIGNATURE",
            "refused-payload-changed.jws" to "BAD_SIGNATURE",
            "refused-typ.jws" to "BAD_FORMAT",
            "refused-alg.jws" to "BAD_ALG",
            "refused-extra-header.jws" to "BAD_FORMAT",
            "refused-envelope.json" to "BAD_FORMAT",
            "refused-composite-ecdsa-part.jws" to "BAD_SIGNATURE",
            "refused-composite-ml-dsa-part.jws" to "BAD_SIGNATURE",
        )
    }
}
