package com.automatethethings.xkey.ui

import android.Manifest
import android.app.Activity
import android.app.Application
import android.content.Intent
import android.os.Looper
import android.widget.TextView
import androidx.appcompat.app.AlertDialog
import com.automatethethings.xkey.R
import com.automatethethings.xkey.crypto.AppSealKeyring
import com.automatethethings.xkey.enterprise.ApplyResult
import com.automatethethings.xkey.enterprise.EffectivePolicy
import com.automatethethings.xkey.enterprise.EnterprisePolicyStore
import com.automatethethings.xkey.enterprise.PolicyAuditSink
import com.automatethethings.xkey.enterprise.PolicyIntake
import com.automatethethings.xkey.enterprise.PolicySourceKind
import com.automatethethings.xkey.enterprise.PolicyTestSigner.p256
import com.automatethethings.xkey.enterprise.PolicyTestSigner.payload
import com.automatethethings.xkey.enterprise.PolicyTestSigner.sign
import com.automatethethings.xkey.enterprise.PolicyTestSigner.spki
import com.automatethethings.xkey.enterprise.PolicyVectorWriter
import com.automatethethings.xkey.enterprise.RefusalReason
import com.automatethethings.xkey.qr.DecodedQrCode
import com.automatethethings.xkey.qr.PolicyQrSetImageWriter
import com.automatethethings.xkey.qr.QrCodeScannerHelper
import java.io.File
import java.time.Clock
import java.time.Instant
import java.time.ZoneOffset
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.android.controller.ActivityController
import org.robolectric.annotation.Config

/**
 * A policy scanned from a QR code: the Settings section's scan result is
 * handed to [PolicyImportActivity] as shared text, so the file import's
 * preview and confirmation decide what is applied, with kind `USER_IMPORT`.
 * The scanner's own result is stubbed with [QrScanResult.from], except for a
 * policy in several codes: there the scanner reads the committed images.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36], application = Application::class)
class PolicyQrImportTest {

    @get:Rule
    val temp = TemporaryFolder()

    private val clock = Clock.fixed(Instant.parse("2026-06-01T00:00:00Z"), ZoneOffset.UTC)
    private val soKey = p256()
    private lateinit var sink: SourceSink
    private lateinit var store: EnterprisePolicyStore
    private val controllers = mutableListOf<ActivityController<*>>()

    /** Records the carrier of every applied policy and every refusal. */
    private class SourceSink : PolicyAuditSink {
        val applied = mutableListOf<Pair<Long, PolicySourceKind>>()
        val refused = mutableListOf<Pair<RefusalReason, PolicySourceKind>>()

        override fun applied(serial: Long, orgId: String, source: PolicySourceKind, keyId: String, origin: String?) {
            applied += serial to source
        }

        override fun refused(reason: RefusalReason, source: PolicySourceKind, serial: Long?, origin: String?) {
            refused += reason to source
        }

        override fun keyRotated(fromKeyId: String, toKeyId: String, serial: Long) = Unit
    }

    @Before
    fun setUp() {
        FakeAndroidKeyStore.install()
        FakeAndroidKeyStore.clear()
        AppSealKeyring.uninstallForTest()
        sink = SourceSink()
        store = EnterprisePolicyStore(File(temp.newFolder("policy"), EnterprisePolicyStore.FILE_NAME), clock, sink)
        PolicyImportActivity.intakeForTest = PolicyIntake.of(store, sink)
        runBlocking {
            val result = store.applyPolicy(sign(payload(3), soKey), PolicySourceKind.MANAGED_CONFIGURATION, null, spki(soKey))
            assertTrue("applied: $result", result is ApplyResult.Applied)
        }
        sink.applied.clear()
    }

    @After
    fun tearDown() {
        controllers.forEach { it.destroy() }
        PolicyImportActivity.intakeForTest = null
        QrScannerActivity.frameSourceForTest = null
        AppSealKeyring.uninstallForTest()
        FakeAndroidKeyStore.clear()
    }

    private fun host(): Activity = Robolectric.buildActivity(Activity::class.java).setup().also { controllers += it }.get()

    /** The scanner's result for a code holding [value], as the section's launcher reads it. */
    private fun scanned(value: String): QrScanResult = QrScanResult.from(
        Activity.RESULT_OK,
        Intent().putExtra(QrScannerActivity.EXTRA_SCANNED_URI, value).getStringExtra(QrScannerActivity.EXTRA_SCANNED_URI),
    )

    private fun appliedSerial(): Long = (store.effectivePolicy.value as EffectivePolicy.Applied).policy.policySerial

    private fun PolicyImportActivity.awaitUntil(done: (PolicyImportActivity) -> Boolean) {
        val deadline = System.currentTimeMillis() + 10_000
        while (true) {
            shadowOf(Looper.getMainLooper()).idle()
            if (done(this)) return
            check(System.currentTimeMillis() < deadline) { "timed out; status: ${statusView.text}" }
            Thread.sleep(10)
        }
    }

    /** Runs the section's scan handling on [host] and returns the activity it started, if any. */
    private fun handOver(host: Activity, scan: QrScanResult, messages: MutableList<String> = mutableListOf()): Intent? {
        host.onPolicyScanResult(scan) { messages += it }
        return shadowOf(host).nextStartedActivity
    }

    @Test
    fun `the scan button asks the scanner for a policy`() {
        val intent = policyScanIntent(host())
        assertEquals(QrScannerActivity::class.java.name, intent.component?.className)
        assertEquals(QrPayloadKind.POLICY, QrPayloadKind.fromExtra(intent.getStringExtra(QrScannerActivity.EXTRA_PAYLOAD_KIND)))
    }

    @Test
    fun `a scanned policy file reaches the confirm dialog and is applied once as a user import`() {
        val policyFile = String(sign(payload(4), soKey), Charsets.UTF_8)
        val started = handOver(host(), scanned(policyFile))
        assertNotNull(started)
        assertEquals(PolicyImportActivity::class.java.name, started!!.component?.className)
        assertEquals(Intent.ACTION_SEND, started.action)
        assertEquals(policyFile, started.getStringExtra(Intent.EXTRA_TEXT))

        val controller = Robolectric.buildActivity(PolicyImportActivity::class.java, started).setup()
        controllers += controller
        val activity = controller.get()
        activity.awaitUntil { it.confirmDialog != null }
        val message = activity.confirmDialog!!.findViewById<TextView>(android.R.id.message)!!.text.toString()
        assertTrue(message, message.contains("Serial: 4"))
        assertEquals(3L, appliedSerial())
        assertEquals(emptyList<Pair<Long, PolicySourceKind>>(), sink.applied)

        activity.confirmDialog!!.getButton(AlertDialog.BUTTON_POSITIVE).performClick()
        activity.awaitUntil { it.isFinishing }
        assertEquals(4L, appliedSerial())
        assertEquals(listOf(4L to PolicySourceKind.USER_IMPORT), sink.applied)
    }

    /** Shows the committed images to the policy scanner in this order and returns its result. */
    private fun scanImages(positions: List<Int>): QrScanResult {
        var show: ((QrCodeScannerHelper.Frame) -> Unit)? = null
        QrScannerActivity.frameSourceForTest = object : QrCodeScannerHelper.FrameSource {
            override fun bind(analyzer: (QrCodeScannerHelper.Frame) -> Unit) {
                show = analyzer
            }

            override fun unbind() {
                show = null
            }
        }
        shadowOf(RuntimeEnvironment.getApplication()).grantPermissions(Manifest.permission.CAMERA)
        val controller = Robolectric.buildActivity(QrScannerActivity::class.java, policyScanIntent(host())).setup()
        controllers += controller
        val scanner = controller.get()
        positions.forEach { position ->
            assertFalse("the scanner reads on before image $position", scanner.isFinishing)
            show!!(object : QrCodeScannerHelper.Frame {
                override fun decode(onBarcodes: (List<DecodedQrCode>) -> Unit, onFailure: () -> Unit) {
                    onBarcodes(listOf(PolicyQrSetImageWriter.read(PolicyQrSetImageWriter.image(QR_SET, position))))
                }

                override fun close() = Unit
            })
            shadowOf(Looper.getMainLooper()).idle()
        }
        assertTrue("the set is complete", scanner.isFinishing)
        val result = shadowOf(scanner)
        return QrScanResult.from(result.resultCode, result.resultIntent.getStringExtra(QrScannerActivity.EXTRA_SCANNED_URI))
    }

    @Test
    fun `a composite-signed policy in several codes reaches the confirm dialog and is applied once`() {
        // The policy in force names the composite key as the next one.
        val nextKey = File(VECTOR, PolicyVectorWriter.COMPOSITE_SO_KEY).readText().trim()
            .chunked(2).map { it.toInt(16).toByte() }.toByteArray()
        store = EnterprisePolicyStore(File(temp.newFolder("composite"), EnterprisePolicyStore.FILE_NAME), clock, sink)
        PolicyImportActivity.intakeForTest = PolicyIntake.of(store, sink)
        AppSealKeyring.uninstallForTest()
        FakeAndroidKeyStore.clear()
        val first = sign(payload(3, next = nextKey, orgId = "example-org"), soKey)
        runBlocking {
            val result = store.applyPolicy(first, PolicySourceKind.MANAGED_CONFIGURATION, null, spki(soKey))
            assertTrue("applied: $result", result is ApplyResult.Applied)
        }
        sink.applied.clear()

        val scan = scanImages(listOf(2, 0, 0, 3, 1))
        val started = handOver(host(), scan)!!
        assertEquals(COMPOSITE_FILE.readText(), started.getStringExtra(Intent.EXTRA_TEXT))
        val controller = Robolectric.buildActivity(PolicyImportActivity::class.java, started).setup()
        controllers += controller
        val activity = controller.get()
        activity.awaitUntil { it.confirmDialog != null }
        val message = activity.confirmDialog!!.findViewById<TextView>(android.R.id.message)!!.text.toString()
        assertTrue(message, message.contains("Serial: 17"))
        assertEquals("nothing is applied before the user confirms", 3L, appliedSerial())
        assertEquals(emptyList<Pair<Long, PolicySourceKind>>(), sink.applied)

        activity.confirmDialog!!.getButton(AlertDialog.BUTTON_POSITIVE).performClick()
        activity.awaitUntil { it.isFinishing }
        assertEquals(17L, appliedSerial())
        assertEquals(listOf(17L to PolicySourceKind.USER_IMPORT), sink.applied)
        assertEquals(emptyList<Pair<RefusalReason, PolicySourceKind>>(), sink.refused)
    }

    private fun assertImagesHoldTheFile(dir: File) {
        val file = COMPOSITE_FILE.readBytes()
        val codes = List(PolicyQrSetImageWriter.COUNT) {
            PolicyQrSetImageWriter.read(PolicyQrSetImageWriter.image(dir, it))
        }
        assertEquals(PolicyQrSetImageWriter.COUNT, dir.listFiles()!!.size)
        assertArrayEquals(file, codes.joinToString("") { it.text }.toByteArray())
        val parity = file.fold(0) { sum, byte -> sum xor byte.toInt() }
        assertEquals(
            List(codes.size) { DecodedQrCode.PlaceInSet(it, codes.size, parity) },
            codes.map { it.place }
        )
    }

    @Test
    fun `the committed images hold the composite-signed file byte for byte`() = assertImagesHoldTheFile(QR_SET)

    @Test
    fun `newly written images hold the file too`() {
        val dir = temp.newFolder("images")
        PolicyQrSetImageWriter.write(COMPOSITE_FILE.readBytes(), dir)

        assertImagesHoldTheFile(dir)
    }

    /**
     * Not a check: writes the committed images again, after a change of the vector's
     * composite-signed file, and is skipped unless XKEY_POLICY_QR_SET_DIR names the
     * directory to write into:
     *
     *     XKEY_POLICY_QR_SET_DIR="$PWD/app/src/test/resources/enterprise-policy/qr-set" \
     *         ./gradlew :app:testDebugUnitTest --tests '*PolicyQrImportTest' --rerun
     */
    @Test
    fun `write the committed images when a directory is named`() {
        val dir = System.getenv(OUTPUT_ENV).orEmpty()
        assumeTrue("$OUTPUT_ENV is not set", dir.isNotBlank())
        PolicyQrSetImageWriter.write(COMPOSITE_FILE.readBytes(), File(dir))
    }

    @Test
    fun `a scanned policy file from another key is refused on the import screen`() {
        val policyFile = String(sign(payload(4), p256()), Charsets.UTF_8)
        val started = handOver(host(), scanned(policyFile))!!
        val controller = Robolectric.buildActivity(PolicyImportActivity::class.java, started).setup()
        controllers += controller
        val activity = controller.get()
        activity.awaitUntil { it.statusView.text.toString() != it.getString(R.string.policy_import_checking) }
        assertNull(activity.confirmDialog)
        assertEquals(3L, appliedSerial())
        assertEquals(listOf(RefusalReason.WRONG_KEY to PolicySourceKind.USER_IMPORT), sink.refused)
    }

    @Test
    fun `a scanned policy file of another organization is refused on the import screen`() {
        val policyFile = String(sign(payload(4, orgId = "example.net"), soKey), Charsets.UTF_8)
        val started = handOver(host(), scanned(policyFile))!!
        val controller = Robolectric.buildActivity(PolicyImportActivity::class.java, started).setup()
        controllers += controller
        val activity = controller.get()
        activity.awaitUntil { it.statusView.text.toString() != it.getString(R.string.policy_import_checking) }
        val expected = activity.getString(
            R.string.policy_import_refused,
            activity.getString(R.string.policy_refused_wrong_org),
        )
        assertEquals(expected, activity.statusView.text.toString())
        assertNull(activity.confirmDialog)
        assertEquals(3L, appliedSerial())
        assertEquals(listOf(RefusalReason.WRONG_ORG to PolicySourceKind.USER_IMPORT), sink.refused)
    }

    @Test
    fun `a camera refusal says so and starts nothing`() {
        val host = host()
        val messages = mutableListOf<String>()
        assertNull(handOver(host, QrScanResult.from(QrScannerActivity.RESULT_CAMERA_DENIED, null), messages))
        assertEquals(listOf(host.getString(R.string.qr_camera_denied)), messages)
    }

    @Test
    fun `a cancelled scan says nothing and starts nothing`() {
        val messages = mutableListOf<String>()
        assertNull(handOver(host(), QrScanResult.from(Activity.RESULT_CANCELED, null), messages))
        assertEquals(emptyList<String>(), messages)
    }

    private companion object {
        const val OUTPUT_ENV = "XKEY_POLICY_QR_SET_DIR"

        /** Read from the module directory that unit tests run in. */
        val VECTOR = File("src/test/resources/enterprise-policy/jws-vector")
        val QR_SET = File("src/test/resources/enterprise-policy/qr-set")
        val COMPOSITE_FILE = File(VECTOR, PolicyVectorWriter.ACCEPTED_COMPOSITE)
    }
}
