package com.automatethethings.xkey.ui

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
import com.automatethethings.xkey.enterprise.RefusalReason
import java.io.File
import java.time.Clock
import java.time.Instant
import java.time.ZoneOffset
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.android.controller.ActivityController
import org.robolectric.annotation.Config

/**
 * A policy scanned from a QR code: the Settings section's scan result is
 * handed to [PolicyImportActivity] as shared text, so the file import's
 * preview and confirmation decide what is applied, with kind `USER_IMPORT`.
 * The scanner's own result is stubbed with [QrScanResult.from].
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
}
