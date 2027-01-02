package com.automatethethings.xkey.ui

import android.app.Application
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Looper
import android.widget.TextView
import androidx.appcompat.app.AlertDialog
import androidx.test.core.app.ApplicationProvider
import com.automatethethings.xkey.R
import com.automatethethings.xkey.crypto.AppSealKeyring
import com.automatethethings.xkey.enterprise.ApplyResult
import com.automatethethings.xkey.enterprise.EffectivePolicy
import com.automatethethings.xkey.enterprise.EnterprisePolicyStore
import com.automatethethings.xkey.enterprise.PolicyAuditSink
import com.automatethethings.xkey.enterprise.PolicyIntake
import com.automatethethings.xkey.enterprise.PolicySourceKind
import com.automatethethings.xkey.enterprise.PolicyTestSigner
import com.automatethethings.xkey.enterprise.PolicyTestSigner.p256
import com.automatethethings.xkey.enterprise.PolicyTestSigner.payload
import com.automatethethings.xkey.enterprise.PolicyTestSigner.sign
import com.automatethethings.xkey.enterprise.PolicyTestSigner.spki
import com.automatethethings.xkey.enterprise.RefusalReason
import com.automatethethings.xkey.policy.PolicySignature
import java.io.ByteArrayInputStream
import java.io.File
import java.time.Clock
import java.time.Instant
import java.time.ZoneOffset
import kotlinx.coroutines.runBlocking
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
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.android.controller.ActivityController
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36], application = Application::class)
class PolicyImportActivityTest {

    @get:Rule
    val temp = TemporaryFolder()

    private val clock = Clock.fixed(Instant.parse("2026-06-01T00:00:00Z"), ZoneOffset.UTC)
    private val soKey = p256()
    private val otherKey = p256()
    private lateinit var sink: SourceSink
    private lateinit var store: EnterprisePolicyStore
    private var controller: ActivityController<PolicyImportActivity>? = null

    /** Records the carrier of every applied policy and every refusal. */
    private class SourceSink : PolicyAuditSink {
        val applied = mutableListOf<Pair<Long, PolicySourceKind>>()
        val refused = mutableListOf<Pair<RefusalReason, PolicySourceKind>>()

        /** The retired key id of each refusal, in the order of [refused]. */
        val refusedKeyIds = mutableListOf<String?>()

        override fun applied(serial: Long, orgId: String, source: PolicySourceKind, keyId: String, origin: String?) {
            applied += serial to source
        }

        override fun refused(reason: RefusalReason, source: PolicySourceKind, serial: Long?, origin: String?) =
            refused(reason, source, serial, origin, keyId = null)

        override fun refused(
            reason: RefusalReason,
            source: PolicySourceKind,
            serial: Long?,
            origin: String?,
            keyId: String?,
        ) {
            refused += reason to source
            refusedKeyIds += keyId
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
    }

    @After
    fun tearDown() {
        controller?.destroy()
        PolicyImportActivity.intakeForTest = null
        AppSealKeyring.uninstallForTest()
        FakeAndroidKeyStore.clear()
    }

    private fun pinSerial3() = runBlocking {
        val result = store.applyPolicy(sign(payload(3), soKey), PolicySourceKind.MANAGED_CONFIGURATION, null, spki(soKey))
        assertTrue("applied: $result", result is ApplyResult.Applied)
        sink.applied.clear()
    }

    private fun appliedSerial(): Long = (store.effectivePolicy.value as EffectivePolicy.Applied).policy.policySerial

    private fun sharedText(bytes: ByteArray) = Intent(Intent.ACTION_SEND)
        .setType("application/json")
        .putExtra(Intent.EXTRA_TEXT, String(bytes, Charsets.UTF_8))

    private fun launch(intent: Intent): PolicyImportActivity {
        val built = Robolectric.buildActivity(PolicyImportActivity::class.java, intent).setup()
        controller = built
        return built.get()
    }

    /** Runs the main looper until [done] holds; the activity reads and checks off the main thread. */
    private fun PolicyImportActivity.awaitUntil(done: (PolicyImportActivity) -> Boolean) {
        val deadline = System.currentTimeMillis() + 10_000
        while (true) {
            shadowOf(Looper.getMainLooper()).idle()
            if (done(this)) return
            check(System.currentTimeMillis() < deadline) { "timed out; status: ${statusView.text}" }
            Thread.sleep(10)
        }
    }

    private fun PolicyImportActivity.awaitStatus() =
        awaitUntil { it.statusView.text.toString() != it.getString(R.string.policy_import_checking) }

    private fun AlertDialog.message(): String = findViewById<TextView>(android.R.id.message)!!.text.toString()

    @Test
    fun `a valid file shows the organization, serial and signing key before anything is applied`() {
        pinSerial3()
        val activity = launch(sharedText(sign(payload(4), soKey)))
        activity.awaitUntil { it.confirmDialog != null }
        val message = activity.confirmDialog!!.message()
        assertTrue(message, message.contains("example.org"))
        assertTrue(message, message.contains("Serial: 4"))
        assertTrue(message, message.contains(PolicySignature.keyId(spki(soKey))))
        assertEquals(3L, appliedSerial())
        assertEquals(emptyList<Pair<Long, PolicySourceKind>>(), sink.applied)
    }

    /** The last line of the confirmation of a policy with the payload member [extra]. */
    private fun derivationShown(extra: String?): String {
        pinSerial3()
        val policy = if (extra == null) payload(4) else payload(4, extra = extra)
        val activity = launch(sharedText(sign(policy, soKey)))
        activity.awaitUntil { it.confirmDialog != null }
        return activity.confirmDialog!!.message().substringAfterLast('\n')
    }

    @Test
    fun `the derivation in force is shown`() {
        assertEquals("PINs and vault passphrases: Argon2id", derivationShown(extra = null))
    }

    @Test
    fun `PBKDF2 is shown as approved and its code as not validated`() {
        assertEquals(
            "PINs and vault passphrases: PBKDF2, required by your organization. Approved algorithm; " +
                "the code that computes it is not a validated module",
            derivationShown("\"phone_require_approved_algorithms\":true"),
        )
    }

    @Test
    fun `cancelling the dialog imports nothing`() {
        pinSerial3()
        val activity = launch(sharedText(sign(payload(4), soKey)))
        activity.awaitUntil { it.confirmDialog != null }
        activity.confirmDialog!!.getButton(AlertDialog.BUTTON_NEGATIVE).performClick()
        activity.awaitUntil { it.isFinishing }
        assertEquals(3L, appliedSerial())
        assertEquals(emptyList<Pair<Long, PolicySourceKind>>(), sink.applied)
    }

    @Test
    fun `confirming imports the policy once as a user import`() {
        pinSerial3()
        val activity = launch(sharedText(sign(payload(4), soKey)))
        activity.awaitUntil { it.confirmDialog != null }
        activity.confirmDialog!!.getButton(AlertDialog.BUTTON_POSITIVE).performClick()
        activity.awaitUntil { it.isFinishing }
        assertEquals(4L, appliedSerial())
        assertEquals(listOf(4L to PolicySourceKind.USER_IMPORT), sink.applied)
    }

    @Test
    fun `a shared file stream is read and previewed`() {
        pinSerial3()
        val uri = Uri.parse("content://org.example.files/policy.json")
        val context = ApplicationProvider.getApplicationContext<Application>()
        shadowOf(context.contentResolver).registerInputStream(uri, ByteArrayInputStream(sign(payload(4), soKey)))
        val intent = Intent(Intent.ACTION_SEND).setType("application/json").putExtra(Intent.EXTRA_STREAM, uri)
        val activity = launch(intent)
        activity.awaitUntil { it.confirmDialog != null }
        assertTrue(activity.confirmDialog!!.message().contains("Serial: 4"))
    }

    @Test
    fun `a bad signature shows the reason and no dialog`() {
        pinSerial3()
        val activity = launch(sharedText(sign(payload(4), otherKey, kidKey = soKey)))
        activity.awaitStatus()
        val expected = activity.getString(
            R.string.policy_import_refused,
            activity.getString(PolicyImportActivity.refusalText(RefusalReason.BAD_SIGNATURE)),
        )
        assertEquals(expected, activity.statusView.text.toString())
        assertNull(activity.confirmDialog)
        assertEquals(3L, appliedSerial())
        assertEquals(listOf(RefusalReason.BAD_SIGNATURE to PolicySourceKind.USER_IMPORT), sink.refused)
    }

    @Test
    fun `an envelope file shows the not-a-policy refusal`() {
        pinSerial3()
        val activity = launch(sharedText(PolicyTestSigner.envelope(payload(4), soKey)))
        activity.awaitStatus()
        val expected = activity.getString(
            R.string.policy_import_refused,
            activity.getString(PolicyImportActivity.refusalText(RefusalReason.BAD_FORMAT)),
        )
        assertEquals(expected, activity.statusView.text.toString())
        assertNull(activity.confirmDialog)
        assertEquals(3L, appliedSerial())
        assertEquals(listOf(RefusalReason.BAD_FORMAT to PolicySourceKind.USER_IMPORT), sink.refused)
    }

    @Test
    fun `a policy that changes to a retired key shows its own text and no dialog`() {
        pinSerial3()
        runBlocking {
            val rotation = sign(payload(4, next = spki(otherKey)), soKey)
            val result = store.applyPolicy(rotation, PolicySourceKind.MANAGED_CONFIGURATION, null)
            assertTrue("applied: $result", result is ApplyResult.Applied)
        }
        val activity = launch(sharedText(sign(payload(5, next = spki(soKey)), otherKey)))
        activity.awaitStatus()
        val expected = activity.getString(
            R.string.policy_import_refused,
            activity.getString(R.string.policy_refused_retired_key),
        )
        assertEquals(expected, activity.statusView.text.toString())
        assertNull(activity.confirmDialog)
        assertEquals(4L, appliedSerial())
        assertEquals(listOf(RefusalReason.RETIRED_KEY to PolicySourceKind.USER_IMPORT), sink.refused)
        assertEquals(listOf<String?>(PolicySignature.keyId(spki(soKey))), sink.refusedKeyIds)
    }

    @Test
    fun `with no organization key the screen says the policy must arrive another way`() {
        val activity = launch(sharedText(sign(payload(3), soKey)))
        activity.awaitStatus()
        assertEquals(activity.getString(R.string.policy_import_no_key), activity.statusView.text.toString())
        assertNull(activity.confirmDialog)
        assertEquals(EffectivePolicy.None, store.effectivePolicy.value)
    }

    @Test
    fun `a file uri is not read`() {
        val activity = launch(Intent(Intent.ACTION_VIEW).setDataAndType(Uri.parse("file:///data/policy.json"), "application/json"))
        activity.awaitStatus()
        assertEquals(activity.getString(R.string.policy_import_unreadable), activity.statusView.text.toString())
        assertNull(activity.confirmDialog)
    }

    /** Whether the package manager offers this screen for [intent], as a chooser would ask it. */
    private fun isOffered(intent: Intent): Boolean {
        val context = ApplicationProvider.getApplicationContext<Application>()
        intent.setPackage(context.packageName)
        return context.packageManager.queryIntentActivities(intent, PackageManager.MATCH_DEFAULT_ONLY)
            .any { it.activityInfo.name == PolicyImportActivity::class.java.name }
    }

    private fun opened(path: String, type: String) =
        Intent(Intent.ACTION_VIEW).setDataAndType(Uri.parse("content://org.example.files$path"), type)

    @Test
    fun `a file of the policy media type can be shared and opened`() {
        val type = "application/xkey-policy+jws"
        assertTrue(isOffered(Intent(Intent.ACTION_SEND).setType(type)))
        assertTrue(isOffered(opened("/document/17", type)))
    }

    @Test
    fun `a file of unknown type is opened by its name ending and no other file of that type is`() {
        val unknown = "application/octet-stream"
        for (name in listOf("org.xkey-policy", "org.v2.xkey-policy", "example.org.v2.xkey-policy")) {
            assertTrue(name, isOffered(opened("/files/$name", unknown)))
        }
        for (name in listOf("17", "org.bin", "org.xkey-policy.bin", "xkey-policy", "org.json")) {
            assertFalse(name, isOffered(opened("/files/$name", unknown)))
        }
    }

    @Test
    fun `every refusal reason has its own text`() {
        val texts = RefusalReason.entries.map { PolicyImportActivity.refusalText(it) }
        assertNotNull(texts)
        assertEquals(RefusalReason.entries.size, texts.toSet().size)
    }
}
