/*
 * Copyright (c) 2026 Jeremy Hahn
 * Copyright (c) 2026 Automate The Things, LLC
 *
 * This file is part of xkey-android.
 *
 * xkey-android is dual-licensed:
 *
 * 1. GNU Affero General Public License v3.0 (AGPL-3.0)
 *    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
 *
 * 2. Commercial License
 *    Contact licensing@automatethethings.com for commercial licensing options.
 */

package com.automatethethings.xkey.ui

import android.app.Application
import android.os.Looper
import android.view.View
import android.view.ViewGroup
import android.widget.CompoundButton
import android.widget.EditText
import android.widget.Spinner
import android.widget.TextView
import androidx.datastore.core.DataStore
import androidx.datastore.preferences.core.Preferences
import androidx.datastore.preferences.core.emptyPreferences
import androidx.lifecycle.Lifecycle
import androidx.room.Room
import com.automatethethings.xkey.R
import com.automatethethings.xkey.audit.AuditLogDao
import com.automatethethings.xkey.audit.AuditLogEntity
import com.automatethethings.xkey.audit.AuditLogger
import com.automatethethings.xkey.audit.AuditOperationType
import com.automatethethings.xkey.ca.CertificateProfile
import com.automatethethings.xkey.enterprise.ApplyResult
import com.automatethethings.xkey.enterprise.EffectivePolicy
import com.automatethethings.xkey.enterprise.EnterprisePolicyStore
import com.automatethethings.xkey.enterprise.EnterprisePolicyStoreHolder
import com.automatethethings.xkey.enterprise.NO_MANAGED_KEY
import com.automatethethings.xkey.enterprise.PolicySourceKind
import com.automatethethings.xkey.enterprise.PolicyTestSigner
import com.automatethethings.xkey.settings.CertificateAuthoritySource
import com.automatethethings.xkey.settings.TrustedComputingSettingsRepository
import com.automatethethings.xkey.storage.XKeyDatabase
import com.automatethethings.xkey.testing.MainLooperWait
import com.automatethethings.xkey.testing.ReleaseMocks
import com.automatethethings.xkey.testing.ScreenWork
import com.automatethethings.xkey.testing.runEach
import com.automatethethings.xkey.usb.UsbHsmSettingsRepository
import com.google.android.material.materialswitch.MaterialSwitch
import io.mockk.coEvery
import io.mockk.mockk
import java.io.IOException
import java.util.Collections
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.android.controller.ActivityController
import org.robolectric.annotation.Config
import org.robolectric.fakes.RoboMenuItem
import org.robolectric.shadows.ShadowLog
import org.robolectric.shadows.ShadowToast

/**
 * The switches the enterprise policy decides show the value in force when the
 * policy changes while the settings screen is open, and showing it changes
 * nothing else: not what is stored, not another control, not the initial load.
 * The number of days the certificates of a desktop's TPM keys are valid follows
 * it in the same way.
 *
 * The policy comes from the app's own policy store, which the screen and its
 * repositories read. A store never gives a policy up, so a policy "goes away"
 * here the way it does for a user: a newer one no longer sets the fields. The
 * user's stored values are the opposite of what [DECIDING] enforces.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36], application = Application::class)
class SettingsPolicyValuesTest {

    @get:Rule
    val releaseMocks = ReleaseMocks()

    private val app: Application = RuntimeEnvironment.getApplication()
    private val key = PolicyTestSigner.p256()
    private var serial = 0L
    private val audited: MutableList<AuditLogEntity> = Collections.synchronizedList(mutableListOf())

    /** Holds the first store read of a test that needs the load to wait; [tearDown] releases it. */
    private val firstRead = CompletableDeferred<Unit>()

    private lateinit var controller: ActivityController<SettingsActivity>
    private val activity get() = controller.get()

    @Before
    fun setUp() {
        FakeAndroidKeyStore.install()
        FakeAndroidKeyStore.clear()
        EnterprisePolicyStoreHolder.resetForTest()
        XKeyDatabase.installForTest(
            Room.inMemoryDatabaseBuilder(app, XKeyDatabase::class.java)
                .allowMainThreadQueries()
                .build()
        )
        storeUserValues(attestation = false, others = true)

        val dao = mockk<AuditLogDao>(relaxed = true)
        coEvery { dao.insert(any()) } answers {
            audited += firstArg<AuditLogEntity>()
            audited.size.toLong()
        }
        auditHolder<AuditLogDao>("daoRef").set(dao)
        auditHolder<CoroutineScope>("scopeRef").set(CoroutineScope(Dispatchers.Unconfined))

        controller = Robolectric.buildActivity(SettingsActivity::class.java).create()
    }

    @After
    fun tearDown() {
        // First: a test that failed half way has not released the read, and
        // the waits below would wait for it.
        firstRead.complete(Unit)
        runEach(
            buildList<() -> Unit> {
                add {
                    // The settings stores outlive a test: a read cut off here never
                    // ends, and the next screen would wait for it.
                    if (!activity.lifecycle.currentState.isAtLeast(Lifecycle.State.STARTED)) controller.start()
                    awaitLoad()
                }
                add { controller.pause().stop().destroy() }
                // Leaving the screen stores what is still being typed, and that write outlives it.
                add { awaitEntries() }
                // One step: the values are stored only after the wait and the clearing succeeded.
                add {
                    // Before the clearing: the work of the screen still uses what that takes away.
                    ScreenWork.awaitEnd(activity)
                    runEach(clearSharedState())
                    storeUserValues(attestation = false, others = false)
                }
                // Again: the wait may have failed, and storing opens the policy store anew.
                addAll(clearSharedState())
                add { XKeyDatabase.closeAndClear() }
            }
        )
    }

    /**
     * The steps that take back what [setUp] and the tests put where a later
     * test class would find it.
     */
    private fun clearSharedState(): List<() -> Unit> = listOf<() -> Unit>(
        { auditHolder<AuditLogDao>("daoRef").set(null) },
        { auditHolder<CoroutineScope>("scopeRef").set(null) },
        { EnterprisePolicyStoreHolder.resetForTest() },
        { FakeAndroidKeyStore.clear() },
        { app.filesDir.resolve(EnterprisePolicyStore.FILE_NAME).delete() },
    )

    @Test
    fun everySwitchFollowsAnArrivingPolicy() {
        open()
        assertEquals(STORED, shown())

        applyPolicy(DECIDING)

        awaitShown(ENFORCED)
        for (name in ENFORCED.keys) assertFalse("$name is not locked", switch(name).isEnabled)
    }

    @Test
    fun theStoredValuesComeBackWhenThePolicyGoes() {
        applyPolicy(DECIDING)
        open()
        assertEquals(ENFORCED, shown())

        applyPolicy("")

        awaitShown(STORED)
        for (name in STORED.keys) assertTrue("$name is still locked", switch(name).isEnabled)
    }

    @Test
    fun aPolicyMovesOnlyTheSwitchesItSets() {
        open()

        applyPolicy("\"phone_allow_native_usb\":false")

        awaitShown(STORED + ("switchUsbNative" to false))
    }

    @Test
    fun showingAValueStoresAuditsAndStartsNothing() {
        open()
        audited.clear()

        applyPolicy(DECIDING)
        awaitShown(ENFORCED)
        applyPolicy("")
        awaitShown(STORED)

        assertStoredValuesUnchanged()
        assertEquals(
            "audit entries besides the two policies",
            emptyList<AuditOperationType>(),
            audited.map { it.operationType }.filter { it != AuditOperationType.POLICY_APPLIED }
        )
        assertNull("a service was started", shadowOf(app).nextStartedService)
        assertNull("a service was stopped", shadowOf(app).nextStoppedService)
    }

    @Test
    fun everyOtherControlKeepsWhatTheUserEntered() {
        open()
        (field("editTextCAOrg") as EditText).setText("Typed Org")
        (field("editTextCAUrl") as EditText).setText("https://typed.example")
        (field("editTextDaneServerUrl") as EditText).setText("typed.example")
        val before = otherControls()
        assertTrue("the typed text is not in the snapshot", before.any { "Typed Org" in it })

        applyPolicy(DECIDING)
        awaitShown(ENFORCED)
        assertEquals(before, otherControls())

        applyPolicy("")
        awaitShown(STORED)
        assertEquals(before, otherControls())
    }

    @Test
    fun aPolicyBeforeTheLoadEndsNeitherEndsItNorEnablesAControl() {
        controller.start()
        applyPolicy(DECIDING)
        applyPolicy("\"phone_allow_tcp_transport\":false")
        assertTrue("the load has already ended", loading())
        for (name in STORED.keys) assertFalse("$name is enabled before the load ends", switch(name).isEnabled)

        awaitLoad()
        awaitShown(STORED + ("switchTcpHsm" to false))
        assertTrue(switch("switchUsbNative").isEnabled)
        assertFalse(switch("switchTcpHsm").isEnabled)
    }

    @Test
    fun theInitialLoadDoesNotPutAnOlderValueBack() {
        // The load reads the USB settings first, then waits here.
        val reads = AtomicInteger()
        useTrustedComputingStore(flow {
            if (reads.incrementAndGet() == 1) firstRead.await()
            emit(emptyPreferences())
            awaitCancellation()
        })
        MainLooperWait.until("the load never read the store") { reads.get() == 1 }

        applyPolicy("\"phone_allow_native_usb\":false,\"phone_allow_tcp_transport\":false")
        controller.start()
        MainLooperWait.until("the policy's values were never shown") { field("policySwitchesFollowed") as Boolean }
        assertTrue("showing the policy's values ended the load", loading())
        assertFalse("a control is enabled before the load ends", (field("editTextCAOrg") as View).isEnabled)

        firstRead.complete(Unit)
        awaitLoad()
        assertFalse("the load put an older value back", switch("switchUsbNative").isChecked)
        assertFalse("the load put an older value back", switch("switchTcpHsm").isChecked)
    }

    @Test
    fun aFailedReadLeavesTheSwitchesAndTheNextPolicyIsShown() {
        open()
        val working = field("trustedComputingSettingsRepository")
        useTrustedComputingStore(flow { throw IOException("unreadable") })

        applyPolicy(DECIDING)
        MainLooperWait.until("the failed read was not logged") {
            ShadowLog.getLogsForTag("SettingsActivity").any { it.throwable is IOException }
        }
        assertEquals(STORED, shown())
        assertFalse("the lock is missing", switch("switchUsbNative").isEnabled)

        setField("trustedComputingSettingsRepository", working)
        applyPolicy("\"phone_allow_native_usb\":false")
        awaitShown(STORED + ("switchUsbNative" to false))
    }

    @Test
    fun `the field is locked and shown as set by the policy`() {
        storeDays(90)
        open()
        awaitDays("90", enabled = true)
        assertFalse(POLICY_LOCK_SUMMARY in textsBesideDays())

        applyPolicy("\"phone_tpm_certificate_validity\":\"720h\"")
        awaitDays("30", enabled = false)
        assertTrue(POLICY_LOCK_SUMMARY in textsBesideDays())

        applyPolicy("")
        awaitDays("90", enabled = true)
        assertFalse(POLICY_LOCK_SUMMARY in textsBesideDays())
    }

    @Test
    fun `zero, a negative number, text and a number that is too large are refused`() {
        storeDays(90)
        useAuthorityOfThisPhone()
        open()
        val error = app.getString(R.string.settings_tpm_certificate_days_error)

        for (entry in listOf("0", "-5", "1.5", "ninety", "2147483648", "")) {
            enterDays(entry)
            assertEquals("the field after '$entry'", "90", days().text.toString())
            assertEquals("the error after '$entry'", entry.isNotEmpty(), error in textsBesideDays())
            assertEquals("stored after '$entry'", 90, storedDays())
        }

        enterDays("0")
        assertTrue(error in textsBesideDays())
        enterDays("30")
        assertFalse("the error stays after an accepted value", error in textsBesideDays())
        MainLooperWait.until("the accepted value was never stored") { storedDays() == 30 }
        awaitDays("30", enabled = true)
    }

    @Test
    fun aNumberOfDaysBeingTypedStaysWhenAnotherSettingChanges() {
        storeDays(90)
        useAuthorityOfThisPhone()
        open()
        assertTrue(days().requestFocus())
        days().setText("12")

        applyPolicy("\"phone_allow_native_usb\":false")
        awaitShown(STORED + ("switchUsbNative" to false))

        assertEquals("12", days().text.toString())
        assertEquals(90, storedDays())
    }

    @Test
    fun theNumberOfDaysIsShownOnlyWithThePhonesOwnAuthority() {
        useAuthorityOfThisPhone()
        open()
        assertTrue(days().isShown)

        (field("radioCANone") as CompoundButton).performClick()
        MainLooperWait.until("the field stays without the authority") { !days().isShown }
    }

    @Test
    fun `back keeps the number of days being typed`() = anEntryIsKept {
        activity.onBackPressedDispatcher.onBackPressed()
        assertTrue(activity.isFinishing)
        reopen()
    }

    @Test
    fun `the arrow of the toolbar keeps the number of days being typed`() = anEntryIsKept {
        activity.onOptionsItemSelected(RoboMenuItem(android.R.id.home))
        assertTrue(activity.isFinishing)
        reopen()
    }

    @Test
    fun `another screen in front keeps the number of days being typed`() = anEntryIsKept {
        controller.pause().stop()
        MainLooperWait.until("the entry was not stored behind the other screen") { storedDays() == 30 }
        controller.restart().start().resume()
    }

    @Test
    fun `a rotation keeps the number of days being typed`() = anEntryIsKept { rotate() }

    @Test
    fun `a refused entry stores nothing when the screen is left`() {
        storeDays(90)
        useAuthorityOfThisPhone()
        open()
        for (entry in listOf("0", "1.5", "ninety", "")) {
            typeInto(days(), entry)
            reopen()
            awaitDays("90", enabled = true)
            assertEquals("stored after '$entry'", 90, storedDays())
        }
    }

    @Test
    fun `leaving the screen keeps the authority's subject being typed`() {
        useAuthorityOfThisPhone()
        open()
        typeInto(organisation(), "Typed Org")
        reopen()
        assertEquals("Typed Org", organisation().text.toString())
        assertEquals("Typed Org", storedOrganisation())
    }

    @Test
    fun `a screen opened while an entry is being stored shows that entry`() {
        useAuthorityOfThisPhone()
        open()
        useWrites { firstRead.await() }
        typeInto(organisation(), "Typed Org")

        rotate(load = false)
        // Time enough for a load that does not wait; one that waits cannot end here.
        repeat(50) {
            shadowOf(Looper.getMainLooper()).idle()
            Thread.sleep(10)
        }
        assertTrue("the load ended before the entry was stored", loading())

        firstRead.complete(Unit)
        awaitLoad()
        assertEquals("Typed Org", organisation().text.toString())
    }

    @Test
    fun `a number of days that cannot be written is taken back with a message`() {
        storeDays(90)
        useAuthorityOfThisPhone()
        open()
        val working = field("trustedComputingSettingsRepository")
        useWrites { throw IOException("no space left") }

        enterDays("30")
        awaitMessage()
        awaitDays("90", enabled = true)
        assertEquals(90, storedDays())

        // The failed number is not taken for the one in force: it can be entered again.
        setField("trustedComputingSettingsRepository", working)
        enterDays("30")
        MainLooperWait.until("the entry was never stored") { storedDays() == 30 }
        awaitDays("30", enabled = true)
    }

    @Test
    fun `a write that fails after the screen is left is told there too`() {
        storeDays(90)
        useAuthorityOfThisPhone()
        open()
        useWrites { throw IOException("no space left") }
        ShadowToast.reset()

        typeInto(days(), "30")
        reopen()

        MainLooperWait.until("the user was told nothing") {
            ShadowToast.getTextOfLatestToast() == app.getString(R.string.settings_not_saved)
        }
        awaitDays("90", enabled = true)
        assertEquals(90, storedDays())
    }

    @Test
    fun `a subject that cannot be written stays in its field with a message`() {
        useAuthorityOfThisPhone()
        open()
        useWrites { throw IOException("no space left") }

        typeInto(organisation(), "Typed Org")
        assertTrue("the next field takes no focus", days().requestFocus())

        awaitMessage()
        assertEquals("Typed Org", organisation().text.toString())
        assertFalse("Typed Org" == storedOrganisation())
    }

    @Test
    fun `the result of an entry is on the screen before the next one is written`() {
        // What the screen takes for stored, after a write that worked.
        assertEquals(listOf(90, 30), atEachWrite("tpmCertificateDaysStored") { })
    }

    @Test
    fun `the failure of an entry is on the screen before the next one is written`() {
        // The number in force, taken back after the write that failed.
        assertEquals(listOf(30, 90), atEachWrite("tpmCertificateDaysInForce") { throw IOException("no space left") })
    }

    @Test
    fun `a write that fails after the screen is destroyed is told and leaves that screen alone`() {
        useAuthorityOfThisPhone()
        open()
        useWrites {
            firstRead.await()
            throw IOException("no space left")
        }
        ShadowToast.reset()

        val closed = closeWhileStoring("30")
        firstRead.complete(Unit)
        awaitEntries()

        assertEquals("30", closed.text.toString())
        assertEquals(app.getString(R.string.settings_not_saved), ShadowToast.getTextOfLatestToast())
    }

    @Test
    fun `an entry the policy refuses after the screen is destroyed leaves that screen alone`() {
        useAuthorityOfThisPhone()
        open()
        val repository = TrustedComputingSettingsRepository(
            storeOfTheScreen(),
            flow {
                firstRead.await()
                emit(EffectivePolicy.Unreadable)
            }
        )
        setField("trustedComputingSettingsRepository", repository)

        val closed = closeWhileStoring("30")
        firstRead.complete(Unit)
        awaitEntries()

        val inForce = runBlocking { withTimeout(STORE_LIMIT_MS) { repository.getSettings().tpmCertificateDays } }
        assertFalse("the refused number is the one in force", inForce == 30)
        assertEquals("30", closed.text.toString())
    }

    @Test
    fun `leaving with an unchanged subject writes nothing`() {
        storeOrganisation("Stored Org")
        useAuthorityOfThisPhone()
        open()
        val writes = AtomicInteger()
        useWrites { writes.incrementAndGet() }

        assertTrue("the field takes no focus", organisation().requestFocus())
        assertTrue("the next field takes no focus", days().requestFocus())
        assertTrue("the field takes no focus", organisation().requestFocus())
        leaveAndComeBack()
        assertEquals("writes of an unchanged subject", 0, writes.get())

        typeInto(organisation(), "Typed Org")
        leaveAndComeBack()
        assertEquals("Typed Org", storedOrganisation())
        leaveAndComeBack()
        assertEquals("writes of one changed subject", 1, writes.get())
    }

    @Test
    fun `a subject that could not be written is written at the next leaving`() {
        useAuthorityOfThisPhone()
        open()
        val working = field("trustedComputingSettingsRepository")
        useWrites { throw IOException("no space left") }
        typeInto(organisation(), "Typed Org")
        assertTrue("the next field takes no focus", days().requestFocus())
        awaitEntries()
        assertFalse("Typed Org" == storedOrganisation())

        setField("trustedComputingSettingsRepository", working)
        leaveAndComeBack()
        assertEquals("Typed Org", storedOrganisation())
    }

    @Test
    fun `the subject put back while another one is being stored is the one kept`() {
        storeOrganisation("Stored Org")
        useAuthorityOfThisPhone()
        open()
        useWrites { firstRead.await() }

        typeInto(organisation(), "Typed Org")
        assertTrue("the next field takes no focus", days().requestFocus())
        typeInto(organisation(), "Stored Org")
        assertTrue("the next field takes no focus", days().requestFocus())
        firstRead.complete(Unit)
        awaitEntries()

        assertEquals("Stored Org", storedOrganisation())
    }

    // --- helpers ---------------------------------------------------------

    /** Puts another screen in front until the entries are stored, and returns to this one. */
    private fun leaveAndComeBack() {
        controller.pause().stop()
        awaitEntries()
        controller.restart().start().resume()
    }

    private fun storeOrganisation(name: String) = runBlocking {
        withTimeout(STORE_LIMIT_MS) { TrustedComputingSettingsRepository(app).updateCASubject(name, "", "", "", "", "") }
    }

    /**
     * Enters a number of days and then a subject, runs [write] in place of the
     * first write's start, and returns the screen's [field] as it was when each
     * of the first two writes started.
     */
    private fun atEachWrite(field: String, write: () -> Unit): List<Any?> {
        storeDays(90)
        useAuthorityOfThisPhone()
        open()
        val screen = activity
        val seen = Collections.synchronizedList(mutableListOf<Any?>())
        useWrites {
            seen += declared(field).get(screen)
            if (seen.size == 1) {
                firstRead.await()
                write()
            }
        }

        enterDays("30")
        typeInto(organisation(), "Typed Org")
        assertTrue("the next field takes no focus", days().requestFocus())
        firstRead.complete(Unit)
        // Time enough for a second write that does not wait for the main thread.
        Thread.sleep(500)
        MainLooperWait.until("the second entry was never written") { seen.size >= 2 }
        awaitEntries()
        return seen.take(2)
    }

    /** Enters [text] as the number of days, destroys the screen before it is stored and returns its field. */
    private fun closeWhileStoring(text: String): EditText {
        val left = activity
        val field = days()
        enterDays(text)
        controller.pause().stop().destroy()
        ScreenWork.awaitEnd(left)
        assertEquals(text, field.text.toString())
        // For the tear-down, which closes a screen of its own.
        controller = Robolectric.buildActivity(SettingsActivity::class.java).create()
        return field
    }

    /** Runs the main looper, which an entry needs for its result, until every entry made so far has ended. */
    private fun awaitEntries() {
        val entries = CoroutineScope(Dispatchers.Default).launch { SettingsActivity.awaitEnteredWrites() }
        try {
            MainLooperWait.until("an entry is still being stored") { entries.isCompleted }
        } finally {
            entries.cancel()
        }
    }

    /** Types a number of days, runs [leave] with the field still focused and expects the number stored and shown. */
    private fun anEntryIsKept(leave: () -> Unit) {
        storeDays(90)
        useAuthorityOfThisPhone()
        open()
        typeInto(days(), "30")
        leave()
        MainLooperWait.until("the entry was never stored") { storedDays() == 30 }
        awaitDays("30", enabled = true)
    }

    /** Types [text] into [field], which keeps the focus. */
    private fun typeInto(field: EditText, text: String) {
        assertTrue("the field takes no focus", field.requestFocus())
        field.setText(text)
        assertTrue("the field lost the focus", field.hasFocus())
    }

    /** Closes the screen as the system does once the user has left it, and opens it again. */
    private fun reopen() {
        val left = activity
        controller.pause().stop().destroy()
        ScreenWork.awaitEnd(left)
        controller = Robolectric.buildActivity(SettingsActivity::class.java).create()
        open()
    }

    private fun rotate(load: Boolean = true) {
        val left = activity
        controller.recreate()
        assertFalse("the screen was not created again", left === activity)
        ScreenWork.awaitEnd(left)
        if (load) awaitLoad()
    }

    private fun organisation() = field("editTextCAOrg") as EditText

    private fun storedOrganisation(): String = runBlocking {
        withTimeout(STORE_LIMIT_MS) { TrustedComputingSettingsRepository(app).getSettings().caSubjectOrganization }
    }

    private fun awaitMessage() {
        val message = app.getString(R.string.settings_not_saved)
        MainLooperWait.until("the user was told nothing") {
            views(activity.window.decorView).any { it is TextView && it.text.toString() == message }
        }
    }

    /** The store behind this screen's trusted computing settings. */
    @Suppress("UNCHECKED_CAST")
    private fun storeOfTheScreen(): DataStore<Preferences> =
        TrustedComputingSettingsRepository::class.java.getDeclaredField("dataStore")
            .apply { isAccessible = true }
            .get(field("trustedComputingSettingsRepository")) as DataStore<Preferences>

    /** Runs [before] ahead of every write of this screen's trusted computing settings. */
    private fun useWrites(before: suspend () -> Unit) {
        val stored = storeOfTheScreen()
        setField(
            "trustedComputingSettingsRepository",
            TrustedComputingSettingsRepository(object : DataStore<Preferences> {
                override val data = stored.data
                override suspend fun updateData(transform: suspend (t: Preferences) -> Preferences): Preferences {
                    before()
                    return stored.updateData(transform)
                }
            })
        )
    }

    private fun days() = field("editTextTpmCertificateDays") as EditText

    /** The texts shown in the section of the number of days, without the field's own. */
    private fun textsBesideDays(): List<String> = views(days().parent as View)
        .filter { it !is EditText && it is TextView && it.visibility == View.VISIBLE }
        .map { (it as TextView).text.toString() }
        .toList()

    private fun awaitDays(text: String, enabled: Boolean) {
        MainLooperWait.holds { days().text.toString() == text && days().isEnabled == enabled }
        assertEquals(text, days().text.toString())
        assertEquals(enabled, days().isEnabled)
    }

    /** Enters [text] as a user does: into the field, and then on to the next one. */
    private fun enterDays(text: String) {
        assertTrue("the field takes no focus", days().requestFocus())
        days().setText(text)
        assertTrue("the next field takes no focus", (field("editTextCACN") as View).requestFocus())
    }

    private fun storeDays(days: Int) = runBlocking {
        withTimeout(STORE_LIMIT_MS) { TrustedComputingSettingsRepository(app).updateTpmCertificateDays(days) }
    }

    private fun storedDays(): Int = runBlocking {
        withTimeout(STORE_LIMIT_MS) { TrustedComputingSettingsRepository(app).getSettings().tpmCertificateDays }
    }

    /** The fields of the phone's own authority are shown only while it signs. */
    private fun useAuthorityOfThisPhone() = runBlocking {
        withTimeout(STORE_LIMIT_MS) {
            TrustedComputingSettingsRepository(app).updateCASource(CertificateAuthoritySource.THIS_DEVICE)
        }
    }

    private fun open() {
        controller.start().resume().visible()
        awaitLoad()
    }

    /** Applies a signed policy with [fields] to the store the app reads, as an import does. */
    private fun applyPolicy(fields: String) {
        val payload = PolicyTestSigner.payload(serial = ++serial, expires = "2099-01-01T00:00:00Z", extra = fields)
        val result = runBlocking {
            EnterprisePolicyStoreHolder.get(app).applyPolicy(
                PolicyTestSigner.sign(payload, key),
                PolicySourceKind.USER_IMPORT,
                managedPin = null,
                managedName = NO_MANAGED_KEY,
                offeredKey = PolicyTestSigner.spki(key)
            )
        }
        assertTrue("policy applied: $result", result is ApplyResult.Applied)
    }

    /** Stores the user's values; fails after [STORE_LIMIT_MS] instead of waiting for ever on a store that is stuck. */
    private fun storeUserValues(attestation: Boolean, others: Boolean) = runBlocking {
        withTimeout(STORE_LIMIT_MS) {
            TrustedComputingSettingsRepository(app).apply {
                updateRequireTrustedIDevID(attestation)
                updateRequireFullAttestation(attestation)
                updateTrustNewDevices(others)
                updateTpmCertificateDays(CertificateProfile.DEFAULT_TPM_CERTIFICATE_DAYS)
                updateCASource(CertificateAuthoritySource.NONE)
                updateCASubject(org = "", ou = "", locality = "", province = "", country = "", cn = "")
            }
            UsbHsmSettingsRepository(app).apply {
                setNativeUsbEnabled(others)
                setTcpHsmEnabled(others)
            }
        }
    }

    /** What the repositories report once the policy sets nothing: the user's stored values. */
    private fun assertStoredValuesUnchanged() = runBlocking {
        val tc = TrustedComputingSettingsRepository(app).getSettings()
        val usb = UsbHsmSettingsRepository(app).getSettings()
        assertEquals(
            STORED,
            mapOf(
                "switchRequireIDevID" to tc.requireTrustedIDevID,
                "switchFullAttestation" to tc.requireFullAttestation,
                "switchTrustNewDevices" to tc.trustNewDevices,
                "switchUsbNative" to usb.nativeUsbEnabled,
                "switchTcpHsm" to usb.tcpHsmEnabled
            )
        )
    }

    /** Gives the screen a trusted computing repository that reads [stored]. */
    private fun useTrustedComputingStore(stored: Flow<Preferences>) = setField(
        "trustedComputingSettingsRepository",
        TrustedComputingSettingsRepository(object : DataStore<Preferences> {
            override val data = stored
            override suspend fun updateData(transform: suspend (t: Preferences) -> Preferences): Preferences =
                error("nothing may be written")
        })
    )

    private fun shown(): Map<String, Boolean> = STORED.keys.associateWith { switch(it).isChecked }

    private fun awaitShown(expected: Map<String, Boolean>) {
        MainLooperWait.holds { shown() == expected }
        assertEquals(expected, shown())
    }

    /** The state of every input on the screen except the switches the policy decides. */
    private fun otherControls(): List<String> {
        val decided = STORED.keys.map { switch(it) }
        return views(activity.window.decorView).filter { it !in decided }.mapNotNull { view ->
            when (view) {
                is EditText -> "text ${view.text}"
                is CompoundButton -> "${view.text} checked=${view.isChecked}"
                is Spinner -> "selected ${view.selectedItemPosition}"
                else -> null
            }
        }.toList()
    }

    private fun views(root: View): Sequence<View> = sequence {
        yield(root)
        if (root is ViewGroup) for (i in 0 until root.childCount) yieldAll(views(root.getChildAt(i)))
    }

    private fun declared(name: String) =
        SettingsActivity::class.java.getDeclaredField(name).apply { isAccessible = true }

    private fun field(name: String): Any? = declared(name).get(activity)

    private fun setField(name: String, value: Any?) = declared(name).set(activity, value)

    private fun switch(name: String) = field(name) as MaterialSwitch

    private fun loading() = field("isInitializing") as Boolean

    private fun awaitLoad() = MainLooperWait.until("the settings never loaded") { !loading() }

    @Suppress("UNCHECKED_CAST")
    private fun <T> auditHolder(name: String): AtomicReference<T?> =
        AuditLogger::class.java.getDeclaredField(name)
            .apply { isAccessible = true }
            .get(AuditLogger) as AtomicReference<T?>

    private companion object {
        /** Far longer than the writes take on a busy host. */
        const val STORE_LIMIT_MS = 60_000L

        /** A policy that decides all five switches. */
        const val DECIDING = "\"attestation_mode\":\"strict\",\"pairing_allow_unattestable_devices\":false," +
            "\"phone_allow_native_usb\":false,\"phone_allow_tcp_transport\":false"

        val STORED = mapOf(
            "switchRequireIDevID" to false,
            "switchFullAttestation" to false,
            "switchTrustNewDevices" to true,
            "switchUsbNative" to true,
            "switchTcpHsm" to true
        )

        val ENFORCED = STORED.mapValues { !it.value }
    }
}
