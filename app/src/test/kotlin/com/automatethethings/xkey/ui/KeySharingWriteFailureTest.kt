// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Copyright (c) 2026 Jeremy Hahn
 * Copyright (c) 2026 Automate The Things, LLC
 *
 * This file is part of xkey-android.
 *
 * xkey-android is dual-licensed:
 *
 * 1. GNU Affero General Public License, version 3 only (AGPL-3.0-only)
 *    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
 *
 * 2. Commercial License
 *    Contact licensing@automatethethings.com for commercial licensing options.
 */

package com.automatethethings.xkey.ui

import android.content.Context
import android.widget.CheckBox
import android.widget.RadioButton
import androidx.fragment.app.Fragment
import androidx.fragment.app.FragmentManager
import androidx.room.withTransaction
import com.automatethethings.xkey.R
import com.automatethethings.xkey.remote.SharePermissionLedger
import com.automatethethings.xkey.settings.PairedDeviceRepository
import com.automatethethings.xkey.storage.KeyPolicyStore
import com.automatethethings.xkey.storage.XKeyDatabase
import com.automatethethings.xkey.storage.dao.KeyDao
import com.automatethethings.xkey.storage.dao.KeyPolicyDao
import com.automatethethings.xkey.storage.entity.KeyEntity
import com.automatethethings.xkey.storage.entity.KeyPolicyEntity
import com.automatethethings.xkey.storage.entity.KeySharingPolicy
import com.automatethethings.xkey.storage.entity.SharingPolicyType
import com.automatethethings.xkey.testing.ReleaseMocks
import io.mockk.coEvery
import io.mockk.every
import io.mockk.mockkObject
import java.util.concurrent.atomic.AtomicInteger
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.android.controller.ActivityController
import org.robolectric.shadows.ShadowToast

/** The sharing sheet when a grant or a policy it was asked for is not stored: it shows what is stored. */
@RunWith(RobolectricTestRunner::class)
class KeySharingWriteFailureTest : WriteFailureTestBase() {

    private companion object {
        /** The sheet's radio buttons, by the policy each one chooses. */
        val RADIO_IDS = mapOf(
            SharingPolicyType.PRIVATE to 0x7f0a0001,
            SharingPolicyType.ALL_PEERS to 0x7f0a0002,
            SharingPolicyType.SELECTED_PEERS to 0x7f0a0003
        )
    }

    @get:Rule
    val releaseMocks = ReleaseMocks()

    private val desktop = "ab".repeat(32)

    /** Completed by a test that let the first policy write wait. */
    private var policyMayEnd = CompletableDeferred(Unit)

    private lateinit var controller: ActivityController<*>
    private lateinit var sheet: KeySharingBottomSheet

    private val policies: KeyPolicyDao by lazy {
        object : KeyPolicyDao by real.keyPolicyDao() {
            override suspend fun putGrant(grant: KeySharingPolicy) =
                write("putGrant") { real.keyPolicyDao().putGrant(grant) }

            override suspend fun putPolicyRow(row: KeyPolicyEntity) =
                write("putPolicyRow") { real.keyPolicyDao().putPolicyRow(row) }

            override suspend fun setKeyPolicy(keyId: String, policy: SharingPolicyType): Int {
                policyMayEnd.await()
                return write("setKeyPolicy") { real.keyPolicyDao().setKeyPolicy(keyId, policy) }
            }
        }
    }

    private val store by lazy {
        KeyPolicyStore(policies, object : KeyPolicyStore.Transactor {
            override suspend fun <T> run(block: suspend () -> T): T = real.withTransaction { block() }
        })
    }

    @Before
    fun openSheet() {
        PairedDeviceRepository(context).addDevice(desktop, "desktop-a")
        runBlocking {
            store.insertKey(
                KeyEntity(
                    keyId = "key-1", keyType = "fido2", algorithm = "ES256", label = ROW, keySizeBits = 256,
                    source = "xkmsd", shareable = true, sharingPolicy = SharingPolicyType.SELECTED_PEERS
                )
            )
        }
        showSheet()
    }

    /**
     * Shows the sheet over [store]. The sheet has it before it is attached,
     * because it reads its key while it is shown and keeps the store it finds
     * then. The one it would open itself is over the mocked database, whose
     * transactions never run: an edit there would hold the lock every sharing
     * edit of the process takes, and each later test would wait for it.
     */
    private fun showSheet() {
        controller = open(KeySharingBottomSheetDesktopSendTest.HostActivity::class.java)
        val fragments = controller.get().supportFragments()
        fragments.registerFragmentLifecycleCallbacks(object : FragmentManager.FragmentLifecycleCallbacks() {
            override fun onFragmentPreAttached(fm: FragmentManager, f: Fragment, context: Context) {
                if (f !is KeySharingBottomSheet) return
                KeySharingBottomSheet::class.java.getDeclaredField("keyPolicyStore\$delegate")
                    .apply { isAccessible = true }.set(f, lazyOf(store))
            }
        }, false)
        KeySharingBottomSheet.show(fragments, "key-1")
        fragments.executePendingTransactions()
        sheet = fragments.fragments.filterIsInstance<KeySharingBottomSheet>().single()
        await("the policies and the desktop are listed") {
            sheetViews().filterIsInstance<RadioButton>().let { it.size == 3 && it.all(RadioButton::isEnabled) } &&
                sheetViews().any { it is CheckBox }
        }
    }

    @After
    fun forgetDesktop() {
        PairedDeviceRepository(context).removeDevice(desktop)
    }

    private fun android.app.Activity.supportFragments() =
        (this as androidx.fragment.app.FragmentActivity).supportFragmentManager

    private fun sheetViews() = views(sheet.requireDialog().window!!.decorView)

    private fun desktopSwitch() = sheetViews().filterIsInstance<CheckBox>().single()

    private fun choose(policy: SharingPolicyType) {
        radio(policy).performClick()
    }

    private fun radio(policy: SharingPolicyType) =
        sheetViews().filterIsInstance<RadioButton>().single { it.id == RADIO_IDS.getValue(policy) }

    private fun chosen() = SharingPolicyType.entries.filter { radio(it).isChecked }

    private fun storedPolicy() = runBlocking { real.keyDao().getByKeyId("key-1")!!.sharingPolicy }

    private fun grants() = runBlocking { real.keyPolicyDao().grants("key-1").map { it.peerPublicKeyHex } }

    private val notSaved get() = text(R.string.key_sharing_policy_not_saved)

    @Test
    fun `a grant that is not stored turns the switch off again and says so`() {
        failingWrites = setOf("putGrant")

        desktopSwitch().performClick()
        await("the failure is shown") { toast() == notSaved }

        await("the switch is off again") { !desktopSwitch().isChecked }
        assertEquals("nothing is granted", emptyList<String>(), grants())
        assertEquals("the grant is not tried again", 1, callsOf("putGrant"))
        assertLoggedByClassName(controller)

        failingWrites = emptySet()
        desktopSwitch().performClick()
        await("a second tap grants") { grants() == listOf(desktop) }
        await("the switch is on") { desktopSwitch().isChecked }
    }

    @Test
    fun `a policy that is not stored gives way to the stored one`() {
        failingWrites = setOf("setKeyPolicy")

        choose(SharingPolicyType.ALL_PEERS)
        await("the failure is shown") { toast() == notSaved }

        await("the stored policy is chosen again") { chosen() == listOf(SharingPolicyType.SELECTED_PEERS) }
        assertTrue("its device list is shown again", desktopSwitch().isShown)
        assertEquals(SharingPolicyType.SELECTED_PEERS, storedPolicy())
        assertEquals("showing it writes nothing", 1, callsOf("setKeyPolicy"))
    }

    @Test
    fun `the policy chosen again is the last one stored from the sheet`() {
        choose(SharingPolicyType.ALL_PEERS)
        await("the policy is stored") { storedPolicy() == SharingPolicyType.ALL_PEERS }
        failingWrites = setOf("setKeyPolicy")

        choose(SharingPolicyType.SELECTED_PEERS)
        await("the failure is shown") { toast() == notSaved }

        await("the stored policy is chosen again") { chosen() == listOf(SharingPolicyType.ALL_PEERS) }
    }

    /** The answer to the first policy choice, kept from the sheet although the choice is stored. */
    private class LateAnswer {
        val mayArrive = CompletableDeferred<Unit>()

        /** How many answers have reached the sheet, the late one included. */
        val arrived = AtomicInteger()
    }

    /**
     * Makes the answer to the next policy choice late; every later one arrives
     * as it is given. The store calls the ledger too, inside a choice: only
     * the sheet's own calls are choices.
     */
    private fun answerLate(): LateAnswer {
        val late = LateAnswer()
        val choices = AtomicInteger()
        mockkObject(SharePermissionLedger)
        coEvery { SharePermissionLedger.revoking<Boolean>("key-1", any()) } coAnswers {
            val edit = secondArg<suspend () -> Boolean>()
            val choice = if (edit.javaClass.name.startsWith(KeySharingBottomSheet::class.java.name)) choices.incrementAndGet() else 0
            val stored = edit()
            if (choice == 1) late.mayArrive.await()
            if (choice > 0) late.arrived.incrementAndGet()
            stored
        }
        return late
    }

    @Test
    fun `an earlier policy whose answer comes after the failure is chosen again`() {
        val late = answerLate()
        choose(SharingPolicyType.ALL_PEERS)
        await("the policy is stored") { storedPolicy() == SharingPolicyType.ALL_PEERS }
        failingWrites = setOf("setKeyPolicy")

        choose(SharingPolicyType.PRIVATE)
        await("the failure is shown") { toast() == notSaved }
        assertEquals("the sheet has no other answer yet", listOf(SharingPolicyType.SELECTED_PEERS), chosen())
        late.mayArrive.complete(Unit)

        await("the stored policy is chosen again") { chosen() == listOf(SharingPolicyType.ALL_PEERS) }
        assertEquals(SharingPolicyType.ALL_PEERS, storedPolicy())
        assertEquals("showing it writes nothing", 2, callsOf("setKeyPolicy"))
    }

    @Test
    fun `a late answer replaces neither a newer choice nor a newer stored policy`() {
        val late = answerLate()
        failingWrites = setOf("setKeyPolicy#2", "setKeyPolicy#4")
        choose(SharingPolicyType.ALL_PEERS)
        choose(SharingPolicyType.PRIVATE)
        await("the failure is shown") { toast() == notSaved }

        choose(SharingPolicyType.PRIVATE)
        await("the sheet has the answers to both newer choices") { late.arrived.get() == 2 }
        assertEquals("the newer policy is stored", SharingPolicyType.PRIVATE, storedPolicy())
        late.mayArrive.complete(Unit)
        await("the late answer arrives") { late.arrived.get() == 3 }
        assertEquals("the newer choice stays", listOf(SharingPolicyType.PRIVATE), chosen())

        ShadowToast.reset()
        choose(SharingPolicyType.ALL_PEERS)
        await("the second failure is shown") { toast() == notSaved }
        await("the newer stored policy is chosen again") { chosen() == listOf(SharingPolicyType.PRIVATE) }
        assertEquals("showing it writes nothing", 4, callsOf("setKeyPolicy"))
    }

    @Test
    fun `a policy chosen after the one that failed stays chosen`() {
        policyMayEnd = CompletableDeferred()
        failingWrites = setOf("setKeyPolicy#1")

        choose(SharingPolicyType.ALL_PEERS)
        choose(SharingPolicyType.PRIVATE)
        choose(SharingPolicyType.ALL_PEERS)
        policyMayEnd.complete(Unit)
        await("the failure is shown") { toast() == notSaved }

        await("the last choice is stored") {
            callsOf("setKeyPolicy") == 3 && storedPolicy() == SharingPolicyType.ALL_PEERS
        }
        assertEquals(listOf(SharingPolicyType.ALL_PEERS), chosen())
    }

    @Test
    fun `a denial that is only held keeps its message while the stored policy is chosen again`() {
        val held = text(R.string.key_sharing_denial_not_saved)
        val shown = { sheetTexts().any { it == held } }
        failingWrites = setOf("setKeyPolicy", "putPolicyRow")

        choose(SharingPolicyType.PRIVATE)
        await("the failure is shown") { toast() == notSaved && shown() }

        await("the stored policy is chosen again") { chosen() == listOf(SharingPolicyType.SELECTED_PEERS) }
        assertTrue("the held denial is still shown", shown())

        failingWrites = emptySet()
        await("the denial is stored") { !shown() }
    }

    @Test
    fun `an edit reaches the store under test when the key is read before the sheet is shown`() {
        // The read answers before its caller suspends, as a fast database thread can.
        val keys = real.keyDao()
        val readAtOnce = object : KeyDao by keys {
            override suspend fun getByKeyId(keyId: String) = runBlocking { keys.getByKeyId(keyId) }
        }
        every { XKeyDatabase.getInstance(context).keyDao() } returns readAtOnce
        showSheet()

        choose(SharingPolicyType.ALL_PEERS)
        await("the policy is stored") { storedPolicy() == SharingPolicyType.ALL_PEERS }
    }

    private fun sheetTexts() = shownTexts(sheet.requireDialog().window!!.decorView)
}
