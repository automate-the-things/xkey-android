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

import android.app.Activity
import android.app.Application
import android.content.Context
import android.content.DialogInterface
import android.content.Intent
import android.view.View
import android.view.ViewGroup
import android.widget.EditText
import android.widget.TextView
import androidx.appcompat.app.AlertDialog
import androidx.recyclerview.widget.RecyclerView
import androidx.room.Room
import androidx.test.core.app.ApplicationProvider
import com.automatethethings.xkey.R
import com.automatethethings.xkey.audit.AuditLogDao
import com.automatethethings.xkey.audit.AuditLogEntity
import com.automatethethings.xkey.audit.AuditOperationType
import com.automatethethings.xkey.ca.CertificateDao
import com.automatethethings.xkey.ca.CertificateEntity
import com.automatethethings.xkey.crypto.KeystoreAeadCipher
import com.automatethethings.xkey.oath.OathCredentialDao
import com.automatethethings.xkey.oath.OathCredentialEntity
import com.automatethethings.xkey.password.PasswordDao
import com.automatethethings.xkey.password.PasswordEntity
import com.automatethethings.xkey.password.PasswordRepository
import com.automatethethings.xkey.piv.PivSlotDao
import com.automatethethings.xkey.piv.PivSlotEntity
import com.automatethethings.xkey.storage.KeyStoreSyncManager
import com.automatethethings.xkey.storage.XKeyDatabase
import com.automatethethings.xkey.storage.dao.ContactDao
import com.automatethethings.xkey.storage.dao.KeyDao
import com.automatethethings.xkey.storage.dao.KeyPolicyDao
import com.automatethethings.xkey.storage.dao.KeySharingPolicyDao
import com.automatethethings.xkey.storage.entity.ContactEntity
import com.automatethethings.xkey.storage.entity.KeyEntity
import com.automatethethings.xkey.testing.MainLooperWait
import com.automatethethings.xkey.testing.ScreenWork
import com.automatethethings.xkey.testing.releaseMocks
import com.automatethethings.xkey.testing.runEach
import com.google.android.material.floatingactionbutton.ExtendedFloatingActionButton
import io.mockk.coEvery
import io.mockk.every
import io.mockk.mockk
import io.mockk.mockkConstructor
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.emitAll
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.ParameterizedRobolectricTestRunner
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.android.controller.ActivityController
import org.robolectric.annotation.Config
import org.robolectric.shadows.ShadowDialog
import org.robolectric.shadows.ShadowLog
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicBoolean

/**
 * The setup of the load failure tests: an in-memory database whose named reads
 * fail while [failing] holds their name, and a record of every exception that
 * escaped a coroutine, each of which ends the app on a device.
 */
@Config(sdk = [36], application = Application::class, qualifiers = "w411dp-h2400dp")
abstract class LoadFailureTestBase {

    protected companion object {
        const val SECRET = "secret-detail-of-the-failed-read"
        const val ROW = "my-row"
    }

    protected val context: Context = ApplicationProvider.getApplicationContext()
    protected val uncaught = CopyOnWriteArrayList<Throwable>()
    protected lateinit var real: XKeyDatabase

    /** The reads that fail now, such as `keys.getAll`, or `keys.getAll#2` for its second start only. */
    @Volatile
    protected var failing: Set<String> = emptySet()

    /** How often each read was started. */
    private val attempts = ConcurrentHashMap<String, Int>()

    private var previousHandler: Thread.UncaughtExceptionHandler? = null
    private val controllers = mutableListOf<ActivityController<*>>()

    @Before
    fun setUpDatabase() {
        previousHandler = Thread.getDefaultUncaughtExceptionHandler()
        Thread.setDefaultUncaughtExceptionHandler { _, e -> uncaught += e }
        // The SnackbarManager outlives each test: a message left up by an earlier one would hold back this one's.
        DesktopKeysTestService.resetSnackbars()
        FakeAndroidKeyStore.install()
        real = Room.inMemoryDatabaseBuilder(context, XKeyDatabase::class.java).allowMainThreadQueries().build()
        val database = mockk<XKeyDatabase>(relaxed = true)
        val keys = keyDao(real.keyDao())
        val contacts = contactDao(real.contactDao())
        val certificates = certificateDao(real.certificateDao())
        val auditLog = auditLogDao(real.auditLogDao())
        val oath = oathDao(real.oathCredentialDao())
        val piv = pivDao(real.pivSlotDao())
        val passwords = passwordDao(real.passwordDao())
        val sharing = sharingDao(real.keySharingPolicyDao())
        val policy = policyDao(real.keyPolicyDao())
        every { database.keyDao() } returns keys
        every { database.contactDao() } returns contacts
        every { database.certificateDao() } returns certificates
        every { database.auditLogDao() } returns auditLog
        every { database.oathCredentialDao() } returns oath
        every { database.pivSlotDao() } returns piv
        every { database.passwordDao() } returns passwords
        every { database.keySharingPolicyDao() } returns sharing
        every { database.keyPolicyDao() } returns policy
        every { database.credentialMetadataDao() } returns real.credentialMetadataDao()
        XKeyDatabase.installForTest(database)
        ShadowLog.clear()
    }

    @After
    fun tearDownDatabase() {
        try {
            runEach(
                buildList {
                    controllers.forEach { screen ->
                        add { if (!screen.get().isDestroyed) screen.pause().stop().destroy() }
                    }
                    controllers.forEach { screen -> add { ScreenWork.awaitEnd(screen.get()) } }
                }
            )
        } finally {
            XKeyDatabase.closeAndClear()
            real.close()
            releaseMocks()
            FakeAndroidKeyStore.clear()
            Thread.setDefaultUncaughtExceptionHandler(previousHandler)
        }
    }

    private fun begin(name: String) {
        val attempt = attempts.merge(name, 1, Int::plus)
        if (name in failing || "$name#$attempt" in failing) throw IllegalStateException(SECRET)
    }

    private inline fun <T> read(name: String, query: () -> T): T {
        begin(name)
        return query()
    }

    private fun <T> reads(name: String, source: Flow<T>): Flow<T> = flow {
        begin(name)
        emitAll(source)
    }

    private fun keyDao(dao: KeyDao): KeyDao = object : KeyDao by dao {
        override fun observeAll() = reads("keys.observeAll", dao.observeAll())
        override fun observeByType(keyType: String) = reads("keys.observeByType", dao.observeByType(keyType))
        override fun observeByKeyId(keyId: String) = reads("keys.observeByKeyId", dao.observeByKeyId(keyId))
        override suspend fun getAll() = read("keys.getAll") { dao.getAll() }
        override suspend fun getByKeyId(keyId: String) = read("keys.getByKeyId") { dao.getByKeyId(keyId) }
        override suspend fun countByType(keyType: String) = read("keys.countByType") { dao.countByType(keyType) }
    }

    private fun contactDao(dao: ContactDao): ContactDao = object : ContactDao by dao {
        override fun observeAll() = reads("contacts.observeAll", dao.observeAll())
        override suspend fun getAll() = read("contacts.getAll") { dao.getAll() }
        override suspend fun getByFingerprint(fingerprint: String) =
            read("contacts.getByFingerprint") { dao.getByFingerprint(fingerprint) }
    }

    private fun certificateDao(dao: CertificateDao): CertificateDao = object : CertificateDao by dao {
        override fun observeAll() = reads("certificates.observeAll", dao.observeAll())
        override suspend fun getBySerial(serialNumber: String) =
            read("certificates.getBySerial") { dao.getBySerial(serialNumber) }
        override suspend fun countAll() = read("certificates.countAll") { dao.countAll() }
        override suspend fun countExpired(now: Long) = read("certificates.countExpired") { dao.countExpired(now) }
    }

    private fun auditLogDao(dao: AuditLogDao): AuditLogDao = object : AuditLogDao by dao {
        override fun observeAll() = reads("audit.observeAll", dao.observeAll())
        override fun observeRecent(limit: Int) = reads("audit.observeRecent", dao.observeRecent(limit))
    }

    private fun oathDao(dao: OathCredentialDao): OathCredentialDao = object : OathCredentialDao by dao {
        override suspend fun getByOathId(oathId: String) = read("oath.getByOathId") { dao.getByOathId(oathId) }
        override suspend fun count() = read("oath.count") { dao.count() }
    }

    private fun pivDao(dao: PivSlotDao): PivSlotDao = object : PivSlotDao by dao {
        override fun observeAll() = reads("piv.observeAll", dao.observeAll())
        override suspend fun getBySlotId(slotId: String) = read("piv.getBySlotId") { dao.getBySlotId(slotId) }
    }

    private fun passwordDao(dao: PasswordDao): PasswordDao = object : PasswordDao by dao {
        override suspend fun getAll() = read("passwords.getAll") { dao.getAll() }
    }

    private fun sharingDao(dao: KeySharingPolicyDao): KeySharingPolicyDao = object : KeySharingPolicyDao by dao {
        override suspend fun getAllowedPeersForKey(keyId: String) =
            read("sharing.getAllowedPeersForKey") { dao.getAllowedPeersForKey(keyId) }
        override fun getPoliciesForKey(keyId: String) =
            reads("sharing.getPoliciesForKey", dao.getPoliciesForKey(keyId))
    }

    private fun policyDao(dao: KeyPolicyDao): KeyPolicyDao = object : KeyPolicyDao by dao {
        override fun observePolicyRow(keyId: String) = reads("policy.observePolicyRow", dao.observePolicyRow(keyId))
        override fun observeGrants(keyId: String) = reads("policy.observeGrants", dao.observeGrants(keyId))
        override fun observeKeyInstance(keyId: String) =
            reads("policy.observeKeyInstance", dao.observeKeyInstance(keyId))
        override suspend fun deletion(keyId: String) = read("policy.deletion") { dao.deletion(keyId) }
    }

    /** One entry of everything the screens list, each found by [ROW]. */
    protected fun store() = runBlocking {
        val now = System.currentTimeMillis()
        val inAnHour = now + 3_600_000
        real.keyDao().insert(
            KeyEntity(
                keyId = "key-1", keyType = "fido2", algorithm = "ES256", label = ROW, keySizeBits = 256,
                source = "xkmsd", rpId = ROW, rpName = ROW, userName = ROW
            )
        )
        real.contactDao().insert(
            ContactEntity(
                name = ROW, publicKeyDer = byteArrayOf(1), publicKeyFingerprint = "ab", algorithm = "ES256",
                source = "file"
            )
        )
        real.certificateDao().insert(
            CertificateEntity(
                serialNumber = "1", subjectDN = "CN=$ROW", issuerDN = "CN=$ROW", notBefore = now, notAfter = inAnHour,
                profile = "tls-server", fingerprint = "ab", certificatePEM = ""
            )
        )
        real.auditLogDao().insertAll(
            listOf(AuditLogEntity(operationType = AuditOperationType.SIGNING_REQUEST, keyLabel = ROW, timestamp = now))
        )
        real.oathCredentialDao().insert(
            OathCredentialEntity(
                oathId = "oath-1", oathType = "TOTP", algorithm = "SHA1", issuer = ROW, accountName = ROW,
                secretEncrypted = byteArrayOf(1), createdAt = now
            )
        )
        real.pivSlotDao().upsert(PivSlotEntity(slotId = "9A", algorithm = "ES256", hasKey = true))
        real.passwordDao().insert(
            PasswordEntity(
                passwordId = "password-1", name = ROW, passwordEncrypted = byteArrayOf(1), createdAt = now,
                updatedAt = now
            )
        )
    }

    protected fun attemptsOf(read: String): Int = attempts[read] ?: 0

    protected fun text(id: Int): String = context.getString(id)

    protected val loadFailed get() = text(R.string.stored_data_load_failed)

    protected fun <A : Activity> open(type: Class<A>, intent: Intent = Intent(context, type)): ActivityController<A> =
        Robolectric.buildActivity(type, intent).also { controllers += it }.setup()

    /** Leaves the screen and comes back to it, as Android does: a stopped activity is restarted. */
    protected fun returnTo(controller: ActivityController<*>) {
        controller.pause().stop()
        controller.restart().resume()
    }

    /** Leaves the screen, comes back to it and waits until [read] was started once more. */
    protected fun returnAndReadAgain(controller: ActivityController<*>, read: String) {
        val before = attemptsOf(read)
        returnTo(controller)
        await("the screen reads again") { attemptsOf(read) > before }
    }

    protected fun views(root: View): List<View> =
        listOf(root) + ((root as? ViewGroup)?.let { group ->
            (0 until group.childCount).flatMap { views(group.getChildAt(it)) }
        } ?: emptyList())

    protected fun shownTexts(root: View): List<String> =
        views(root).filter { it.isShown }.filterIsInstance<TextView>().map { it.text.toString() }

    protected fun shownTexts(controller: ActivityController<*>): List<String> =
        shownTexts(controller.get().window.decorView)

    /** Waits for [done]; an exception that ends the app ends the wait and fails the test. */
    protected fun await(what: String, done: () -> Boolean) {
        MainLooperWait.until(what) { uncaught.isNotEmpty() || done() }
        assertNothingEscaped()
    }

    protected fun awaitText(controller: ActivityController<*>, text: String) {
        await("\"$text\" is shown") { shownTexts(controller).any { text in it } }
    }

    protected fun assertNothingEscaped() {
        assertEquals("exceptions that end the app", emptyList<Throwable>(), uncaught.toList())
    }

    /** The failure is in the log by its class name, and its message is nowhere. */
    protected fun assertLoggedByClassName(controller: ActivityController<*>) {
        val logs = ShadowLog.getLogs()
        assertTrue("the class is logged", logs.any { "IllegalStateException" in it.msg.orEmpty() })
        assertTrue(
            "the log holds the exception",
            logs.none { SECRET in it.msg.orEmpty() || SECRET in it.throwable?.stackTraceToString().orEmpty() }
        )
        val texts = views(controller.get().window.decorView).filterIsInstance<TextView>().map { it.text.toString() }
        assertTrue("the screen holds the exception's message", texts.none { SECRET in it })
    }
}

/**
 * A list screen of the table: the [read] that fills it, the texts that say it
 * is [empty], the text [shown] once the stored entry is listed if that is not
 * its name, and a [filter] that leaves nothing of the stored entry.
 */
class ListScreen(
    val type: Class<out Activity>,
    val read: String,
    val empty: List<Int>,
    val shown: Int? = null,
    val filter: Int? = null
) {
    override fun toString(): String = type.simpleName
}

private val LIST_SCREENS = listOf(
    ListScreen(
        AuditLogActivity::class.java, "audit.observeAll",
        listOf(R.string.audit_log_empty_title, R.string.audit_log_entries_label),
        filter = R.string.key_filter_secret
    ),
    ListScreen(
        CertificateManagementActivity::class.java, "certificates.observeAll",
        listOf(R.string.cert_empty_title, R.string.cert_summary_total),
        filter = R.string.cert_filter_ocsp
    ),
    ListScreen(
        ContactManagementActivity::class.java, "contacts.observeAll",
        listOf(R.string.contact_empty_title, R.string.contact_summary_none)
    ),
    ListScreen(
        KeyManagementActivity::class.java, "keys.observeAll",
        listOf(R.string.key_vault_empty_title, R.string.key_management_empty),
        filter = R.string.key_filter_secret
    ),
    ListScreen(PasskeysActivity::class.java, "keys.observeByType", listOf(R.string.passkeys_empty_title)),
    ListScreen(
        PivActivity::class.java, "piv.observeAll",
        listOf(R.string.piv_empty_title, R.string.piv_count_zero),
        shown = R.string.piv_count_one
    ),
    ListScreen(PasswordManagementActivity::class.java, "passwords.getAll", listOf(R.string.password_empty_message))
)

/** What the tests of one [ListScreen] share. */
abstract class ListScreenTestBase(protected val screen: ListScreen) : LoadFailureTestBase() {

    protected val shown get() = screen.shown?.let { text(it) } ?: ROW

    protected fun assertClaimsNothing(controller: ActivityController<*>) {
        val texts = shownTexts(controller)
        for (empty in screen.empty) assertFalse("a failed read is not an empty list: $texts", text(empty) in texts)
        assertFalse("a failed read is no count of 0: $texts", texts.any { it == "0" || it.startsWith("0 ") })
    }

    protected fun openWithFailedRead(): ActivityController<*> {
        failing = setOf(screen.read)
        return open(screen.type).also { awaitText(it, loadFailed) }
    }

    protected fun restart(controller: ActivityController<*>) {
        returnAndReadAgain(controller, screen.read)
    }
}

/**
 * The list screens when their list cannot be read: they say so, claim neither
 * an empty list nor a count, keep a list that was shown, and read again when
 * the screen is started again.
 */
@RunWith(ParameterizedRobolectricTestRunner::class)
class ListScreensLoadFailureTest(screen: ListScreen) : ListScreenTestBase(screen) {

    companion object {
        @JvmStatic
        @ParameterizedRobolectricTestRunner.Parameters(name = "{0}")
        fun screens(): List<Array<Any>> = LIST_SCREENS.map { arrayOf(it) }
    }

    @Test
    fun `a failed first read shows the text and no empty list`() {
        val controller = openWithFailedRead()

        assertClaimsNothing(controller)
        assertLoggedByClassName(controller)
    }

    @Test
    fun `a started screen reads again and a successful read removes the text`() {
        val controller = openWithFailedRead()
        store()
        failing = emptySet()

        restart(controller)
        awaitText(controller, shown)

        assertFalse("the text is gone", loadFailed in shownTexts(controller))
    }

    @Test
    fun `a list that was shown stays when a later read fails`() {
        store()
        val controller = open(screen.type)
        awaitText(controller, shown)
        val before = shownTexts(controller)
        failing = setOf(screen.read)

        restart(controller)
        awaitText(controller, loadFailed)

        assertEquals("the list and its counts stay", before, shownTexts(controller) - loadFailed)
    }

    @Test
    fun `an empty database still says that the list is empty`() {
        val controller = open(screen.type)

        awaitText(controller, text(screen.empty.first()))

        assertFalse(loadFailed in shownTexts(controller))
    }
}

/** The list screens with a filter, when it is chosen while the list is unread. */
@RunWith(ParameterizedRobolectricTestRunner::class)
class ListScreensFilterTest(screen: ListScreen) : ListScreenTestBase(screen) {

    companion object {
        @JvmStatic
        @ParameterizedRobolectricTestRunner.Parameters(name = "{0}")
        fun screens(): List<Array<Any>> = LIST_SCREENS.filter { it.filter != null }.map { arrayOf(it) }
    }

    @Test
    fun `a filter chosen after a failed read claims no empty list and is applied later`() {
        val filter = text(screen.filter!!)
        val controller = openWithFailedRead()

        views(controller.get().window.decorView).filterIsInstance<TextView>()
            .first { it.text.toString() == filter && it.hasOnClickListeners() }
            .performClick()
        assertClaimsNothing(controller)
        val noKeysForFilter = context.getString(R.string.no_keys_for_filter, filter)
        assertFalse("no claim about the filter", noKeysForFilter in shownTexts(controller))

        store()
        failing = emptySet()
        restart(controller)
        await("the read has succeeded") { loadFailed !in shownTexts(controller) }
        assertFalse("the filter is applied", shownTexts(controller).any { shown in it })
    }
}

/** What the key and password lists do around their read, when it or the key sync before it fails. */
@RunWith(RobolectricTestRunner::class)
class ListScreensSurroundingsTest : LoadFailureTestBase() {

    @After
    fun removeRepository() {
        PasswordManagementActivity.repositoryForTest = null
    }

    /** Lets the key sync end with [failure]; returns whether it has run. */
    private fun syncEndsWith(failure: Exception): AtomicBoolean {
        val synced = AtomicBoolean()
        mockkConstructor(KeyStoreSyncManager::class)
        coEvery { anyConstructed<KeyStoreSyncManager>().syncAll() } answers {
            synced.set(true)
            throw failure
        }
        return synced
    }

    private fun syncFailureLogged() =
        ShadowLog.getLogs().any { it.tag == "KeyManagementActivity" && "sync failed" in it.msg.orEmpty() }

    @Test
    fun `a failed key sync still lists the keys and logs its class only`() {
        store()
        syncEndsWith(IllegalStateException(SECRET))

        val controller = open(KeyManagementActivity::class.java)

        awaitText(controller, ROW)
        assertTrue(syncFailureLogged())
        assertLoggedByClassName(controller)
    }

    @Test
    fun `a cancelled key sync is not a failed one`() {
        store()
        val synced = syncEndsWith(CancellationException(SECRET))

        open(KeyManagementActivity::class.java)
        await("the sync is cancelled") { synced.get() }

        val ended = MainLooperWait.holds { !syncFailureLogged() && attemptsOf("keys.observeAll") == 0 }
        assertTrue("a cancelled sync ends the load", ended)
        assertNothingEscaped()
    }

    private fun openPasswords(): ActivityController<*> {
        val cipher = mockk<KeystoreAeadCipher>()
        every { cipher.encrypt(any()) } answers { firstArg() }
        every { cipher.decrypt(any()) } answers { firstArg() }
        PasswordManagementActivity.repositoryForTest =
            PasswordRepository(XKeyDatabase.getInstance(context).passwordDao(), cipher)
        store()
        return open(PasswordManagementActivity::class.java).also { awaitText(it, ROW) }
    }

    private fun latestDialog() = ShadowDialog.getLatestDialog() as AlertDialog

    private fun storedNames() = runBlocking { real.passwordDao().getAll().map { it.name } }

    private fun assertOnlySaysUnread(controller: ActivityController<*>) {
        awaitText(controller, loadFailed)
        assertFalse("no empty list", text(R.string.password_empty_message) in shownTexts(controller))
        assertLoggedByClassName(controller)
    }

    @Test
    fun `a password added before a failed reload is stored`() {
        val controller = openPasswords()
        failing = setOf("passwords.getAll")

        views(controller.get().window.decorView).filterIsInstance<ExtendedFloatingActionButton>().single()
            .performClick()
        await("the add dialog") { ShadowDialog.getLatestDialog() != null }
        val dialog = latestDialog()
        val fields = views(dialog.window!!.decorView).filterIsInstance<EditText>()
        fields[0].setText("added")
        fields[2].setText("password of the added entry")
        dialog.getButton(DialogInterface.BUTTON_POSITIVE).performClick()

        assertOnlySaysUnread(controller)
        assertEquals(setOf(ROW, "added"), storedNames().toSet())
        assertFalse("the dialog is closed", dialog.isShowing)
    }

    @Test
    fun `a password deleted before a failed reload stays deleted`() {
        val controller = openPasswords()
        views(controller.get().window.decorView).filterIsInstance<RecyclerView>().single()
            .getChildAt(0).performClick()
        await("the detail dialog") { ShadowDialog.getLatestDialog() != null }
        val detail = latestDialog()
        detail.getButton(DialogInterface.BUTTON_NEUTRAL).performClick()
        await("the delete dialog") { latestDialog() !== detail }
        failing = setOf("passwords.getAll")

        latestDialog().getButton(DialogInterface.BUTTON_POSITIVE).performClick()

        assertOnlySaysUnread(controller)
        assertEquals(emptyList<String>(), storedNames())
    }
}
