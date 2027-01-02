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
package com.automatethethings.xkey.ui

import android.app.Application
import android.content.Context
import android.graphics.Rect
import android.os.Looper
import android.view.View
import android.view.ViewParent
import android.widget.LinearLayout
import android.widget.TextView
import androidx.core.view.children
import androidx.core.widget.NestedScrollView
import com.google.android.material.bottomnavigation.BottomNavigationView
import androidx.room.Room
import androidx.test.core.app.ActivityScenario
import androidx.test.core.app.ApplicationProvider
import com.automatethethings.xkey.R
import com.automatethethings.xkey.audit.AuditLogEntity
import com.automatethethings.xkey.audit.AuditOperationType
import com.automatethethings.xkey.storage.XKeyDatabase
import com.automatethethings.xkey.storage.entity.KeyEntity
import com.automatethethings.xkey.testing.MainLooperWait
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import java.time.Clock
import java.time.Duration
import java.time.Instant
import java.time.ZoneId
import java.time.ZoneOffset
import java.util.concurrent.atomic.AtomicReference

/**
 * Starts the home screen against an in-memory database holding audit entries
 * and reads the Recent Activity rows it shows.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36], application = Application::class)
class MainActivityRecentActivityTest {

    private val context = ApplicationProvider.getApplicationContext<Context>()
    private lateinit var database: XKeyDatabase

    /** A clock the test moves forward. */
    private val clock = object : Clock() {
        var now: Instant = Instant.parse("2026-11-12T12:00:00Z")
        override fun getZone(): ZoneId = ZoneOffset.UTC
        override fun withZone(zone: ZoneId): Clock = this
        override fun instant(): Instant = now
    }

    @Before
    fun setUp() {
        FakeAndroidKeyStore.install()
        database = Room.inMemoryDatabaseBuilder(context, XKeyDatabase::class.java)
            .allowMainThreadQueries()
            .build()
        install(database)
        MainActivity.recentActivityClock = clock
    }

    @After
    fun tearDown() {
        MainActivity.recentActivityClock = Clock.systemDefaultZone()
        XKeyDatabase.closeAndClear()
        FakeAndroidKeyStore.clear()
    }

    /** Makes [db] the instance [XKeyDatabase.getInstance] returns. */
    @Suppress("UNCHECKED_CAST")
    private fun install(db: XKeyDatabase) {
        val field = XKeyDatabase::class.java.getDeclaredField("instanceRef").apply { isAccessible = true }
        (field.get(null) as AtomicReference<XKeyDatabase?>).set(db)
    }

    private fun ago(duration: Duration) = clock.now.minus(duration).toEpochMilli()

    /**
     * The one way these tests read the Recent Activity rows: it opens [tab]
     * through the bottom navigation, as a user does, scrolls to the Audit Log
     * card and fails unless the section and every row are on screen with a
     * size. [alter] runs on the activity after the tab is opened, so a test
     * can break the screen and see this fail.
     */
    private fun shownRows(
        scenario: ActivityScenario<MainActivity>,
        tab: Int = R.id.nav_management,
        alter: (MainActivity) -> Unit = {},
    ): List<String> {
        scenario.onActivity { activity ->
            activity.findViewById<BottomNavigationView>(R.id.bottomNavigation).selectedItemId = tab
            alter(activity)
        }
        onceRowsAreLaidOut(scenario) { activity ->
            val scroll = activity.findViewById<NestedScrollView>(R.id.nestedScrollView)
            val card = activity.findViewById<View>(R.id.cardAuditLog)
            val offset = Rect()
            scroll.offsetDescendantRectToMyCoords(card, offset)
            scroll.scrollTo(0, offset.top)
        }
        var texts = emptyList<String>()
        onceRowsAreLaidOut(scenario) { activity ->
            listOf(R.id.containerManagement, R.id.cardAuditLog, R.id.layoutRecentActivity).forEach { id ->
                assertShown(activity.resources.getResourceEntryName(id), activity.findViewById(id))
            }
            val rows = activity.findViewById<LinearLayout>(R.id.layoutRecentActivityRows)
            assertShown("layoutRecentActivityRows", rows)
            assertTrue("Recent Activity shows no rows", rows.childCount > 0)
            texts = rows.children.map { row ->
                val text = (row as TextView).text.toString()
                assertShown("row \"$text\"", row)
                text
            }.toList()
        }
        return texts
    }

    /**
     * Runs [action] on the activity once the rows container has rows and no
     * layout is pending. The rows come from a database read on another thread,
     * so an idle main looper alone does not mean that they are there. If they
     * never are, this fails with the state it found. A container that is not
     * shown never gets a layout, so [action] runs at once and its own checks
     * decide. [action] follows the wait in the same main thread turn, so no
     * new rows come in between.
     */
    private fun onceRowsAreLaidOut(scenario: ActivityScenario<MainActivity>, action: (MainActivity) -> Unit) {
        scenario.onActivity { activity ->
            val rows = activity.findViewById<LinearLayout>(R.id.layoutRecentActivityRows)
            fun layoutPending() = rows.isLayoutRequested ||
                generateSequence<ViewParent>(rows.parent) { it.parent }.any { it.isLayoutRequested }
            if (!MainLooperWait.holds { !rows.isShown || (rows.childCount > 0 && !layoutPending()) }) {
                fail(
                    "Recent Activity is not laid out: ${rows.childCount} rows, " +
                        "container ${rows.width}x${rows.height}, layout pending: ${layoutPending()}"
                )
            }
            action(activity)
        }
    }

    private fun assertShown(name: String, view: View) {
        assertTrue("$name is not shown", view.isShown)
        assertTrue("$name has no size (${view.width}x${view.height})", view.width > 0 && view.height > 0)
    }

    /** Asserts that [shownRows] refuses to read rows the user cannot see. */
    private fun assertNotShown(
        scenario: ActivityScenario<MainActivity>,
        tab: Int = R.id.nav_management,
        alter: (MainActivity) -> Unit = {},
    ) {
        val error = assertThrows(AssertionError::class.java) { shownRows(scenario, tab, alter) }
        assertTrue(error.message, error.message.orEmpty().contains("is not shown"))
    }

    private fun idleMainLooper(duration: Duration = Duration.ZERO) {
        shadowOf(Looper.getMainLooper()).idleFor(duration)
        shadowOf(Looper.getMainLooper()).idle()
    }

    private fun pair(first: String, second: String) =
        context.getString(R.string.recent_activity_pair, first, second)

    @Test
    fun `the home screen shows recent audit rows with key labels and aging times`() {
        val keyId = "key-0123456789abcdef"
        runBlocking {
            database.keyDao().insert(
                KeyEntity(
                    keyId = keyId,
                    keyType = "signing",
                    algorithm = "ES256",
                    label = "Work key",
                    keySizeBits = 256,
                    source = "generated"
                )
            )
            // Signing and key creation entries log the key id as the label.
            database.auditLogDao().insertAll(
                listOf(
                    AuditLogEntity(
                        timestamp = ago(Duration.ofMinutes(5)),
                        operationType = AuditOperationType.SIGNING_REQUEST,
                        keyId = keyId,
                        keyLabel = keyId,
                        success = true
                    ),
                    AuditLogEntity(
                        timestamp = ago(Duration.ofHours(2)),
                        operationType = AuditOperationType.KEY_CREATED,
                        keyId = "key-fedcba9876543210",
                        keyLabel = "key-fedcba9876543210",
                        success = false
                    )
                )
            )
        }

        ActivityScenario.launch(MainActivity::class.java).use { scenario ->
            idleMainLooper()

            val succeeded = context.getString(R.string.recent_activity_succeeded)
            val failed = context.getString(R.string.recent_activity_failed)
            val signing = context.getString(R.string.audit_log_op_signing)
            val created = context.getString(R.string.audit_log_op_key_created)
            assertEquals(
                listOf(
                    pair(signing, "Work key"),
                    pair(succeeded, context.getString(R.string.recent_activity_minutes_ago, 5L)),
                    created,
                    pair(failed, context.getString(R.string.recent_activity_hours_ago, 2L))
                ),
                shownRows(scenario)
            )
            shownRows(scenario).forEach { text ->
                assertFalse(text, text.contains("key-0123456789abcdef"))
                assertFalse(text, text.contains("key-fedcba9876543210"))
            }

            // A minute passes with no audit change: the shown time moves on.
            clock.now = clock.now.plus(Duration.ofMinutes(1))
            idleMainLooper(Duration.ofMillis(RecentActivityRows.REFRESH_MILLIS))

            assertEquals(
                pair(succeeded, context.getString(R.string.recent_activity_minutes_ago, 6L)),
                shownRows(scenario)[1]
            )
        }
    }

    @Test
    fun `a key created without a label shows no raw key id on the home screen`() {
        val keyId = "key-0123456789abcdef"
        runBlocking {
            // A key generated without a label stores its key id as the label.
            database.keyDao().insert(
                KeyEntity(
                    keyId = keyId,
                    keyType = "signing",
                    algorithm = "ES256",
                    label = keyId,
                    keySizeBits = 256,
                    source = "generated"
                )
            )
            database.auditLogDao().insertAll(
                listOf(
                    AuditLogEntity(
                        timestamp = ago(Duration.ofMinutes(5)),
                        operationType = AuditOperationType.KEY_CREATED,
                        keyId = keyId,
                        keyLabel = keyId,
                        success = true
                    )
                )
            )
        }

        ActivityScenario.launch(MainActivity::class.java).use { scenario ->
            idleMainLooper()

            assertEquals(
                listOf(
                    context.getString(R.string.audit_log_op_key_created),
                    pair(
                        context.getString(R.string.recent_activity_succeeded),
                        context.getString(R.string.recent_activity_minutes_ago, 5L)
                    )
                ),
                shownRows(scenario)
            )
            shownRows(scenario).forEach { text -> assertFalse(text, text.contains(keyId)) }
        }
    }

    @Test
    fun `rows the user cannot see never pass as shown`() {
        runBlocking {
            database.auditLogDao().insertAll(
                listOf(
                    AuditLogEntity(
                        timestamp = ago(Duration.ofMinutes(5)),
                        operationType = AuditOperationType.SIGNING_REQUEST,
                        keyId = null,
                        keyLabel = null,
                        success = true
                    )
                )
            )
        }

        ActivityScenario.launch(MainActivity::class.java).use { scenario ->
            idleMainLooper()

            // On the Manage tab the row is on screen.
            assertEquals(context.getString(R.string.audit_log_op_signing), shownRows(scenario).first())
            // The Dashboard tab hides the Audit Log card's container.
            assertNotShown(scenario, tab = R.id.nav_dashboard)
            // A hidden Recent Activity section fails even on the Manage tab.
            assertNotShown(scenario) { activity ->
                activity.findViewById<View>(R.id.layoutRecentActivity).visibility = View.GONE
            }
        }
    }
}

/**
 * The unit tests run Robolectric offline (app/build.gradle.kts sets
 * robolectric.offline and points robolectric.dependency.dir at the android-all
 * jars pinned in gradle/libs.versions.toml, each under a version key that starts
 * with robolectricAndroidAll). A Robolectric test that asks for another SDK makes
 * Robolectric fetch that jar from Maven Central, which fails in the offline CI
 * container. This test fails first, locally.
 */
class RobolectricOfflinePinTest {

    private val moduleDir: java.io.File = java.io.File(requireNotNull(System.getProperty("user.dir")))

    /**
     * The API levels of the pinned jars: "14-robolectric-..." is Android 14, API 34.
     * Up to Android 12 the level is one lower: "11-robolectric-..." is API 30.
     */
    private fun pinnedApis(): Set<Int> {
        val toml = java.io.File(moduleDir.parentFile, "gradle/libs.versions.toml").readText()
        val versions = Regex("""(?m)^(robolectricAndroidAll\w*)\s*=\s*"([^"]+)"""").findAll(toml)
            .associate { it.groupValues[1] to it.groupValues[2] }
        check("robolectricAndroidAll" in versions) {
            "robolectricAndroidAll is missing from gradle/libs.versions.toml"
        }
        return versions.values.map { version ->
            val android = version.substringBefore('-').toInt()
            if (android <= 12) android + 19 else android + 20
        }.toSet()
    }

    @Test
    fun `unit tests run Robolectric offline from the pinned android-all jar`() {
        assertEquals("true", System.getProperty("robolectric.offline"))
        val dir = java.io.File(
            System.getProperty("robolectric.dependency.dir")
                ?: error("robolectric.dependency.dir is not set"),
        )
        val jars = dir.listFiles().orEmpty().map { it.name }
        org.junit.Assert.assertTrue(
            "no android-all jar in $dir: $jars",
            jars.any { it.startsWith("android-all-instrumented-") && it.endsWith(".jar") },
        )
    }

    @Test
    fun `every Robolectric test asks for the pinned SDK`() {
        val apis = pinnedApis()
        val sdkList = Regex("""@Config\([^)]*\bsdk\s*=\s*\[([^\]]*)]""")
        val offenders = sequenceOf("src/test", "src/sharedTest").flatMap { moduleDir.resolve(it).walkTopDown() }
            .filter { it.isFile && it.extension == "kt" && it.readText().contains("RobolectricTestRunner") }
            .flatMap { file ->
                sdkList.findAll(file.readText()).flatMap { match ->
                    match.groupValues[1].split(',').map { it.trim() }.filter { it.isNotEmpty() }
                        .filter { it.toIntOrNull() !in apis }
                        .map { "${file.name}: sdk = $it" }
                }
            }
            .toList()
        assertEquals("Robolectric tests on an SDK other than the pinned APIs $apis", emptyList<String>(), offenders)
    }
}
