// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Copyright (c) 2026 Jeremy Hahn
 * Copyright (c) 2026 Automate The Things, LLC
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

import android.app.Activity
import android.app.Application
import android.content.Intent
import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.drawable.ColorDrawable
import android.net.Uri
import android.view.View
import android.view.ViewGroup
import android.view.WindowManager
import androidx.core.content.ContextCompat
import androidx.core.graphics.Insets
import androidx.core.view.ViewCompat
import androidx.core.view.WindowInsetsCompat
import androidx.core.view.WindowInsetsCompat.Type
import androidx.room.Room
import androidx.test.core.app.ApplicationProvider
import com.automatethethings.xkey.R
import com.automatethethings.xkey.ca.CertificateEntity
import com.automatethethings.xkey.lock.AppLock
import com.automatethethings.xkey.lock.AppLockGate
import com.automatethethings.xkey.piv.PivSlot
import com.automatethethings.xkey.piv.PivSlotEntity
import com.automatethethings.xkey.storage.XKeyDatabase
import com.automatethethings.xkey.storage.entity.KeyEntity
import com.google.android.material.appbar.AppBarLayout
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.android.controller.ActivityController
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode
import org.w3c.dom.Element
import java.io.File
import javax.xml.parsers.DocumentBuilderFactory

/**
 * Every activity in the manifest is kept clear of the system bars, the
 * display cutout and the keyboard through [SystemBarInsets], or is on its
 * exclusion list. The insets are synthetic and go in at the decor view, as
 * the platform's do; the real screens are created and started.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36], application = Application::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
class SystemBarInsetsTest {

    private val app = ApplicationProvider.getApplicationContext<Application>()
    private val controllers = mutableListOf<ActivityController<out Activity>>()

    @Before
    fun setUp() {
        FakeAndroidKeyStore.install()
        val database = Room.inMemoryDatabaseBuilder(app, XKeyDatabase::class.java)
            .allowMainThreadQueries()
            .build()
        addDetailRecords(database)
        XKeyDatabase.installForTest(database)
        AppLock.resetForTest()
        app.registerActivityLifecycleCallbacks(SystemBarInsets)
    }

    /**
     * The records [intentFor] names. A detail screen looks its record up in
     * the background as soon as it is created and closes when there is none,
     * at once on a slow machine and after the check on a fast one.
     */
    private fun addDetailRecords(database: XKeyDatabase) = runBlocking {
        database.certificateDao().insert(
            CertificateEntity(
                serialNumber = SERIAL_NUMBER,
                subjectDN = "CN=device",
                issuerDN = "CN=Example CA",
                notBefore = 1L,
                notAfter = 2L,
                profile = "tls-server",
                fingerprint = "ab".repeat(32),
                certificatePEM = "-----BEGIN CERTIFICATE-----"
            )
        )
        database.keyDao().insert(
            KeyEntity(
                keyId = KEY_ID,
                keyType = "fido2",
                algorithm = "ES256",
                label = "Example",
                keySizeBits = 256,
                // Held by a paired desktop: the key list deletes a phone key's row with no key behind it.
                source = "xkmsd",
                rpId = "example.com"
            )
        )
        database.pivSlotDao().upsert(PivSlotEntity(slotId = PIV_SLOT.hexId))
    }

    @After
    fun tearDown() {
        releaseActivities()
        app.unregisterActivityLifecycleCallbacks(SystemBarInsets)
        app.unregisterActivityLifecycleCallbacks(AppLockGate)
        AppLock.resetForTest()
        XKeyDatabase.closeAndClear()
        FakeAndroidKeyStore.clear()
    }

    // --- Coverage ---

    @Test
    fun `every manifest activity is padded once or excluded`() {
        val excluded = SystemBarInsets.EXCLUDED.map { it.java.name }.toSet()
        val names = manifestActivities().map { it.name }
        assertTrue("no activity read from the manifest", names.isNotEmpty())

        val failures = names.filter { it !in excluded }.mapNotNull { name ->
            val problem = try {
                paddingProblem(started(activityClass(name)))
            } catch (e: VirtualMachineError) {
                throw e // The test JVM's trouble, not the activity's.
            } catch (e: Throwable) {
                "did not start: $e"
            } finally {
                releaseActivities()
            }
            problem?.let { "$name: $it" }
        }

        assertTrue(
            "not kept clear of the system bars:\n${failures.joinToString("\n")}",
            failures.isEmpty()
        )
    }

    /** Null when [activity]'s content view alone takes the insets, else what is wrong. */
    private fun paddingProblem(activity: Activity): String? {
        val content = content(activity)
        val others = descendants(activity.window.decorView).filter { it !== content }
        dispatch(activity, insets(status = 0, navigation = 0))
        val before = others.map(::padding)
        dispatch(activity, insets(cutoutLeft = CUTOUT))
        val changed = others.filterIndexed { i, view -> padding(view) != before[i] }
        val expected = Insets.of(CUTOUT, STATUS, 0, NAVIGATION)
        return when {
            padding(content) != expected -> "content padding is ${padding(content)}, not $expected"
            changed.isNotEmpty() -> "padded again by ${changed.map { it.javaClass.simpleName }}"
            else -> null
        }
    }

    // --- Exclusions ---

    @Test
    fun `the exclusion list is these four manifest activities`() {
        assertEquals(
            setOf(
                "com.automatethethings.xkey.ui.MainActivity",
                "com.automatethethings.xkey.ui.TransparentBiometricActivity",
                "com.automatethethings.xkey.ui.CryptoSigningActivity",
                "com.automatethethings.xkey.credential.ui.CredentialSelectorActivity",
            ),
            SystemBarInsets.EXCLUDED.map { it.java.name }.toSet()
        )
        val missing = SystemBarInsets.EXCLUDED.map { it.java.name } - manifestActivities().map { it.name }.toSet()
        assertEquals("excluded but not in the manifest", emptyList<String>(), missing)
    }

    @Test
    fun `the transparent prompt hosts and only they are excluded besides the main screen`() {
        val transparent = manifestActivities().filter { it.theme == "@style/Theme.xKey.Transparent" }.map { it.name }
        val hosts = SystemBarInsets.EXCLUDED.map { it.java.name } - MainActivity::class.java.name
        assertEquals(hosts.toSet(), transparent.toSet())
    }

    @Test
    fun `an excluded activity's content is left alone`() {
        for (type in SystemBarInsets.EXCLUDED) {
            // Created only: with no request to host, a prompt host finishes itself.
            val activity = track(Robolectric.buildActivity(type.java).create()).get()
            SystemBarInsets.onActivityStarted(activity)
            dispatch(activity, insets())
            assertEquals("${type.simpleName}: padded", Insets.NONE, padding(content(activity)))
            assertNull("${type.simpleName}: strips painted", content(activity).background)
        }
    }

    // --- Behaviour ---

    @Test
    fun `the keyboard raises the bottom padding and gives it back`() {
        val activity = started(PasswordManagementActivity::class.java)

        dispatch(activity, insets(keyboard = KEYBOARD))
        assertEquals(Insets.of(0, STATUS, 0, KEYBOARD), padding(content(activity)))

        dispatch(activity, insets())
        assertEquals(Insets.of(0, STATUS, 0, NAVIGATION), padding(content(activity)))
    }

    @Test
    fun `a second start and a second dispatch leave the same padding`() {
        val activity = started(PasskeysActivity::class.java)
        dispatch(activity, insets())
        val strips = content(activity).background

        SystemBarInsets.onActivityStarted(activity)
        dispatch(activity, insets())
        dispatch(activity, insets())

        assertEquals(Insets.of(0, STATUS, 0, NAVIGATION), padding(content(activity)))
        assertTrue("installed twice", strips === content(activity).background)
    }

    @Test
    fun `the desktop keys screen, which fits the system windows itself, is padded once`() {
        val activity = started(DesktopKeysActivity::class.java)
        val root = activity.findViewById<View>(R.id.desktopKeysRoot)
        assertTrue("the root no longer fits the system windows", root.fitsSystemWindows)

        dispatch(activity, insets())

        assertEquals(Insets.of(0, STATUS, 0, NAVIGATION), padding(content(activity)))
        assertEquals(Insets.NONE, padding(root))
    }

    @Test
    fun `only versions that enforce edge to edge are changed`() {
        assertEquals(
            mapOf(28 to false, 34 to false, 35 to true, 36 to true),
            listOf(28, 34, 35, 36).associateWith(SystemBarInsets::enforcesEdgeToEdge)
        )
    }

    // --- Colours ---

    @Test
    @Config(qualifiers = "notnight")
    fun `the strips take the light theme's bar colours`() =
        assertStrips(R.color.primary_variant, R.color.surface)

    @Test
    @Config(qualifiers = "night")
    fun `the strips take the night theme's bar colours`() =
        assertStrips(R.color.background_dark, R.color.surface_dark)

    @Test
    @Config(qualifiers = "notnight")
    fun `the main screen's app bar keeps the theme's colour behind the status bar`() {
        val activity = track(Robolectric.buildActivity(MainActivity::class.java).create()).get()
        val foreground = activity.findViewById<AppBarLayout>(R.id.appBarLayout).statusBarForeground
        assertEquals(color(activity, R.color.primary_variant), (foreground as ColorDrawable).color)
    }

    /** The strips are as high as the bars, also with the keyboard shown. */
    private fun assertStrips(status: Int, navigation: Int) {
        val activity = started(PasskeysActivity::class.java)
        dispatch(activity, insets(keyboard = KEYBOARD))
        val bitmap = Bitmap.createBitmap(WIDTH, HEIGHT, Bitmap.Config.ARGB_8888)
        content(activity).background.apply {
            setBounds(0, 0, WIDTH, HEIGHT)
            draw(Canvas(bitmap))
        }

        val at = { y: Int -> bitmap.getPixel(WIDTH / 2, y) }
        assertEquals("top of the status bar", color(activity, status), at(0))
        assertEquals("foot of the status bar", color(activity, status), at(STATUS - 1))
        assertEquals("below the status bar", Color.TRANSPARENT, at(STATUS))
        assertEquals("above the navigation bar", Color.TRANSPARENT, at(HEIGHT - NAVIGATION - 1))
        assertEquals("top of the navigation bar", color(activity, navigation), at(HEIGHT - NAVIGATION))
        assertEquals("foot of the navigation bar", color(activity, navigation), at(HEIGHT - 1))
    }

    // --- Lock and secure screens ---

    @Test
    fun `content the lock gate hid stays hidden after a dispatch`() {
        app.registerActivityLifecycleCallbacks(AppLockGate)
        assertTrue("the app must open locked", AppLock.machine.isLocked)
        val activity = started(PasskeysActivity::class.java)
        assertEquals(View.INVISIBLE, content(activity).visibility)

        dispatch(activity, insets())

        assertEquals(View.INVISIBLE, content(activity).visibility)
        assertEquals(Insets.of(0, STATUS, 0, NAVIGATION), padding(content(activity)))
    }

    @Test
    fun `the lock and unseal screens are padded and stay FLAG_SECURE`() {
        for (type in listOf(AppLockActivity::class.java, UnsealActivity::class.java)) {
            val activity = started(type)
            dispatch(activity, insets())
            assertEquals(type.simpleName, Insets.of(0, STATUS, 0, NAVIGATION), padding(content(activity)))
            assertTrue(
                "${type.simpleName}: FLAG_SECURE not set",
                activity.window.attributes.flags and WindowManager.LayoutParams.FLAG_SECURE != 0
            )
        }
    }

    // --- Registration ---

    @Test
    fun `the application registers the helper`() {
        val source = projectFile("src/main/kotlin/com/automatethethings/xkey/XKeyApplication.kt").readText()
        assertTrue(
            "the application must register SystemBarInsets",
            source.contains("registerActivityLifecycleCallbacks(SystemBarInsets)")
        )
    }

    // --- Helpers ---

    /** [type] created with what it needs to stay open, started and attached. */
    private fun <A : Activity> started(type: Class<A>): A {
        val controller = track(Robolectric.buildActivity(type, intentFor(type)).create())
        assertFalse(
            "${type.simpleName} finished when created: give it its extra and the record it names",
            controller.get().isFinishing
        )
        return controller.start().visible().get()
    }

    private fun <A : Activity> track(controller: ActivityController<A>) = controller.also { controllers += it }

    /** Stops and destroys every tracked activity, which cancels its background work, and lets go of it. */
    private fun releaseActivities() {
        controllers.forEach { controller ->
            // One that failed to start may refuse either; its check has reported it.
            try {
                controller.stop()
            } catch (_: Exception) {
            }
            try {
                controller.destroy()
            } catch (_: Exception) {
            }
        }
        controllers.clear()
    }

    private fun intentFor(type: Class<out Activity>): Intent {
        val intent = Intent(app, type)
        val file = Uri.parse("content://com.example.files/1")
        return when (type) {
            CertificateDetailActivity::class.java ->
                intent.putExtra(CertificateDetailActivity.EXTRA_SERIAL_NUMBER, SERIAL_NUMBER)
            DeviceDetailActivity::class.java ->
                intent.putExtra(DeviceDetailActivity.EXTRA_PUBLIC_KEY_HEX, "ab".repeat(32))
            KeyDetailActivity::class.java -> intent.putExtra(KeyDetailActivity.EXTRA_KEY_ID, KEY_ID)
            OathCredentialDetailActivity::class.java ->
                intent.putExtra(OathCredentialDetailActivity.EXTRA_OATH_ID, "oath-1")
            PasskeyDetailActivity::class.java -> intent.putExtra(PasskeyDetailActivity.EXTRA_KEY_ID, KEY_ID)
            PivSlotDetailActivity::class.java ->
                intent.putExtra(PivSlotDetailActivity.EXTRA_SLOT_ID, PIV_SLOT.hexId)
            FileOperationActivity::class.java ->
                intent.setAction(Intent.ACTION_SEND).putExtra(Intent.EXTRA_STREAM, file)
            VerifiedMediaViewerActivity::class.java -> intent.setDataAndType(file, "image/png")
            else -> intent
        }
    }

    private fun insets(
        status: Int = STATUS,
        navigation: Int = NAVIGATION,
        keyboard: Int = 0,
        cutoutLeft: Int = 0
    ): WindowInsetsCompat = WindowInsetsCompat.Builder()
        .setInsets(Type.statusBars(), Insets.of(0, status, 0, 0))
        .setInsets(Type.navigationBars(), Insets.of(0, 0, 0, navigation))
        .setInsets(Type.ime(), Insets.of(0, 0, 0, keyboard))
        .setInsets(Type.displayCutout(), Insets.of(cutoutLeft, 0, 0, 0))
        .build()

    private fun dispatch(activity: Activity, insets: WindowInsetsCompat) {
        ViewCompat.dispatchApplyWindowInsets(activity.window.decorView, insets)
    }

    private fun content(activity: Activity): View = activity.findViewById(android.R.id.content)

    private fun padding(view: View): Insets =
        Insets.of(view.paddingLeft, view.paddingTop, view.paddingRight, view.paddingBottom)

    private fun descendants(view: View): List<View> =
        listOf(view) + ((view as? ViewGroup)?.let { group ->
            (0 until group.childCount).flatMap { descendants(group.getChildAt(it)) }
        } ?: emptyList())

    private fun color(activity: Activity, id: Int): Int = ContextCompat.getColor(activity, id)

    private class ManifestActivity(val name: String, val theme: String)

    /** The activities of the source manifest, by full class name. */
    private fun manifestActivities(): List<ManifestActivity> {
        val factory = DocumentBuilderFactory.newInstance().apply { isNamespaceAware = true }
        val nodes = factory.newDocumentBuilder()
            .parse(projectFile("src/main/AndroidManifest.xml"))
            .getElementsByTagName("activity")
        return (0 until nodes.length).map { nodes.item(it) as Element }.map { element ->
            val name = element.getAttributeNS(ANDROID, "name")
            ManifestActivity(
                if (name.startsWith(".")) "com.automatethethings.xkey$name" else name,
                element.getAttributeNS(ANDROID, "theme")
            )
        }
    }

    private fun activityClass(name: String): Class<out Activity> =
        Class.forName(name).asSubclass(Activity::class.java)

    private fun projectFile(path: String): File =
        listOf(File(path), File("app/$path")).first { it.isFile }

    private companion object {
        const val ANDROID = "http://schemas.android.com/apk/res/android"
        const val STATUS = 60
        const val NAVIGATION = 48
        const val KEYBOARD = 300
        const val CUTOUT = 20
        const val WIDTH = 200
        const val HEIGHT = 1000

        // The records behind the detail screens.
        const val SERIAL_NUMBER = "01"
        const val KEY_ID = "key-1"
        val PIV_SLOT = PivSlot.AUTHENTICATION
    }
}
