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
import android.content.Intent
import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.LinearGradient
import android.graphics.Paint
import android.graphics.Shader
import android.graphics.Typeface
import android.os.Looper
import android.view.View
import androidx.core.content.ContextCompat
import androidx.recyclerview.widget.RecyclerView
import androidx.room.Room
import androidx.test.core.app.ApplicationProvider
import com.automatethethings.xkey.R
import com.automatethethings.xkey.lock.AppLock
import com.automatethethings.xkey.applock.LockWipeRegistry
import com.automatethethings.xkey.oath.OathRepository
import com.automatethethings.xkey.oath.OathSecretManager
import com.automatethethings.xkey.storage.XKeyDatabase
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode
import java.io.File
import java.util.concurrent.atomic.AtomicReference

/**
 * The Google Play store graphics drafts (docs/play-store/graphics/), drawn
 * from the app itself: the 512×512 icon from the adaptive launcher icon, the
 * 1024×500 feature graphic, and phone screenshots of the OATH screens holding
 * example credentials only (example.com, example.org).
 *
 * Every run draws them and checks Play's sizes and that each shows content.
 * With XKEY_STORE_GRAPHICS_DIR set (`make store-graphics`), it also writes
 * them there as PNG: the icon 32-bit with alpha, the others 24-bit without.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36], application = Application::class, qualifiers = "w360dp-h640dp-xxhdpi")
@GraphicsMode(GraphicsMode.Mode.NATIVE)
class StoreGraphicsTest {

    private val context = ApplicationProvider.getApplicationContext<Context>()
    private lateinit var database: XKeyDatabase

    @Before
    fun setUp() {
        FakeAndroidKeyStore.install()
        database = Room.inMemoryDatabaseBuilder(context, XKeyDatabase::class.java)
            .allowMainThreadQueries()
            .build()
        @Suppress("UNCHECKED_CAST")
        val field = XKeyDatabase::class.java.getDeclaredField("instanceRef").apply { isAccessible = true }
        (field.get(null) as AtomicReference<XKeyDatabase?>).set(database)
        // The OATH list shows codes only while the app is unlocked.
        AppLock.resetForTest { 0L }
        AppLock.machine.unlocked()
    }

    @After
    fun tearDown() {
        XKeyDatabase.closeAndClear()
        FakeAndroidKeyStore.clear()
        LockWipeRegistry.clear()
        AppLock.resetForTest()
    }

    @Test
    fun `the 512 icon is the launcher icon on its background`() {
        val icon = drawIcon(ICON_SIZE)

        assertEquals(ICON_SIZE, icon.width)
        assertEquals(ICON_SIZE, icon.height)
        val background = ContextCompat.getColor(context, R.color.primary)
        assertEquals("corner is the icon background", background, icon.getPixel(0, 0))
        assertTrue("the foreground is drawn", distinctColors(icon) > 2)
        write(icon, "icon-512.png", alpha = true)
    }

    @Test
    fun `the feature graphic is 1024 by 500 with the icon and the app name`() {
        val feature = drawFeatureGraphic()

        assertEquals(FEATURE_WIDTH, feature.width)
        assertEquals(FEATURE_HEIGHT, feature.height)
        assertTrue("icon and text are drawn", distinctColors(feature) > 50)
        write(feature, "feature-1024x500.png", alpha = false)
    }

    @Test
    fun `the OATH list screenshot shows the example credentials`() {
        addExampleCredentials()
        val activity = Robolectric.buildActivity(OathActivity::class.java).setup().get()
        val list = awaitList(activity, EXAMPLES.size)

        assertEquals(EXAMPLES.size, list.adapter?.itemCount)
        val shot = screenshot(activity)
        assertPhoneScreenshot(shot)
        write(shot, "phone-1-oath-codes.png", alpha = false)
    }

    @Test
    fun `the OATH details screenshot shows one example credential`() {
        val id = addExampleCredentials().first()
        val intent = Intent(context, OathCredentialDetailActivity::class.java)
            .putExtra(OathCredentialDetailActivity.EXTRA_OATH_ID, id)
        val activity = Robolectric.buildActivity(OathCredentialDetailActivity::class.java, intent).setup().get()
        idleUntil { showsCode(activity.window.decorView) }

        val shot = screenshot(activity)
        assertPhoneScreenshot(shot)
        write(shot, "phone-2-oath-details.png", alpha = false)
    }

    private fun addExampleCredentials(): List<String> = runBlocking {
        val repository = OathRepository(database.oathCredentialDao(), OathSecretManager())
        EXAMPLES.map { (issuer, account, secret) ->
            repository.importStructured(type = "totp", issuer = issuer, accountName = account, secret = secret)
        }
    }

    private fun awaitList(activity: Activity, count: Int): RecyclerView {
        var found: RecyclerView? = null
        idleUntil {
            found = findRecycler(activity.window.decorView)
            (found?.adapter?.itemCount ?: 0) >= count
        }
        return found!!
    }

    private fun findRecycler(view: View): RecyclerView? {
        if (view is RecyclerView) return view
        if (view is android.view.ViewGroup) {
            for (i in 0 until view.childCount) findRecycler(view.getChildAt(i))?.let { return it }
        }
        return null
    }

    /** True when some TextView under [view] shows a six-digit code. */
    private fun showsCode(view: View): Boolean = when (view) {
        is android.widget.TextView -> view.text.filter { it.isDigit() }.length == 6 && view.text.none { it.isLetter() }
        is android.view.ViewGroup -> (0 until view.childCount).any { showsCode(view.getChildAt(it)) }
        else -> false
    }

    /** Runs the main looper until [done] holds; fails after [WAIT_MS]. */
    private fun idleUntil(done: () -> Boolean) {
        val deadline = System.currentTimeMillis() + WAIT_MS
        while (true) {
            shadowOf(Looper.getMainLooper()).idle()
            if (done()) return
            check(System.currentTimeMillis() < deadline) { "screen did not load its example data in $WAIT_MS ms" }
            Thread.sleep(POLL_MS)
        }
    }

    private fun screenshot(activity: Activity): Bitmap {
        val decor = activity.window.decorView
        val metrics = activity.resources.displayMetrics
        decor.measure(
            View.MeasureSpec.makeMeasureSpec(metrics.widthPixels, View.MeasureSpec.EXACTLY),
            View.MeasureSpec.makeMeasureSpec(metrics.heightPixels, View.MeasureSpec.EXACTLY)
        )
        decor.layout(0, 0, decor.measuredWidth, decor.measuredHeight)
        shadowOf(Looper.getMainLooper()).idle()
        val bitmap = Bitmap.createBitmap(decor.width, decor.height, Bitmap.Config.ARGB_8888)
        val canvas = Canvas(bitmap)
        canvas.drawColor(Color.WHITE)
        decor.draw(canvas)
        return bitmap
    }

    private fun assertPhoneScreenshot(shot: Bitmap) {
        assertEquals(PHONE_WIDTH, shot.width)
        assertEquals(PHONE_HEIGHT, shot.height)
        assertTrue("the screen has content", distinctColors(shot) > 50)
    }

    private fun drawIcon(size: Int): Bitmap {
        val bitmap = Bitmap.createBitmap(size, size, Bitmap.Config.ARGB_8888)
        val canvas = Canvas(bitmap)
        canvas.drawColor(ContextCompat.getColor(context, R.color.primary))
        val foreground = ContextCompat.getDrawable(context, R.drawable.ic_launcher_foreground)!!
        foreground.setBounds(0, 0, size, size)
        foreground.draw(canvas)
        return bitmap
    }

    private fun drawFeatureGraphic(): Bitmap {
        val bitmap = Bitmap.createBitmap(FEATURE_WIDTH, FEATURE_HEIGHT, Bitmap.Config.ARGB_8888)
        val canvas = Canvas(bitmap)
        val gradient = Paint().apply {
            shader = LinearGradient(
                0f, 0f, FEATURE_WIDTH.toFloat(), FEATURE_HEIGHT.toFloat(),
                ContextCompat.getColor(context, R.color.gradient_primary_start),
                ContextCompat.getColor(context, R.color.gradient_primary_end),
                Shader.TileMode.CLAMP
            )
        }
        canvas.drawRect(0f, 0f, FEATURE_WIDTH.toFloat(), FEATURE_HEIGHT.toFloat(), gradient)
        val foreground = ContextCompat.getDrawable(context, R.drawable.ic_launcher_foreground)!!
        val iconSize = 400
        val iconTop = (FEATURE_HEIGHT - iconSize) / 2
        foreground.setBounds(40, iconTop, 40 + iconSize, iconTop + iconSize)
        foreground.draw(canvas)
        val title = Paint(Paint.ANTI_ALIAS_FLAG).apply {
            color = Color.WHITE
            textSize = 112f
            typeface = Typeface.create(Typeface.SANS_SERIF, Typeface.BOLD)
        }
        val tagline = Paint(Paint.ANTI_ALIAS_FLAG).apply {
            color = Color.WHITE
            textSize = 40f
            typeface = Typeface.SANS_SERIF
        }
        canvas.drawText("xKey", 470f, 230f, title)
        canvas.drawText("Your phone as a", 474f, 300f, tagline)
        canvas.drawText("hardware security key", 474f, 350f, tagline)
        return bitmap
    }

    private fun distinctColors(bitmap: Bitmap): Int {
        val pixels = IntArray(bitmap.width * bitmap.height)
        bitmap.getPixels(pixels, 0, bitmap.width, 0, 0, bitmap.width, bitmap.height)
        return pixels.toHashSet().size
    }

    /** Writes [bitmap] as PNG to XKEY_STORE_GRAPHICS_DIR when it is set. */
    private fun write(bitmap: Bitmap, name: String, alpha: Boolean) {
        val dir = System.getenv(OUTPUT_ENV)?.takeIf { it.isNotBlank() } ?: return
        // Opaque bitmaps encode as 24-bit RGB PNG, which the feature graphic needs.
        bitmap.setHasAlpha(alpha)
        val file = File(dir, name)
        file.outputStream().use { out ->
            check(bitmap.compress(Bitmap.CompressFormat.PNG, 100, out)) { "PNG encoding failed for $file" }
        }
    }

    private companion object {
        const val OUTPUT_ENV = "XKEY_STORE_GRAPHICS_DIR"
        const val ICON_SIZE = 512
        const val FEATURE_WIDTH = 1024
        const val FEATURE_HEIGHT = 500
        const val PHONE_WIDTH = 1080
        const val PHONE_HEIGHT = 1920
        const val WAIT_MS = 10_000L
        const val POLL_MS = 50L

        /** Issuer, account and Base32 secret: example names, public test keys. */
        val EXAMPLES = listOf(
            Triple("Example", "alice@example.com", "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"),
            Triple("Example Mail", "alice@example.org", "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"),
            Triple("Example Cloud", "admin@example.net", "MFRGGZDFMZTWQ2LKNNWG23TPOBYXE43U"),
        )
    }
}
