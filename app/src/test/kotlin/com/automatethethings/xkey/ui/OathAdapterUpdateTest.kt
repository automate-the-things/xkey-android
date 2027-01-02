/*
 * Copyright (c) 2025 Jeremy Hahn
 * Copyright (c) 2025 Automate The Things, LLC
 *
 * This file is part of xKey.
 *
 * xKey is dual-licensed:
 *
 * 1. GNU Affero General Public License v3.0 (AGPL-3.0)
 *    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
 *
 * 2. Commercial License
 *    Contact licensing@automatethethings.com for commercial licensing options.
 */
package com.automatethethings.xkey.ui

import android.app.Activity
import android.app.Application
import android.os.Looper
import android.os.SystemClock
import android.view.ContextThemeWrapper
import android.view.MotionEvent
import android.view.View
import android.view.ViewConfiguration
import android.widget.ProgressBar
import android.widget.TextView
import androidx.recyclerview.widget.DefaultItemAnimator
import androidx.recyclerview.widget.LinearLayoutManager
import androidx.recyclerview.widget.RecyclerView
import com.automatethethings.xkey.R
import com.automatethethings.xkey.oath.OathCredentialEntity
import com.automatethethings.xkey.oath.OathCredentialWithCode
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import java.time.Duration

/**
 * The OATH list is refreshed every second. A refresh of an unchanged
 * credential writes its code and countdown into the row on screen, so a press
 * that lies over a refresh still lands, and a press always hands over the
 * item the list holds at that moment.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36], application = Application::class)
class OathAdapterUpdateTest {

    private val clicked = mutableListOf<OathCredentialWithCode>()
    private val longClicked = mutableListOf<OathCredentialWithCode>()
    private val adapter = OathAdapter(
        onItemClick = { clicked += it },
        onItemLongClick = { longClicked.add(it) }
    )
    private lateinit var list: RecyclerView

    @Before
    fun setUp() {
        val activity = Robolectric.buildActivity(Activity::class.java).setup().get()
        list = RecyclerView(ContextThemeWrapper(activity, R.style.Theme_xKey)).apply {
            layoutManager = LinearLayoutManager(context)
            // As the OATH screen sets it.
            itemAnimator = DefaultItemAnimator()
            adapter = this@OathAdapterUpdateTest.adapter
        }
        activity.setContentView(list)
        show(item(code = "123456", secondsRemaining = 17))
    }

    @Test
    fun `a new code and countdown are written into the row already bound`() {
        val holder = row()
        val click = shadowOf(holder.itemView).onClickListener
        val longClick = shadowOf(holder.itemView).onLongClickListener
        assertNotNull(click)
        assertNotNull(longClick)

        show(item(code = "654321", secondsRemaining = 30))

        assertSame("the row has a new view holder", holder, row())
        assertEquals("654 321", text("code"))
        assertEquals("30s", text("countdown"))
        assertEquals(30, holder.itemView.findViewWithTag<ProgressBar>("progress").progress)
        assertSame("the click listener was replaced", click, shadowOf(holder.itemView).onClickListener)
        assertSame("the long click listener was replaced", longClick, shadowOf(holder.itemView).onLongClickListener)
    }

    @Test
    fun `a click and a long click after a refresh hand over the newest item`() {
        val newest = item(code = "654321", secondsRemaining = 30)
        val holder = row()
        show(newest)

        assertSame("the row has a new view holder", holder, row())
        assertTrue(holder.itemView.performClick())
        assertTrue(holder.itemView.performLongClick())

        assertEquals(1, clicked.size)
        assertSame(newest, clicked.single())
        assertEquals(1, longClicked.size)
        assertSame(newest, longClicked.single())
    }

    @Test
    fun `a press that lies over a refresh is a click on the newest item`() {
        val newest = item(code = "654321", secondsRemaining = 30)
        val down = SystemClock.uptimeMillis()
        touch(MotionEvent.ACTION_DOWN, down)
        show(newest)
        touch(MotionEvent.ACTION_UP, down)
        shadowOf(Looper.getMainLooper()).idle()

        assertEquals("the press was lost", 1, clicked.size)
        assertSame(newest, clicked.single())
    }

    @Test
    fun `a finger held down over a refresh is one long click on the newest item`() {
        val newest = item(code = "654321", secondsRemaining = 30)
        val down = SystemClock.uptimeMillis()
        touch(MotionEvent.ACTION_DOWN, down)
        // A row in a scrolling list counts as pressed only after the tap timeout.
        pass(ViewConfiguration.getTapTimeout())
        assertTrue("the row is not pressed", row().itemView.isPressed)

        show(newest)
        assertEquals("the long click came before its time", 0, longClicked.size)
        pass(ViewConfiguration.getLongPressTimeout())

        assertEquals("the held press was lost", 1, longClicked.size)
        touch(MotionEvent.ACTION_UP, down)
        pass(ViewConfiguration.getLongPressTimeout())

        assertEquals(1, longClicked.size)
        assertSame(newest, longClicked.single())
        assertEquals("the long press is also a click", 0, clicked.size)
    }

    @Test
    fun `a click and a long click hand over a credential whose counter alone is new`() {
        show(item(oathType = "HOTP", counter = 1))
        val holder = row()
        val newest = item(oathType = "HOTP", counter = 2)
        show(newest)

        assertSame("the row has a new view holder", holder, row())
        assertTrue(holder.itemView.performClick())
        assertTrue(holder.itemView.performLongClick())

        assertEquals(1, clicked.size)
        assertSame(newest, clicked.single())
        assertEquals(1, longClicked.size)
        assertSame(newest, longClicked.single())
    }

    @Test
    fun `a click and a long click on a row that left the list hand over nothing`() {
        val holder = row()
        submit(emptyList())

        assertEquals(RecyclerView.NO_POSITION, holder.bindingAdapterPosition)
        holder.itemView.performClick()
        // The row has no parent any more that could take an unhandled long click.
        assertFalse(shadowOf(holder.itemView).onLongClickListener.onLongClick(holder.itemView))

        assertEquals(emptyList<OathCredentialWithCode>(), clicked)
        assertEquals(emptyList<OathCredentialWithCode>(), longClicked)
    }

    @Test
    fun `a changed issuer, account name or period binds the whole row`() {
        show(item(issuer = "Zebra", accountName = "bob@example.com", periodSeconds = 60))

        assertEquals("Z", text("initial"))
        assertEquals("Zebra", text("issuer"))
        assertEquals("bob@example.com", text("account"))
        assertEquals(60, row().itemView.findViewWithTag<ProgressBar>("progress").max)

        show(item(issuer = null, accountName = "carol@example.com"))

        assertEquals("C", text("initial"))
        assertEquals("carol@example.com", text("issuer"))
        assertEquals(View.GONE, row().itemView.findViewWithTag<View>("account").visibility)
        assertEquals(30, row().itemView.findViewWithTag<ProgressBar>("progress").max)
    }

    /** Submits [item] as the list and waits until the row on screen is laid out with it. */
    private fun show(item: OathCredentialWithCode) {
        submit(listOf(item))
        list.measure(
            View.MeasureSpec.makeMeasureSpec(WIDTH, View.MeasureSpec.EXACTLY),
            View.MeasureSpec.makeMeasureSpec(HEIGHT, View.MeasureSpec.EXACTLY)
        )
        list.layout(0, 0, WIDTH, HEIGHT)
    }

    /** Submits [items] and waits until the adapter holds them. */
    private fun submit(items: List<OathCredentialWithCode>) {
        var committed = false
        adapter.submitList(items) { committed = true }
        // The diff runs on a background thread and posts its result here.
        val deadline = System.nanoTime() + 10_000_000_000L
        while (!committed && System.nanoTime() < deadline) {
            shadowOf(Looper.getMainLooper()).idle()
            Thread.sleep(5)
        }
        assertTrue("the list was not updated within 10 s", committed)
        shadowOf(Looper.getMainLooper()).idle()
    }

    /** Lets [millis] pass on the main looper and runs what falls due. */
    private fun pass(millis: Int) = shadowOf(Looper.getMainLooper()).idleFor(Duration.ofMillis(millis.toLong()))

    private fun touch(action: Int, downTime: Long) {
        val view = row().itemView
        val event = MotionEvent.obtain(
            downTime, SystemClock.uptimeMillis(), action,
            view.left + view.width / 2f, view.top + view.height / 2f, 0
        )
        list.dispatchTouchEvent(event)
        event.recycle()
    }

    private fun row(): RecyclerView.ViewHolder {
        val holder = list.findViewHolderForAdapterPosition(0)
        assertNotNull("no row is laid out", holder)
        return holder!!
    }

    private fun text(tag: String): String = row().itemView.findViewWithTag<TextView>(tag).text.toString()

    private fun item(
        code: String = "123456",
        secondsRemaining: Int = 17,
        issuer: String? = "GitHub",
        accountName: String = "alice@example.com",
        periodSeconds: Int = 30,
        oathType: String = "TOTP",
        counter: Long = 0
    ) = OathCredentialWithCode(
        credential = OathCredentialEntity(
            oathId = "github:alice",
            oathType = oathType,
            algorithm = "SHA1",
            digits = code.length,
            periodSeconds = periodSeconds,
            counter = counter,
            issuer = issuer,
            accountName = accountName,
            secretEncrypted = byteArrayOf(0x00),
            createdAt = 0L
        ),
        code = code,
        secondsRemaining = secondsRemaining
    )

    private companion object {
        const val WIDTH = 1080
        const val HEIGHT = 1920
    }
}
