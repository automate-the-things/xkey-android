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

import android.annotation.SuppressLint
import android.content.Context
import android.content.res.Resources
import android.view.View
import android.view.ViewGroup
import android.widget.AutoCompleteTextView
import android.widget.Filterable
import android.widget.ListAdapter
import android.widget.ListView
import android.widget.PopupMenu
import android.widget.Spinner
import android.widget.SpinnerAdapter
import android.widget.ThemedSpinnerAdapter
import com.automatethethings.xkey.applock.LockWipeRegistry
import com.automatethethings.xkey.lock.AppLockGate
import java.lang.ref.WeakReference
import java.util.Collections
import java.util.WeakHashMap

/**
 * Builds popup menus whose use counts as using the app.
 *
 * A popup menu and an open drop-down list are windows of their own with no
 * [android.view.Window] to wrap, so [CountedDialogs] cannot count them. Every
 * popup menu is built here, every spinner is a [CountedSpinner] and every
 * drop-down field a [CountedDropDownField].
 */
internal object CountedPopups {

    private const val WIPE_NAME = "CountedPopups.menus"

    /** The menus that are open. Used on the main thread only. */
    private val open: MutableSet<PopupMenu> = Collections.newSetFromMap(WeakHashMap())

    /**
     * A popup menu that counts when the person closes it, by choosing an item,
     * touching outside or going back. The app's own closing ([PopupMenu.dismiss])
     * does not count. An item chosen after the idle time has passed locks the
     * app and does not reach the item listener. A lock closes the menu
     * ([LockWipeRegistry]); its anchor going away does not. The platform gives
     * no way to see a touch that leaves the menu open.
     */
    fun menu(context: Context, anchor: View, gravity: Int): PopupMenu = CountedMenu(context, anchor, gravity)

    private fun opened(menu: PopupMenu) {
        open += menu
        LockWipeRegistry.register(WIPE_NAME) {
            // A copy: each dismiss takes its menu out of the set.
            open.toList().forEach { it.dismiss() }
        }
    }

    private fun closed(menu: PopupMenu) {
        open -= menu
        if (open.isEmpty()) LockWipeRegistry.unregister(WIPE_NAME)
    }

    private class CountedMenu(
        private val context: Context,
        anchor: View,
        gravity: Int
    ) : PopupMenu(context, anchor, gravity) {

        /** Set by [dismiss], which the platform's own closing does not call. */
        private var closedByApp = false

        private var listener: OnDismissListener? = null

        init {
            super.setOnDismissListener {
                closed(this)
                if (!closedByApp) AppLockGate.countPopupUse(context)
                listener?.onDismiss(this)
            }
        }

        override fun setOnDismissListener(listener: OnDismissListener?) {
            this.listener = listener
        }

        // The platform calls it before it closes the menu, so the choice is counted here first.
        // In time, it counts again when the menu closes: that only starts the same timers again.
        override fun setOnMenuItemClickListener(listener: OnMenuItemClickListener?) {
            super.setOnMenuItemClickListener(
                listener?.let { given ->
                    OnMenuItemClickListener { item ->
                        if (AppLockGate.countPopupUse(context)) given.onMenuItemClick(item) else true
                    }
                }
            )
        }

        override fun show() {
            closedByApp = false
            super.show()
            opened(this)
        }

        override fun dismiss() {
            closedByApp = true
            super.dismiss()
        }
    }
}

/**
 * A [Spinner] whose open list counts as using the app: a touch or key in the
 * list, and its closing by the person. Selections, which code and layout make
 * too, do not count.
 */
// The app's spinners are platform ones; the AppCompat spinner looks different.
@SuppressLint("AppCompatCustomView")
internal class CountedSpinner(context: Context) : Spinner(context) {

    private var detaching = false

    // A spinner also closes its list when it leaves the screen or is hidden.
    private val listUse = DropDownUse(this) {
        !detaching && isAttachedToWindow && isShown && windowVisibility == View.VISIBLE
    }

    private var given: SpinnerAdapter? = null

    // Kept first: the platform asks for the adapter while it sets one.
    override fun setAdapter(adapter: SpinnerAdapter?) {
        given = adapter
        super.setAdapter(adapter?.let { CountedSpinnerAdapter(it, listUse) })
    }

    /** The adapter that was set, not the one that watches the list. */
    override fun getAdapter(): SpinnerAdapter? = given

    override fun onDetachedFromWindow() {
        detaching = true
        super.onDetachedFromWindow()
        detaching = false
    }
}

/**
 * An [AutoCompleteTextView] used as a drop-down field, whose open list counts
 * as using the app as a [CountedSpinner]'s does.
 */
// The app's drop-down fields are platform ones; the AppCompat one looks different.
@SuppressLint("AppCompatCustomView")
internal class CountedDropDownField(context: Context) : AutoCompleteTextView(context) {

    private var detaching = false

    // The field keeps the focus while its list is open, and closes the list
    // itself when another window takes the focus.
    private val listUse = DropDownUse(this) { !detaching && hasWindowFocus() }

    private var given: ListAdapter? = null

    override fun <T> setAdapter(adapter: T?) where T : ListAdapter?, T : Filterable? {
        given = adapter
        super.setAdapter(adapter?.let { CountedListAdapter(it, it, listUse) })
    }

    /** The adapter that was set, not the one that watches the list. */
    override fun getAdapter(): ListAdapter? = given

    override fun onDetachedFromWindow() {
        detaching = true
        super.onDetachedFromWindow()
        detaching = false
    }
}

/**
 * Counts the use of the drop-down list of [field], and keeps from the list a
 * touch or key that finds the app locked or sealed, so that it chooses
 * nothing: a touch arrives only as a cancel, which ends a press that began in
 * time, and a key does not arrive. The list is only within reach as the parent
 * its rows are made for.
 *
 * @param closedByPerson whether the person, not the app, closes the list now
 */
private class DropDownUse(private val field: View, private val closedByPerson: () -> Boolean) {

    private var watched: WeakReference<ViewGroup>? = null

    /** Watch [parent] if it is a list that opened since the last call. */
    // The listener makes no click of its own: it only turns a touch that may not go on into a
    // cancel. The list gets that directly, as dispatching it would call the listener again.
    @SuppressLint("ClickableViewAccessibility")
    fun watch(parent: ViewGroup?) {
        if (parent !is ListView || watched?.get() === parent) return
        watched = WeakReference(parent)
        parent.setOnTouchListener { list, event ->
            val late = !count()
            if (late) AppLockGate.withCancelOf(event) { list.onTouchEvent(it) }
            late
        }
        parent.setOnKeyListener { _, _, _ -> !count() }
        parent.addOnAttachStateChangeListener(object : View.OnAttachStateChangeListener {
            override fun onViewAttachedToWindow(v: View) = Unit

            override fun onViewDetachedFromWindow(v: View) {
                if (closedByPerson()) count()
            }
        })
    }

    /** Counts one use; returns whether it may go on. */
    private fun count(): Boolean = AppLockGate.countPopupUse(field.context)
}

/** [adapter] unchanged, with the list that shows its rows watched. */
private class CountedSpinnerAdapter(
    private val adapter: SpinnerAdapter,
    private val listUse: DropDownUse
) : SpinnerAdapter by adapter, ListAdapter, ThemedSpinnerAdapter {

    override fun getDropDownView(position: Int, convertView: View?, parent: ViewGroup?): View? {
        listUse.watch(parent)
        return adapter.getDropDownView(position, convertView, parent)
    }

    // What a spinner asks an adapter for only if it has it, with the answers it assumes if not.
    override fun areAllItemsEnabled(): Boolean = (adapter as? ListAdapter)?.areAllItemsEnabled() ?: true

    override fun isEnabled(position: Int): Boolean = (adapter as? ListAdapter)?.isEnabled(position) ?: true

    override fun getDropDownViewTheme(): Resources.Theme? = (adapter as? ThemedSpinnerAdapter)?.dropDownViewTheme

    override fun setDropDownViewTheme(theme: Resources.Theme?) {
        (adapter as? ThemedSpinnerAdapter)?.dropDownViewTheme = theme
    }

    // A default method, which delegation does not forward.
    override fun getAutofillOptions(): Array<CharSequence>? = adapter.autofillOptions
}

/** [adapter] unchanged, with the list that shows its rows watched. */
private class CountedListAdapter(
    private val adapter: ListAdapter,
    filterable: Filterable,
    private val listUse: DropDownUse
) : ListAdapter by adapter, Filterable by filterable {

    override fun getView(position: Int, convertView: View?, parent: ViewGroup?): View? {
        listUse.watch(parent)
        return adapter.getView(position, convertView, parent)
    }

    // A default method, which delegation does not forward.
    override fun getAutofillOptions(): Array<CharSequence>? = adapter.autofillOptions
}
