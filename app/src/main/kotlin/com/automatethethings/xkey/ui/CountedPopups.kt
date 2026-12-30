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
import com.automatethethings.xkey.lock.AppLockGate
import java.lang.ref.WeakReference

/**
 * Builds popup menus whose use counts as using the app.
 *
 * A popup menu and an open drop-down list are windows of their own with no
 * [android.view.Window] to wrap, so [CountedDialogs] cannot count them. Every
 * popup menu is built here, every spinner is a [CountedSpinner] and every
 * drop-down field a [CountedDropDownField].
 */
internal object CountedPopups {

    /**
     * A popup menu that counts when it closes. Only the person closes one, by
     * choosing an item, touching outside or going back: it stays open when its
     * anchor goes. The platform gives no way to see a touch that leaves the
     * menu open.
     *
     * This uses the menu's one dismiss listener: do not set another.
     */
    fun menu(context: Context, anchor: View, gravity: Int): PopupMenu =
        PopupMenu(context, anchor, gravity).apply {
            setOnDismissListener { AppLockGate.countPopupUse(context) }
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
 * Counts the use of the drop-down list of [field]. The list is only within
 * reach as the parent its rows are made for.
 *
 * @param closedByPerson whether the person, not the app, closes the list now
 */
private class DropDownUse(private val field: View, private val closedByPerson: () -> Boolean) {

    private var watched: WeakReference<ViewGroup>? = null

    /** Watch [parent] if it is a list that opened since the last call. */
    @SuppressLint("ClickableViewAccessibility") // The listener only looks on.
    fun watch(parent: ViewGroup?) {
        if (parent !is ListView || watched?.get() === parent) return
        watched = WeakReference(parent)
        parent.setOnTouchListener { _, _ -> count(); false }
        parent.setOnKeyListener { _, _, _ -> count(); false }
        parent.addOnAttachStateChangeListener(object : View.OnAttachStateChangeListener {
            override fun onViewAttachedToWindow(v: View) = Unit

            override fun onViewDetachedFromWindow(v: View) {
                if (closedByPerson()) count()
            }
        })
    }

    private fun count() = AppLockGate.countPopupUse(field.context)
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
