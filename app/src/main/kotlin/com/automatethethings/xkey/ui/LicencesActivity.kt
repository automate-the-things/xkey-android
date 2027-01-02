// SPDX-License-Identifier: AGPL-3.0-only
package com.automatethethings.xkey.ui

import android.os.Bundle
import android.util.Log
import android.util.TypedValue
import android.view.MenuItem
import android.view.ViewGroup
import android.widget.LinearLayout
import android.widget.TextView
import androidx.annotation.VisibleForTesting
import androidx.appcompat.app.AppCompatActivity
import androidx.core.view.ViewCompat
import androidx.core.view.accessibility.AccessibilityNodeInfoCompat.AccessibilityActionCompat
import androidx.core.view.isVisible
import androidx.lifecycle.lifecycleScope
import androidx.recyclerview.widget.LinearLayoutManager
import androidx.recyclerview.widget.RecyclerView
import com.automatethethings.xkey.R
import java.io.IOException
import java.io.InputStream
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * The parts built into the app. A tap on one shows its copyright lines, its
 * notice files and the whole text of its licence, and a second tap hides them.
 *
 * Everything comes from the notices packed in the app, the file a release
 * publishes as well; the screen uses no network.
 */
class LicencesActivity : AppCompatActivity() {

    /** Opens the notices; tests replace it to see a file that cannot be read. */
    @VisibleForTesting
    internal var openNotices: () -> InputStream = { resources.openRawResource(R.raw.third_party_notices) }

    /** What the screen does, or why it shows no list. Gone once the list is there. */
    @VisibleForTesting
    internal lateinit var statusView: TextView
        private set

    @VisibleForTesting
    internal lateinit var listView: RecyclerView
        private set

    /** The names of the parts whose text is shown. */
    private val expanded = mutableSetOf<String>()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        savedInstanceState?.getStringArrayList(STATE_EXPANDED)?.let(expanded::addAll)

        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(UIHelpers.resolveThemeColor(context, android.R.attr.colorBackground))
        }
        PremiumToolbar.install(this, root, R.string.licences_title, R.string.licences_subtitle)

        val pad = UIHelpers.dpToPxInt(this, 16)
        statusView = TextView(this).apply {
            text = getString(R.string.licences_loading)
            setTextAppearance(com.google.android.material.R.style.TextAppearance_Material3_BodyLarge)
            setPadding(pad, pad, pad, pad)
            ViewCompat.setAccessibilityLiveRegion(this, ViewCompat.ACCESSIBILITY_LIVE_REGION_POLITE)
        }
        root.addView(statusView, ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT)
        listView = RecyclerView(this).apply {
            // An id, so the place in the list is kept when the screen is turned.
            id = R.id.licences_list
            layoutManager = LinearLayoutManager(context)
        }
        root.addView(listView, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f))
        setContentView(root)

        lifecycleScope.launch { showNotices() }
    }

    override fun onSaveInstanceState(outState: Bundle) {
        super.onSaveInstanceState(outState)
        outState.putStringArrayList(STATE_EXPANDED, ArrayList(expanded))
    }

    override fun onOptionsItemSelected(item: MenuItem): Boolean = when (item.itemId) {
        android.R.id.home -> {
            onBackPressedDispatcher.onBackPressed()
            true
        }
        else -> super.onOptionsItemSelected(item)
    }

    private suspend fun showNotices() {
        val parts = try {
            withContext(Dispatchers.IO) { openNotices().use(ThirdPartyNotices::read) }
        } catch (e: IOException) {
            Log.w(TAG, "The notices cannot be read: ${e.message}")
            statusView.text = getString(R.string.licences_unreadable)
            return
        }
        statusView.isVisible = false
        listView.adapter = PartAdapter(parts, expanded)
    }

    private class PartAdapter(
        private val parts: List<PartNotice>,
        private val expanded: MutableSet<String>,
    ) : RecyclerView.Adapter<PartHolder>() {

        override fun getItemCount() = parts.size

        override fun onCreateViewHolder(parent: ViewGroup, viewType: Int) = PartHolder(parent).apply {
            header.setOnClickListener {
                val position = bindingAdapterPosition
                if (position == RecyclerView.NO_POSITION) return@setOnClickListener
                val name = parts[position].name
                if (!expanded.remove(name)) expanded += name
                bind(parts[position], name in expanded)
            }
        }

        override fun onBindViewHolder(holder: PartHolder, position: Int) {
            holder.bind(parts[position], parts[position].name in expanded)
        }
    }

    /** A row: the name and licences of a part, which a tap opens, and its text under them. */
    private class PartHolder(parent: ViewGroup) : RecyclerView.ViewHolder(LinearLayout(parent.context)) {
        private val context = parent.context
        private val name = TextView(context).apply {
            setTextAppearance(com.google.android.material.R.style.TextAppearance_Material3_TitleSmall)
        }
        private val licences = TextView(context).apply {
            setTextAppearance(com.google.android.material.R.style.TextAppearance_Material3_BodySmall)
        }
        private val body = TextView(context).apply {
            setTextAppearance(com.google.android.material.R.style.TextAppearance_Material3_BodySmall)
        }
        val header = LinearLayout(context).apply {
            orientation = LinearLayout.VERTICAL
            val touch = TypedValue()
            context.theme.resolveAttribute(android.R.attr.selectableItemBackground, touch, true)
            setBackgroundResource(touch.resourceId)
            addView(name)
            addView(licences)
        }

        init {
            val dp = { value: Int -> UIHelpers.dpToPxInt(context, value) }
            header.minimumHeight = dp(48)
            header.setPadding(dp(16), dp(12), dp(16), dp(12))
            body.setPadding(dp(16), 0, dp(16), dp(16))
            (itemView as LinearLayout).apply {
                orientation = LinearLayout.VERTICAL
                layoutParams = RecyclerView.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT,
                    ViewGroup.LayoutParams.WRAP_CONTENT,
                )
                addView(header, ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT)
                addView(body, ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT)
            }
        }

        fun bind(part: PartNotice, open: Boolean) {
            name.text = part.name
            licences.text = part.licences.joinToString()
            body.text = if (open) fullText(part) else null
            body.isVisible = open
            val state = if (open) R.string.licences_state_shown else R.string.licences_state_hidden
            val action = if (open) R.string.licences_action_hide else R.string.licences_action_show
            ViewCompat.setStateDescription(header, context.getString(state))
            ViewCompat.replaceAccessibilityAction(
                header, AccessibilityActionCompat.ACTION_CLICK, context.getString(action), null
            )
        }

        private fun fullText(part: PartNotice): String = buildString {
            part.facts.joinTo(this, "\n")
            part.texts.forEach { append("\n\n").append(it.title).append("\n\n").append(it.text.trimEnd('\n')) }
        }
    }

    private companion object {
        const val TAG = "LicencesActivity"
        const val STATE_EXPANDED = "expanded"
    }
}
