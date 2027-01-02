// SPDX-License-Identifier: AGPL-3.0-only
package com.automatethethings.xkey.ui

import android.content.Intent
import android.view.ViewGroup
import android.widget.LinearLayout
import android.widget.TextView
import com.automatethethings.xkey.R
import com.google.android.material.button.MaterialButton

/** Adds the card to [parent] that opens [LicencesActivity]. */
internal fun SettingsActivity.buildLicencesSection(parent: LinearLayout) {
    val dp = { value: Int -> UIHelpers.dpToPxInt(this, value) }
    val card = PremiumCardFactory.createElevatedCard(this).apply {
        layoutParams = LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.WRAP_CONTENT,
        ).apply { setMargins(dp(4), dp(6), dp(4), dp(18)) }
    }
    PremiumCardFactory.setNonInteractive(card)

    val content = LinearLayout(this).apply {
        orientation = LinearLayout.VERTICAL
        setPadding(dp(16), dp(16), dp(16), dp(16))
    }
    content.addView(TextView(this).apply {
        text = getString(R.string.licences_title)
        setTextAppearance(com.google.android.material.R.style.TextAppearance_Material3_TitleMedium)
    })
    content.addView(TextView(this).apply {
        text = getString(R.string.licences_section_desc)
        setTextAppearance(com.google.android.material.R.style.TextAppearance_Material3_BodySmall)
        setPadding(0, dp(4), 0, dp(8))
    })
    content.addView(MaterialButton(
        this, null, com.google.android.material.R.attr.materialButtonOutlinedStyle
    ).apply {
        text = getString(R.string.licences_open_button)
        setOnClickListener { startActivity(Intent(context, LicencesActivity::class.java)) }
    })

    card.addView(content)
    parent.addView(card)
}
