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

import android.view.ViewGroup
import android.widget.TextView
import com.automatethethings.xkey.R
import org.junit.Assert.assertEquals
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.ParameterizedRobolectricTestRunner
import org.robolectric.android.controller.ActivityController
import org.robolectric.shadows.ShadowLog

/**
 * The home screen when one of its reads fails: that place keeps what it showed
 * or says that it is not available, and every other place is filled.
 */
@RunWith(ParameterizedRobolectricTestRunner::class)
class MainActivityLoadFailureTest(private val read: String, private val place: Int) : LoadFailureTestBase() {

    companion object {
        private val PLACES = listOf(
            R.id.textCertificateCount, R.id.textOathCount, R.id.textPasskeysCount, R.id.layoutRecentActivityRows
        )

        @JvmStatic
        @ParameterizedRobolectricTestRunner.Parameters(name = "{0}")
        fun reads(): List<Array<Any>> = listOf(
            arrayOf("certificates.countAll", R.id.textCertificateCount),
            arrayOf("certificates.countExpired", R.id.textCertificateCount),
            arrayOf("oath.count", R.id.textOathCount),
            arrayOf("keys.countByType", R.id.textPasskeysCount),
            arrayOf("audit.observeRecent", R.id.layoutRecentActivityRows),
            arrayOf("keys.observeAll", R.id.layoutRecentActivityRows)
        )
    }

    private val unavailable get() = text(R.string.home_count_unavailable)

    private fun shownAt(controller: ActivityController<MainActivity>, place: Int): String {
        val view = controller.get().findViewById<ViewGroup?>(R.id.layoutRecentActivityRows)
            .takeIf { place == R.id.layoutRecentActivityRows }
            ?: return controller.get().findViewById<TextView>(place).text.toString()
        return views(view).filterIsInstance<TextView>().firstOrNull()?.text?.toString().orEmpty()
    }

    private fun filled(place: Int): String = when (place) {
        R.id.textCertificateCount -> context.getString(R.string.certificate_count, 1)
        R.id.textOathCount -> text(R.string.oath_count_one)
        R.id.textPasskeysCount -> text(R.string.passkeys_count_one)
        else -> context.getString(R.string.recent_activity_pair, text(R.string.audit_log_op_signing), ROW)
    }

    private fun awaitAt(controller: ActivityController<MainActivity>, place: Int, expected: String) {
        await("\"$expected\" is shown instead of \"${shownAt(controller, place)}\"") {
            shownAt(controller, place) == expected
        }
    }

    private fun awaitOthersFilled(controller: ActivityController<MainActivity>) {
        for (other in PLACES - place) awaitAt(controller, other, filled(other))
    }

    @Test
    fun `a failed first read is not available and stops no other`() {
        store()
        failing = setOf(read)

        val controller = open(MainActivity::class.java)

        awaitAt(controller, place, unavailable)
        awaitOthersFilled(controller)
        assertLoggedByClassName(controller)
    }

    @Test
    fun `a later failed read keeps what was shown and stops no other`() {
        store()
        val controller = open(MainActivity::class.java)
        PLACES.forEach { awaitAt(controller, it, filled(it)) }
        failing = setOf(read)
        val before = attemptsOf(read)

        controller.pause().stop().start().resume()
        await("the read is tried again and its failure is logged") {
            attemptsOf(read) > before &&
                ShadowLog.getLogs().any { "IllegalStateException" in it.msg.orEmpty() }
        }
        assertEquals(filled(place), shownAt(controller, place))
        awaitOthersFilled(controller)
    }

    @Test
    fun `the next successful read replaces the text`() {
        store()
        failing = setOf(read)
        val controller = open(MainActivity::class.java)
        awaitAt(controller, place, unavailable)
        failing = emptySet()

        controller.pause().stop().start().resume()

        PLACES.forEach { awaitAt(controller, it, filled(it)) }
    }
}
