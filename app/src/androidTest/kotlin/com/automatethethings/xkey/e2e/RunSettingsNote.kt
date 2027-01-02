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
package com.automatethethings.xkey.e2e

import android.app.Instrumentation
import android.os.Bundle
import androidx.test.platform.app.InstrumentationRegistry
import com.automatethethings.xkey.settings.SettingsOwner

/** A status code the test runner does not use, so result parsers ignore the note. */
private const val NOTE_STATUS = 2

/**
 * Says in the instrumentation output that a setup helper changed the settings of
 * this run only, when it was started without `settings=app`. The helper's test
 * passes either way, and without the note it would look as if the app were set up.
 * `am instrument` prints the note with and without `-r`.
 */
internal fun noteSettingsOfRun() {
    val owner = SettingsOwner.of(InstrumentationRegistry.getArguments().getString(SettingsOwner.ARGUMENT))
    if (owner == SettingsOwner.APP) return
    val note = "\nThese settings are only of this test run and end with it. " +
        "To change the app's own settings, pass -e ${SettingsOwner.ARGUMENT} app\n"
    InstrumentationRegistry.getInstrumentation().sendStatus(
        NOTE_STATUS,
        Bundle().apply { putString(Instrumentation.REPORT_KEY_STREAMRESULT, note) }
    )
}
