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
package com.automatethethings.xkey.usb

import androidx.datastore.preferences.core.PreferenceDataStoreFactory
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertFalse
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

/**
 * Unit tests for [UsbHsmSettingsData].
 *
 * Verifies that Native USB Accessory Mode and TCP pairing are off by default.
 */
class UsbHsmSettingsTest {

    @get:Rule
    val tmp = TemporaryFolder()

    @Test
    fun `default settings have native USB disabled`() {
        val settings = UsbHsmSettingsData()
        assertFalse(settings.nativeUsbEnabled)
    }

    @Test
    fun `default settings have TCP pairing disabled`() = runBlocking {
        assertFalse(UsbHsmSettingsData().tcpHsmEnabled)

        val job = Job()
        val file = tmp.newFile("usb_hsm_settings.preferences_pb").apply { delete() }
        val repository = UsbHsmSettingsRepository(
            PreferenceDataStoreFactory.create(scope = CoroutineScope(Dispatchers.IO + job)) { file }
        )
        try {
            assertFalse(repository.settingsFlow.first().tcpHsmEnabled)
            assertFalse(repository.getSettings().tcpHsmEnabled)
        } finally {
            job.cancelAndJoin()
        }
    }
}
