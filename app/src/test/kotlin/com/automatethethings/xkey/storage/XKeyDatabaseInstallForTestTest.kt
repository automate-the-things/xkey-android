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

package com.automatethethings.xkey.storage

import android.app.Application
import androidx.room.Room
import org.junit.After
import org.junit.Assert.assertFalse
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config

/**
 * [XKeyDatabase.installForTest] is the one seam a test uses to put an
 * in-memory database behind [XKeyDatabase.getInstance]: the installed
 * database is the singleton, installing another closes the one it replaces,
 * and installing the same one again keeps it open.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36], application = Application::class)
class XKeyDatabaseInstallForTestTest {

    private val app: Application = RuntimeEnvironment.getApplication()

    @After
    fun tearDown() {
        XKeyDatabase.closeAndClear()
    }

    private fun inMemory(): XKeyDatabase =
        Room.inMemoryDatabaseBuilder(app, XKeyDatabase::class.java)
            .allowMainThreadQueries()
            .build()

    @Test
    fun theInstalledDatabaseIsTheSingleton() {
        val database = inMemory()
        XKeyDatabase.installForTest(database)
        assertSame(database, XKeyDatabase.getInstance(app))
    }

    @Test
    fun installingAnotherClosesTheOneItReplaces() {
        val first = inMemory()
        XKeyDatabase.installForTest(first)
        first.openHelper.writableDatabase
        assertTrue(first.isOpen)

        val second = inMemory()
        XKeyDatabase.installForTest(second)
        assertFalse(first.isOpen)
        assertSame(second, XKeyDatabase.getInstance(app))
    }

    @Test
    fun installingTheSameDatabaseAgainKeepsItOpen() {
        val database = inMemory()
        XKeyDatabase.installForTest(database)
        database.openHelper.writableDatabase
        XKeyDatabase.installForTest(database)
        assertTrue(database.isOpen)
        assertSame(database, XKeyDatabase.getInstance(app))
    }
}
