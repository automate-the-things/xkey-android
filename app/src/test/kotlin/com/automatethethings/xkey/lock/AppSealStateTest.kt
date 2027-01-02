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
package com.automatethethings.xkey.lock

import android.app.Application
import com.automatethethings.xkey.audit.AuditLogDao
import com.automatethethings.xkey.audit.AuditLogger
import com.automatethethings.xkey.crypto.AppSealKeyring
import com.automatethethings.xkey.testing.releaseMocks
import com.automatethethings.xkey.ui.FakeAndroidKeyStore
import io.mockk.mockk
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.util.concurrent.atomic.AtomicReference

/**
 * A seal also locks the app, and the lock records the reason that matches
 * the seal's: a timeout seal locks for [LockReason.IDLE], a reboot seal for
 * [LockReason.START], the Seal action for [LockReason.ACTION].
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36], application = Application::class)
class AppSealLockReasonTest {

    @get:Rule
    val tmp = TemporaryFolder()

    @Suppress("UNCHECKED_CAST")
    private fun <T> holder(name: String): AtomicReference<T?> =
        AuditLogger::class.java.getDeclaredField(name)
            .apply { isAccessible = true }
            .get(AuditLogger) as AtomicReference<T?>

    @Before
    fun setUp() {
        FakeAndroidKeyStore.install()
        FakeAndroidKeyStore.clear()
        holder<AuditLogDao>("daoRef").set(mockk(relaxed = true))
        holder<CoroutineScope>("scopeRef").set(CoroutineScope(Dispatchers.Unconfined))
        AppSealKeyring.uninstallForTest()
        AppSeal.resetForTest()
        AppLock.resetForTest()
        assertTrue(AppSeal.createAtLaunch(AppSealKeyring(tmp.newFolder("app_seal"), bootCount = { 1 })))
        AppLock.machine.unlocked()
    }

    @After
    fun tearDown() {
        holder<AuditLogDao>("daoRef").set(null)
        holder<CoroutineScope>("scopeRef").set(null)
        AppSealKeyring.uninstallForTest()
        AppSeal.resetForTest()
        AppLock.resetForTest()
        FakeAndroidKeyStore.clear()
        releaseMocks()
    }

    @Test
    fun `a timeout seal locks the app for idle`() {
        AppSeal.sealTimeoutMs = 0L

        assertTrue(AppSeal.checkTimeout())

        assertEquals(SealReason.TIMEOUT, AppSeal.state.reason)
        assertEquals(LockReason.IDLE, AppLock.machine.lockReason)
    }

    @Test
    fun `a reboot seal locks the app for a start`() {
        assertTrue(AppSeal.seal(SealReason.REBOOT))

        assertEquals(SealReason.REBOOT, AppSeal.state.reason)
        assertEquals(LockReason.START, AppLock.machine.lockReason)
    }

    @Test
    fun `the seal action locks the app for the action`() {
        assertTrue(AppSeal.seal(SealReason.ACTION))

        assertEquals(LockReason.ACTION, AppLock.machine.lockReason)
    }
}

/** The app seal's state machine: sealed until unsealed, and the three ways back to sealed. */
class AppSealStateTest {

    private var now = 1_000_000L
    private var boots = 7

    private fun state() = AppSealState(clock = { now }, bootCount = { boots })

    private fun unsealed() = state().apply { markUnsealed() }

    @Test
    fun `a new state is sealed until unsealed`() {
        val seal = state()

        assertEquals(AppSealState.State.SEALED, seal.state)
        assertEquals(SealReason.FIRST_START, seal.reason)
        assertTrue(seal.isSealed)

        seal.markUnsealed()

        assertEquals(AppSealState.State.UNSEALED, seal.state)
        assertNull(seal.reason)
        assertFalse(seal.isSealed)
    }

    @Test
    fun `the seal action seals an unsealed app`() {
        val seal = unsealed()

        seal.seal(SealReason.ACTION)

        assertEquals(AppSealState.State.SEALED, seal.state)
        assertEquals(SealReason.ACTION, seal.reason)
    }

    @Test
    fun `idle past the timeout seals`() {
        val seal = unsealed()

        now += HOUR
        assertFalse(seal.checkTimeout(HOUR + 1))
        assertFalse(seal.isSealed)

        now += 1
        assertTrue(seal.checkTimeout(HOUR + 1))
        assertEquals(SealReason.TIMEOUT, seal.reason)
    }

    @Test
    fun `activity before the timeout keeps the app unsealed`() {
        val seal = unsealed()

        now += HOUR - 1
        seal.onUserActivity()
        now += HOUR - 1

        assertFalse(seal.checkTimeout(HOUR))
        assertFalse(seal.isSealed)
    }

    @Test
    fun `a clock reading below the last activity seals`() {
        val seal = unsealed()

        now -= 1

        assertTrue(seal.checkTimeout(HOUR))
        assertEquals(SealReason.TIMEOUT, seal.reason)
    }

    @Test
    fun `a null timeout never seals on idle`() {
        val seal = unsealed()

        now += 365L * 24 * HOUR

        assertFalse(seal.checkTimeout(null))
        assertFalse(seal.isSealed)
    }

    @Test
    fun `a timeout check on a sealed app keeps its reason`() {
        val seal = unsealed()
        seal.seal(SealReason.ACTION)

        now += 2 * HOUR

        assertFalse(seal.checkTimeout(HOUR))
        assertEquals(SealReason.ACTION, seal.reason)
    }

    @Test
    fun `a changed boot count seals when seal on reboot is on`() {
        val seal = state()

        assertFalse(seal.onProcessStart(sealOnReboot = true, recordedBootCount = boots - 1))
        assertTrue(seal.isSealed)
        assertEquals(SealReason.REBOOT, seal.reason)
    }

    @Test
    fun `a changed boot count allows the resume when seal on reboot is off`() {
        val seal = state()

        assertTrue(seal.onProcessStart(sealOnReboot = false, recordedBootCount = boots - 1))
        assertEquals(SealReason.FIRST_START, seal.reason)
    }

    @Test
    fun `the same boot count allows the resume when seal on reboot is on`() {
        val seal = state()

        assertTrue(seal.onProcessStart(sealOnReboot = true, recordedBootCount = boots))
    }

    @Test
    fun `no recorded boot count means nothing to resume`() {
        val seal = state()

        assertFalse(seal.onProcessStart(sealOnReboot = false, recordedBootCount = null))
        assertTrue(seal.isSealed)
        assertEquals(SealReason.FIRST_START, seal.reason)
    }

    @Test
    fun `an unseal after a timeout restarts the idle clock`() {
        val seal = unsealed()
        now += 2 * HOUR
        assertTrue(seal.checkTimeout(HOUR))

        seal.markUnsealed()

        assertFalse(seal.checkTimeout(HOUR))
        assertFalse(seal.isSealed)
    }

    private companion object {
        const val HOUR = 60L * 60 * 1000
    }
}
