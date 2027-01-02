// SPDX-License-Identifier: AGPL-3.0-only
package com.automatethethings.xkey.enterprise

import android.app.Application
import android.content.Intent
import android.os.Bundle
import android.os.Looper
import androidx.test.core.app.ApplicationProvider
import com.automatethethings.xkey.enterprise.PolicyTestSigner.p256
import com.automatethethings.xkey.enterprise.PolicyTestSigner.payload
import com.automatethethings.xkey.enterprise.PolicyTestSigner.sign
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.TestScope
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36], application = Application::class)
class ManagedConfigWatcherTest {

    private val context: Application = ApplicationProvider.getApplicationContext()
    private val store = RecordingStoreImport()
    private val source = ManagedConfigPolicySource(
        PolicyIntake(store.call, RecordingPolicyAudit()),
        ManagedConfigPolicySource.prefs(context),
    )
    private val scope = TestScope(StandardTestDispatcher())
    private val soKey = p256()
    private val first = sign(payload(3), soKey)
    private val second = sign(payload(4), soKey)
    private var current: Bundle = Bundle()
    private var failRead = false
    private val watcher = ManagedConfigWatcher(context, source, scope) {
        check(!failRead) { "restrictions unavailable" }
        current
    }

    @After
    fun tearDown() {
        watcher.stop()
    }

    private fun managed(policy: ByteArray) = Bundle().apply {
        putString(ManagedConfigPolicySource.KEY_POLICY, String(policy, Charsets.UTF_8))
    }

    private fun settle() {
        shadowOf(Looper.getMainLooper()).idle()
        scope.testScheduler.advanceUntilIdle()
    }

    private fun changed() {
        context.sendBroadcast(Intent(Intent.ACTION_APPLICATION_RESTRICTIONS_CHANGED))
        settle()
    }

    @Test
    fun `start reads the managed configuration once`() {
        current = managed(first)
        watcher.start()
        settle()
        watcher.start()
        settle()
        assertArrayEquals(first, store.calls.single().bytes)
        assertEquals(PolicySourceKind.MANAGED_CONFIGURATION, store.calls.single().kind)
    }

    @Test
    fun `a restrictions change syncs the new configuration once`() {
        current = managed(first)
        watcher.start()
        settle()
        current = managed(second)
        changed()
        assertEquals(2, store.calls.size)
        assertArrayEquals(second, store.calls.last().bytes)
        changed()
        assertEquals("unchanged values are not handed over again", 2, store.calls.size)
    }

    @Test
    fun `another broadcast does not sync`() {
        watcher.start()
        settle()
        current = managed(first)
        context.sendBroadcast(Intent(Intent.ACTION_SCREEN_OFF))
        settle()
        assertEquals(0, store.calls.size)
    }

    @Test
    fun `a failed read is logged and the next change still syncs`() {
        failRead = true
        watcher.start()
        settle()
        failRead = false
        current = managed(first)
        changed()
        assertArrayEquals(first, store.calls.single().bytes)
    }

    @Test
    fun `after stop a change does not sync`() {
        watcher.start()
        settle()
        watcher.stop()
        current = managed(first)
        changed()
        assertEquals(0, store.calls.size)
    }
}
