package com.automatethethings.xkey.remote

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.yield
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.io.File

/**
 * The reply scope a transport opens around one request and its reply: it
 * holds the sharing baselines the handler took, refuses the reply when one
 * of them moved, and releases them when the reply is done however it ends.
 */
class ReplyScopeTest {

    @Test
    fun theScopeIsInTheHandlersCoroutineContext() = runBlocking<Unit> {
        SharePermissionLedger.withReplyScope { scope ->
            assertSame(scope, currentCoroutineContext()[SharePermissionLedger.ReplyScope])
        }
    }

    @Test
    fun anUnchangedBaselinePassesTheCheck() = runBlocking<Unit> {
        SharePermissionLedger.withReplyScope { scope ->
            scope.baseline(KEY)
            scope.requireUnchanged()
        }
    }

    @Test
    fun aRevokeAfterTheBaselineFailsTheCheck() = runBlocking<Unit> {
        SharePermissionLedger.withReplyScope { scope ->
            scope.baseline(KEY)
            SharePermissionLedger.revoking(KEY) { }
            try {
                scope.requireUnchanged()
                fail("a revoked baseline must fail the admission check")
            } catch (expected: SharePermissionRevokedException) {
            }
        }
    }

    @Test
    fun aRevokeOfAnotherKeyDoesNotFailTheCheck() = runBlocking<Unit> {
        SharePermissionLedger.withReplyScope { scope ->
            scope.baseline(KEY)
            SharePermissionLedger.revoking("$KEY-other") { }
            scope.requireUnchanged()
        }
    }

    @Test
    fun refusedRunsEachRefusalOnce() = runBlocking<Unit> {
        var runs = 0
        SharePermissionLedger.withReplyScope { scope ->
            scope.baseline(KEY) { runs++ }
            scope.refused()
            scope.refused()
        }
        assertEquals(1, runs)
    }

    @Test
    fun theScopeReleasesItsBaselinesOnReturn() = runBlocking<Unit> {
        val before = SharePermissionLedger.retainedKeyCount()
        SharePermissionLedger.withReplyScope { scope ->
            scope.baseline(KEY)
            assertTrue(SharePermissionLedger.retainedKeyCount() > before)
        }
        assertEquals(before, SharePermissionLedger.retainedKeyCount())
    }

    @Test
    fun theScopeReleasesItsBaselinesOnFailure() = runBlocking<Unit> {
        val before = SharePermissionLedger.retainedKeyCount()
        try {
            SharePermissionLedger.withReplyScope { scope ->
                scope.baseline(KEY)
                throw java.io.IOException("the send failed")
            }
        } catch (expected: java.io.IOException) {
        }
        assertEquals(before, SharePermissionLedger.retainedKeyCount())
    }

    @Test
    fun theScopeReleasesItsBaselinesOnCancel() = runBlocking<Unit> {
        val before = SharePermissionLedger.retainedKeyCount()
        val held = CompletableDeferred<Unit>()
        val job = launch {
            SharePermissionLedger.withReplyScope { scope ->
                scope.baseline(KEY)
                held.complete(Unit)
                CompletableDeferred<Unit>().await()
            }
        }
        held.await()
        job.cancel(CancellationException("the connection closed"))
        job.join()
        assertEquals(before, SharePermissionLedger.retainedKeyCount())
    }

    @Test
    fun anEndedScopeTakesNoBaseline() = runBlocking<Unit> {
        var leaked: SharePermissionLedger.ReplyScope? = null
        SharePermissionLedger.withReplyScope { leaked = it }
        val before = SharePermissionLedger.retainedKeyCount()
        try {
            leaked!!.baseline(KEY)
            fail("an ended scope must refuse a baseline")
        } catch (expected: SharePermissionRevokedException) {
        }
        assertEquals(before, SharePermissionLedger.retainedKeyCount())
    }

    @Test
    fun aChildCoroutineSeesTheSameScope() = runBlocking<Unit> {
        SharePermissionLedger.withReplyScope { scope ->
            val seen = coroutineScope {
                async { yield(); currentCoroutineContext()[SharePermissionLedger.ReplyScope] }.await()
            }
            assertSame(scope, seen)
        }
    }

    /**
     * Each transport that answers requests opens a reply scope per request
     * and admits the reply only through the scope's check.
     */
    @Test
    fun bothReplySendsPassTheScopeCheck() {
        for (path in TRANSPORTS) {
            val text = File(path).readText()
            assertTrue("$path must open a reply scope per request", "SharePermissionLedger.withReplyScope" in text)
            assertTrue("$path must admit the reply through the scope check", "check = reply::requireUnchanged" in text)
            assertTrue("$path must run the scope's refusals when admission refuses", "reply.refused()" in text)
        }
    }

    @Test
    fun theHandlerTakesTheBaselineFromTheReplyScope() {
        val text = File(HANDLER).readText()
        val export = text.substringAfter("suspend fun handleImportSharedKey(", missingDelimiterValue = "")
            .substringBefore("\n    private ")
        assertFalse("handleImportSharedKey not found in $HANDLER", export.isEmpty())
        assertTrue(
            "the export must fail closed with no reply scope",
            "currentCoroutineContext()[SharePermissionLedger.ReplyScope]" in export
        )
        assertTrue("the export must take its baseline from the scope", "reply.baseline(keyId)" in export)
    }

    private companion object {
        const val KEY = "reply-scope-test-key"
        val MAIN = listOf(File("src/main/kotlin"), File("app/src/main/kotlin")).first { it.isDirectory }
            .resolve("com/automatethethings/xkey").path
        val TRANSPORTS = listOf("$MAIN/ble/GattServer.kt", "$MAIN/transport/StreamPairingSession.kt")
        val HANDLER = "$MAIN/protocol/Handler.kt"
    }
}
