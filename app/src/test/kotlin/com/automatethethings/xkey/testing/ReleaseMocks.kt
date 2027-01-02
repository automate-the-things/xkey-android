// SPDX-License-Identifier: AGPL-3.0-only
package com.automatethethings.xkey.testing

import com.automatethethings.xkey.enterprise.EnterprisePolicyStoreHolder
import io.mockk.MockKGateway
import io.mockk.clearAllMocks
import io.mockk.clearAllStubsFromMemory
import io.mockk.impl.instantiation.JvmObjectMockFactory
import io.mockk.impl.instantiation.JvmStaticMockFactory
import io.mockk.unmockkAll
import org.junit.rules.ExternalResource

/**
 * Releases everything MockK holds, so the unit-test JVM does not carry the
 * mocks of the test that just ran into every later test.
 *
 * MockK records every call on a mock as an `Invocation` that keeps the mock
 * itself, the arguments (a suspend call's continuation, and through it the
 * whole coroutine frame) and a captured stack trace. For a mock of a final or
 * Android class (an inline mock), the agent's handler table keys the mock
 * weakly, but the value it maps the mock to is the mock's stub, and the stub's
 * dispose routine holds the proxy, which is the mock again. The key is held
 * through its own value, so no inline mock is ever collected, and with it
 * the stub, its recorded calls and its class transformation request stay for
 * the rest of the run: the suite's single test JVM ran out of heap.
 *
 * [unmockkAll] only cancels static, object and constructor mocks, and
 * [clearAllMocks] only empties each stub's recorded calls and answers; neither
 * removes a stub. [io.mockk.clearAllStubsFromMemory] removes every stub and
 * runs its dispose routine, which drops the mock from the handler table.
 * A tear-down calls [releaseMocks] instead of [unmockkAll]; a test class that
 * has no tear-down of its own takes the rule:
 *
 * ```
 * @get:Rule
 * val releaseMocks = ReleaseMocks()
 * ```
 *
 * The rule runs after the class's own `@After` methods, so a teardown that
 * still stubs or verifies sees its mocks intact.
 */
class ReleaseMocks : ExternalResource() {
    override fun after() = releaseMocks()
}

/**
 * Cancels static, object and constructor mocks, then removes every stub MockK
 * holds, so no mock of the finished test stays reachable.
 *
 * MockK keeps the cancellation of an object or static mock per thread but
 * counts the mock once for the whole JVM. A mock made on another thread (an
 * executor, a dispatcher, the body of a `@Test(timeout = ...)`) and not ended
 * there, as the scoped `mockkObject(obj) { ... }` does, survives [unmockkAll] on the
 * test thread, and once its stub is removed every later `mockkObject` of the
 * same object finds the count but no stub. Such a mock fails the tear-down,
 * naming the object, instead of breaking a later test class.
 *
 * It also drops the store [EnterprisePolicyStoreHolder] keeps, first, so that
 * happens when the tear-down fails too. That store lives as long as the
 * test JVM, and one that could not read its record is read again only after a
 * pause: left in place, it would be unreadable for the next test class as well.
 */
fun releaseMocks() {
    EnterprisePolicyStoreHolder.resetForTest()
    unmockkAll()
    val leftBehind = objectAndStaticMocksStillActive()
    clearAllMocks()
    clearAllStubsFromMemory()
    if (leftBehind.isNotEmpty()) {
        throw AssertionError(
            "mocks made on another thread and never ended there are still active after " +
                "unmockkAll(): ${leftBehind.joinToString()}; make them on the test thread"
        )
    }
}

private fun objectAndStaticMocksStillActive(): List<String> {
    val gateway = MockKGateway.implementation()
    val objects = (gateway.objectMockFactory as? JvmObjectMockFactory)
        ?.refCntMap?.counter?.let { counter -> synchronized(counter) { counter.filterValues { it > 0 }.keys.toList() } }
        .orEmpty()
        .map { "object ${it.javaClass.name}" }
    val statics = (gateway.staticMockFactory as? JvmStaticMockFactory)
        ?.refCntMap?.counter?.let { counter -> synchronized(counter) { counter.filterValues { it > 0 }.keys.toList() } }
        .orEmpty()
        .map { "static ${it.java.name}" }
    return objects + statics
}
