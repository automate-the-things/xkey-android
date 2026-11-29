package com.automatethethings.xkey.testing

import io.mockk.clearAllMocks
import io.mockk.clearAllStubsFromMemory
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
 */
fun releaseMocks() {
    unmockkAll()
    clearAllMocks()
    clearAllStubsFromMemory()
}
