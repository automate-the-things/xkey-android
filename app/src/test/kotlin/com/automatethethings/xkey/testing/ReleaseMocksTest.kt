// SPDX-License-Identifier: AGPL-3.0-only
package com.automatethethings.xkey.testing

import io.mockk.every
import io.mockk.mockk
import io.mockk.mockkObject
import io.mockk.unmockkObject
import org.junit.After
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.Description
import org.junit.runners.model.Statement
import java.io.File
import java.lang.ref.WeakReference
import java.util.concurrent.Executors

/**
 * The suite runs in one test JVM, so a mock that outlives its test stays in
 * the heap for every later class. These tests drop the last reference to a
 * stubbed and called inline mock, run the release a tear-down runs, and
 * check the collector can then reclaim the mock.
 */
class ReleaseMocksTest {

    /** Final, so MockK mocks it inline through the agent's handler table. */
    class Sealed(private val value: Int) {
        fun read(): Int = value
    }

    object Registry {
        fun read(): Int = 1
    }

    @After
    fun tearDown() = releaseMocks()

    @Test
    fun `releaseMocks lets the collector reclaim a mock its test no longer holds`() {
        val ref = stubbedAndCalledMock()

        releaseMocks()

        assertTrue("the released mock is still reachable", collected(ref))
    }

    @Test
    fun `the ReleaseMocks rule lets the collector reclaim a mock its test no longer holds`() {
        val ref = stubbedAndCalledMock()

        ReleaseMocks().apply(
            object : Statement() {
                override fun evaluate() = Unit
            },
            Description.EMPTY
        ).evaluate()

        assertTrue("the mock is still reachable after the rule ran", collected(ref))
    }

    @Test
    fun `releaseMocks fails for an object mock another thread left behind`() {
        val worker = Executors.newSingleThreadExecutor()
        try {
            worker.submit { mockkObject(Registry) }.get()

            val failure = runCatching { releaseMocks() }.exceptionOrNull()

            // The mock's cancellation lives on the worker thread, so only it can end the mock.
            worker.submit { unmockkObject(Registry) }.get()
            assertTrue(
                "releaseMocks did not report the object mock the worker thread left behind: $failure",
                failure is AssertionError && Registry::class.java.name in failure.message.orEmpty()
            )
        } finally {
            worker.shutdownNow()
        }
    }

    @Test
    fun `every test class that creates MockK mocks releases them`() {
        val creates = Regex("""\b(mockk|spyk|mockkStatic|mockkObject|mockkConstructor)\s*[<(]""")
        val missing = unitTestSources()
            .filter { file ->
                val text = file.readText()
                "@Test" in text && creates.containsMatchIn(text) &&
                    "releaseMocks()" !in text && "ReleaseMocks()" !in text
            }
            .map { it.invariantSeparatorsPath }
            .sorted()
            .toList()

        assertTrue(
            "these test classes create MockK mocks but never call releaseMocks() in a " +
                "tear-down nor take the ReleaseMocks rule, so their mocks stay in the " +
                "test JVM for the rest of the run:\n" + missing.joinToString("\n"),
            missing.isEmpty()
        )
    }

    @Test
    fun `every test class that installs the fake keystore clears it`() {
        // The fake provider sits in the JVM-wide Security list and keeps its keys in
        // an object, so a class that leaves keys behind hands them to every later class.
        val installs = Regex("""\bFakeAndroidKeyStore\s*\.\s*install\s*\(""")
        val clears = Regex("""\bFakeAndroidKeyStore\s*\.\s*clear\s*\(""")
        val missing = unitTestSources()
            .filter { file ->
                val text = file.readText()
                installs.containsMatchIn(text) && !clears.containsMatchIn(text)
            }
            .map { it.invariantSeparatorsPath }
            .sorted()
            .toList()

        assertTrue(
            "these test classes install FakeAndroidKeyStore but never call " +
                "FakeAndroidKeyStore.clear() in a tear-down, so their keys stay in the " +
                "test JVM for the rest of the run:\n" + missing.joinToString("\n"),
            missing.isEmpty()
        )
    }

    /** Every Kotlin file compiled into the unit tests: their own and the shared helpers. */
    private fun unitTestSources(): Sequence<File> =
        sequenceOf("src/test/kotlin", "src/sharedTest/kotlin")
            .flatMap { File(it).walkTopDown() }
            .filter { it.isFile && it.extension == "kt" }

    private fun stubbedAndCalledMock(): WeakReference<Sealed> {
        val mock = mockk<Sealed>()
        every { mock.read() } returns 7
        check(mock.read() == 7)
        return WeakReference(mock)
    }

    private fun collected(ref: WeakReference<*>): Boolean {
        val deadline = System.nanoTime() + 10_000_000_000L
        while (ref.get() != null && System.nanoTime() < deadline) {
            System.gc()
            Thread.sleep(20)
        }
        return ref.get() == null
    }
}
