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

package com.automatethethings.xkey.protocol

import android.app.KeyguardManager
import android.app.NotificationManager
import android.content.Context
import android.os.Looper
import android.util.Log
import com.automatethethings.xkey.audit.AuditLogger
import com.automatethethings.xkey.auth.BiometricActivityLauncher
import com.automatethethings.xkey.auth.SessionAuthManager
import com.automatethethings.xkey.crypto.KeystoreManager
import com.automatethethings.xkey.pin.PinManager
import com.automatethethings.xkey.piv.PivKeyManager
import com.automatethethings.xkey.settings.PairedDeviceRepository
import com.automatethethings.xkey.storage.XKeyDatabase
import com.automatethethings.xkey.testing.releaseMocks
import io.mockk.coEvery
import io.mockk.coVerify
import io.mockk.every
import io.mockk.mockk
import io.mockk.mockkObject
import io.mockk.mockkStatic
import java.io.File
import java.lang.reflect.Modifier
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.UnconfinedTestDispatcher
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.test.setMain
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

/**
 * A stand-in handler reaches [RequestHandler] only through its constructor,
 * which tests alone pass: the handler the app builds answers from its own
 * table, and nothing in the handler can be changed after construction to
 * answer a method in place of the real one.
 */
@OptIn(ExperimentalCoroutinesApi::class)
class RequestHandlerOverridesTest {

    private lateinit var context: Context

    @Before
    fun setUp() {
        mockkStatic(Log::class)
        every { Log.v(any(), any<String>()) } returns 0
        every { Log.d(any(), any<String>()) } returns 0
        every { Log.i(any(), any<String>()) } returns 0
        every { Log.w(any(), any<String>()) } returns 0
        every { Log.e(any(), any<String>()) } returns 0
        every { Log.w(any(), any<String>(), any()) } returns 0
        every { Log.e(any(), any<String>(), any()) } returns 0

        mockkStatic(Looper::class)
        every { Looper.getMainLooper() } returns mockk(relaxed = true)
        Dispatchers.setMain(UnconfinedTestDispatcher())

        mockkObject(AuditLogger)
        every { AuditLogger.logPolicyDenied(any(), any(), any(), any(), any(), any()) } returns Unit

        val database = mockk<XKeyDatabase>(relaxed = true)
        every { database.keyPolicyDao() } returns mockk<com.automatethethings.xkey.storage.dao.KeyPolicyDao>(relaxed = true) {
            coEvery { deletion(any()) } returns null
        }
        mockkObject(XKeyDatabase.Companion)
        every { XKeyDatabase.getInstance(any()) } returns database

        context = mockk(relaxed = true)
        every { context.getSystemService(Context.KEYGUARD_SERVICE) } returns
            mockk<KeyguardManager>(relaxed = true)
        every { context.getSystemService(NotificationManager::class.java) } returns
            mockk<NotificationManager>(relaxed = true)
    }

    @After
    fun tearDown() {
        Dispatchers.resetMain()
        releaseMocks()
    }

    /** Built with the arguments the BLE service passes, and nothing else. */
    private fun asTheServiceBuildsIt() = RequestHandler(
        context = context,
        keystoreManager = mockk<KeystoreManager>(relaxed = true),
        biometricLauncher = mockk<BiometricActivityLauncher>(relaxed = true),
        sessionAuthManager = mockk<SessionAuthManager>(relaxed = true),
        pairedDeviceRepository = mockk<PairedDeviceRepository>(relaxed = true),
        pinManager = mockk<PinManager>(relaxed = true),
        pivKeyManager = mockk<PivKeyManager>(relaxed = true)
    )

    private suspend fun RequestHandler.ping(): Response {
        setConnectedDevicePublicKeyHex(PEER)
        val request = Request(id = 3, method = "ping", params = JSONObject())
        return Response.fromJson(handleRawRequest(request.toJson()))
    }

    @Test
    fun `the handler the service builds answers from its own table`() = runTest {
        val response = asTheServiceBuildsIt().ping()

        assertNull(response.error)
        assertEquals(true, response.result?.optBoolean("pong"))
        assertFalse(response.result?.has("stand-in") ?: true)
    }

    @Test
    fun `a stand-in is passed at construction and answers in place of the real handler`() = runTest {
        val handler = RequestHandler.withStandIns(
            context = context,
            keystoreManager = mockk<KeystoreManager>(relaxed = true),
            biometricLauncher = null,
            sessionAuthManager = null,
            stubHandlers = mapOf("ping" to { request -> Response.success(request.id, JSONObject().put("stand-in", true)) })
        )

        val response = handler.ping()

        assertEquals(true, response.result?.optBoolean("stand-in"))
        assertFalse(response.result?.has("pong") ?: true)
    }

    @Test
    fun `a stand-in and a PinManager are passed together and each answers its own method`() = runTest {
        val pins = mockk<PinManager>(relaxed = true)
        coEvery { pins.verifyUserPIN("123456") } returns true
        val handler = RequestHandler.withStandIns(
            context = context,
            keystoreManager = mockk<KeystoreManager>(relaxed = true),
            biometricLauncher = null,
            sessionAuthManager = null,
            pinManager = pins,
            stubHandlers = mapOf("ping" to { request -> Response.success(request.id, JSONObject().put("stand-in", true)) })
        )

        val ping = handler.ping()
        val verify = Response.fromJson(
            handler.handleRawRequest(
                Request(id = 4, method = MethodNames.LOCAL_PIN_VERIFY, params = JSONObject().put("pin", "123456")).toJson()
            )
        )

        assertEquals(true, ping.result?.optBoolean("stand-in"))
        assertNull(verify.error)
        assertEquals(true, verify.result?.optBoolean("verified"))
        coVerify(exactly = 1) { pins.verifyUserPIN("123456") }
    }

    @Test
    fun `no member holds a table that can change after construction`() {
        val fields = RequestHandler::class.java.declaredFields.filterNot { it.isSynthetic }
        // A handler table: a map whose values are functions.
        val tables = fields.filter { Map::class.java.isAssignableFrom(it.type) && valuesAreFunctions(it) }

        assertEquals("the one handler table is the real one", listOf("handlers"), tables.map { it.name })
        for (field in tables) {
            assertTrue("${field.name} is final", Modifier.isFinal(field.modifiers))
            assertFalse(
                "${field.name} is a concurrent map, a table meant to change",
                java.util.concurrent.ConcurrentMap::class.java.isAssignableFrom(field.type)
            )
        }
        val named = Regex("(?i)override|stub")
        assertEquals(
            "a field or method names a stand-in table",
            emptyList<String>(),
            fields.map { it.name }.filter { named.containsMatchIn(it) } +
                RequestHandler::class.java.declaredMethods.map { it.name }.filter { named.containsMatchIn(it) }
        )
    }

    @Test
    fun `no public constructor takes a handler table`() {
        // Class.constructors lists the public ones only; the synthetic ones
        // Kotlin emits for default arguments and private access are not API.
        val offenders = RequestHandler::class.java.constructors
            .filterNot { it.isSynthetic }
            .filter { ctor -> ctor.parameterTypes.any { Map::class.java.isAssignableFrom(it) } }
            .map { it.toGenericString() }

        assertEquals("a public constructor can replace a handler", emptyList<String>(), offenders)
    }

    private fun valuesAreFunctions(field: java.lang.reflect.Field): Boolean {
        val type = field.genericType as? java.lang.reflect.ParameterizedType ?: return false
        val value = type.actualTypeArguments.getOrNull(1) ?: return false
        val bound = (value as? java.lang.reflect.WildcardType)?.upperBounds?.firstOrNull() ?: value
        val raw = (bound as? java.lang.reflect.ParameterizedType)?.rawType ?: bound
        return raw is Class<*> && Function::class.java.isAssignableFrom(raw)
    }

    @Test
    fun `app code never passes a stand-in`() {
        val main = listOf(File("src/main/kotlin"), File("app/src/main/kotlin")).first { it.isDirectory }
        val handlerFile = main.resolve("com/automatethethings/xkey/protocol/Handler.kt").canonicalFile

        val offenders = main.walkTopDown()
            .filter { it.isFile && it.extension == "kt" && it.canonicalFile != handlerFile }
            .filter { file ->
                file.readText().let { "stubHandlers" in it || "handlerOverrides" in it || "withStandIns" in it }
            }
            .map { it.path }
            .toList()
        assertEquals(emptyList<String>(), offenders)

        val handlerSource = handlerFile.readText()
        assertFalse("handlerOverrides" in handlerSource)
        assertEquals(
            "Handler.kt reads the stand-ins once, into the fixed table",
            1,
            Regex("""\+ stubHandlers\b""").findAll(handlerSource).count()
        )
    }

    private companion object {
        const val PEER = "0a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f9"
    }
}
