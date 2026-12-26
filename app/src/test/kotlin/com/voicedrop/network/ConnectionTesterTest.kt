package com.voicedrop.network

import okhttp3.OkHttpClient
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [33])
class ConnectionTesterTest {
    private lateinit var server: MockWebServer
    private lateinit var tester: ConnectionTester

    @Before
    fun setUp() {
        server = MockWebServer().apply { start() }
        tester = ConnectionTester(OkHttpClient())
    }

    @After
    fun tearDown() = server.shutdown()

    private fun baseUrl() = "ws://${server.hostName}:${server.port}/signal"

    @Test
    fun `a 426 on the probe path means reachable`() {
        server.enqueue(MockResponse().setResponseCode(426).setBody("Expected WebSocket"))

        val result = tester.test(baseUrl())

        assertEquals(ConnectionTester.Result.Reachable, result)
        val request = server.takeRequest()
        assertEquals("GET", request.method)
        assertTrue(request.path!!.startsWith("/signal/"))
        // 128 hex chars after "/signal/", never a real fingerprint.
        assertEquals(128, request.path!!.removePrefix("/signal/").length)
        assertTrue(request.path!!.removePrefix("/signal/").matches(Regex("[a-f0-9]{128}")))
    }

    @Test
    fun `a wrong path answers 404`() {
        server.enqueue(MockResponse().setResponseCode(404).setBody("Not Found"))

        val result = tester.test("ws://${server.hostName}:${server.port}/wrong-path")

        assertEquals(ConnectionTester.Result.WrongPath(404), result)
    }

    @Test
    fun `a server that is not the worker answers something else`() {
        server.enqueue(MockResponse().setResponseCode(200).setBody("hello"))

        val result = tester.test(baseUrl())

        assertEquals(ConnectionTester.Result.UnexpectedServer(200), result)
    }

    @Test
    fun `a wrong host fails with no HTTP response at all`() {
        server.shutdown()

        val result = tester.test(baseUrl())

        assertTrue(result is ConnectionTester.Result.Unreachable)
    }

    @Test
    fun `a wss URL is rewritten to https, not rejected as invalid`() {
        // MockWebServer here isn't TLS, so the handshake itself fails — this
        // only proves the wss-to-https rewrite was accepted and attempted,
        // not that it reached the fake server.
        val result = tester.test("wss://${server.hostName}:${server.port}/signal")
        assertTrue(result is ConnectionTester.Result.Unreachable)
    }

    @Test
    fun `garbage input is rejected as an invalid URL, not a crash`() {
        val result = tester.test("not a url")
        assertEquals(ConnectionTester.Result.InvalidUrl, result)
    }
}
