package com.voicedrop.network

import com.voicedrop.crypto.IdentityKeys
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import okhttp3.Response
import okhttp3.WebSocket
import okhttp3.WebSocketListener
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference

/** No challenge/response is exchanged in these tests, so the keys never need to verify
 *  anything — only getPublicKeyBase64() (sent on auth_request) is ever read. */
private class StubIdentityKeys : IdentityKeys {
    override fun getPublicKeyBytes(): ByteArray = ByteArray(32)
    override fun getPrivateKeyBytes(): ByteArray = ByteArray(32)
    override fun getPublicKeyBase64(): String = "stub-pub"
}

/**
 * Tests [tokenToRetryWith] directly against a real [SignalingClient] + MockWebServer,
 * without building a [ConnectionManager] — see its own doc comment for why it is a
 * top-level, independently-testable function.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [33])
class ConnectionManagerTest {

    private lateinit var server: MockWebServer
    private val serverReceived = LinkedBlockingQueue<String>()
    private val serverSocket = AtomicReference<WebSocket?>(null)
    private lateinit var client: SignalingClient
    private val json = Json { encodeDefaults = true }

    @Before
    fun setUp() {
        server = MockWebServer()
        val listener = object : WebSocketListener() {
            override fun onOpen(ws: WebSocket, response: Response) { serverSocket.set(ws) }
            override fun onMessage(ws: WebSocket, text: String) { serverReceived.add(text) }
            override fun onClosing(ws: WebSocket, code: Int, reason: String) { ws.close(code, null) }
        }
        server.enqueue(MockResponse().withWebSocketUpgrade(listener))
        server.start()
        client = SignalingClient("ws://${server.hostName}:${server.port}", "self-fp", StubIdentityKeys())
        assertTrue(client.connect("room-1", "1.2.3.4:5"))
    }

    @After
    fun tearDown() {
        client.disconnect()
        serverSocket.getAndSet(null)?.close(1000, "tearDown")
        server.shutdown()
    }

    private fun nextServerMessage(): String {
        val msg = serverReceived.poll(5, TimeUnit.SECONDS)
        assertNotNull("Expected message from client within 5s", msg)
        return msg!!
    }

    private fun sendToken(token: String) {
        serverSocket.get()!!.send(json.encodeToString(Signal.AuthToken(token = token, expiresAt = Long.MAX_VALUE)))
    }

    /** connect()'s pendingHello fires on the very first auth_token; later tokens don't repeat it. */
    private suspend fun drainInitialHandshake() {
        nextServerMessage() // auth_request
        sendToken("initial")
        nextServerMessage() // hello, sent once auth completes
        withTimeout(5_000L) { while (client.authToken == null) delay(5) }
    }

    @Test
    fun `no client means no token to retry with`() = runBlocking {
        assertNull(tokenToRetryWith(null, "whatever"))
    }

    @Test
    fun `a token already different from the rejected one is returned without a refresh`() = runBlocking {
        drainInitialHandshake()
        sendToken("fresh")
        withTimeout(5_000L) { while (client.authToken != "fresh") delay(5) }

        assertEquals("fresh", tokenToRetryWith(client, "stale"))
        // No refresh: nothing else arrives at the server after the token above.
        assertNull(serverReceived.poll(200, TimeUnit.MILLISECONDS))
    }

    @Test
    fun `a client still showing exactly the rejected token refreshes`() = runBlocking {
        drainInitialHandshake()
        sendToken("stale")
        withTimeout(5_000L) { while (client.authToken != "stale") delay(5) }

        val retry = async(Dispatchers.IO) { tokenToRetryWith(client, "stale") }
        val refreshRequest = nextServerMessage() // ensureFreshToken's own auth_request
        assertEquals("auth_request", json.parseToJsonElement(refreshRequest).jsonObject["type"]?.jsonPrimitive?.content)
        sendToken("refreshed")
        assertEquals("refreshed", retry.await())
    }
}
