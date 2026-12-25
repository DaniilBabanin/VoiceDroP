package com.voicedrop.network

import kotlinx.coroutines.runBlocking
import okhttp3.OkHttpClient
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [33])
class RelayClientTest {
    private val own = "b".repeat(64)
    private val peer = "a".repeat(64)
    private lateinit var server: MockWebServer
    private lateinit var client: RelayClient

    /** Hands out "old" until it is refused, then "new". */
    private val tokens = object : TokenSource {
        var current: String? = "old"
        override suspend fun token() = current
        override suspend fun tokenAfterRejection(rejected: String): String? {
            assertEquals(current, rejected)
            current = "new"
            return current
        }
    }

    @Before
    fun setUp() {
        server = MockWebServer().apply { start() }
        client = RelayClient(OkHttpClient(), "ws://${server.hostName}:${server.port}/signal", own)
    }

    @After
    fun tearDown() = server.shutdown()

    private fun answer(code: Int, body: String = "") = server.enqueue(MockResponse().setResponseCode(code).setBody(body))

    @Test
    fun `an acknowledgement with an expired token is repeated with a new one`() = runBlocking {
        answer(401)
        answer(200)

        assertTrue(client.acknowledge(peer, listOf("id1", "id2"), tokens))

        assertEquals("Bearer old", server.takeRequest().getHeader("Authorization"))
        val repeated = server.takeRequest()
        assertEquals("Bearer new", repeated.getHeader("Authorization"))
        assertEquals("/ack/$peer$own/$own", repeated.path)
        assertEquals("""{"ids":["id1","id2"]}""", repeated.body.readUtf8())
    }

    @Test
    fun `a token that is refused twice fails the call`() = runBlocking {
        answer(401)
        answer(401)
        assertFalse(client.acknowledge(peer, listOf("id"), tokens))
        assertEquals(2, server.requestCount)
    }

    @Test
    fun `upload and pull also renew an expired token`() = runBlocking {
        answer(401)
        answer(200)
        assertEquals(Handover.RELAY, client.upload(peer, byteArrayOf(1, 2), tokens))
        assertEquals("/relay/$own/$peer", server.takeRequest().path)
        assertArrayEquals(byteArrayOf(1, 2), server.takeRequest().body.readByteArray())

        tokens.current = "old"
        answer(401)
        answer(200, """{"frames":[],"ids":[]}""")
        assertEquals(0, client.pull(peer, null, tokens)!!.items.size)
    }

    @Test
    fun `a frame that is too large is refused for good, other errors are not`() = runBlocking {
        answer(413)
        assertEquals(Handover.TOO_LARGE, client.upload(peer, ByteArray(1), tokens))
        answer(507)
        assertEquals("the mailbox is full, which passes", Handover.NONE, client.upload(peer, ByteArray(1), tokens))
        answer(413)
        assertNull("only uploads can be too large", client.pull(peer, null, tokens))
    }

    @Test
    fun `a page has frames, ids and a cursor, and a damaged frame does not spoil it`() = runBlocking {
        answer(200, """{"frames":["AQI=","***"],"ids":["i1","i2"],"next":"i2"}""")

        val page = client.pull(peer, "i0", tokens)!!

        assertEquals("/pull/$peer$own/$own?cursor=i0", server.takeRequest().path)
        assertEquals(listOf("i1", "i2"), page.items.map { it.id })
        assertArrayEquals(byteArrayOf(1, 2), page.items[0].frame)
        assertEquals(0, page.items[1].frame.size)
        assertEquals("i2", page.next)
    }

    @Test
    fun `failures are reported, not thrown`() = runBlocking {
        answer(200, "not a page")
        assertNull(client.pull(peer, null, tokens))
        answer(500)
        assertNull(client.pull(peer, null, tokens))
        tokens.current = null
        assertEquals("no token", Handover.NONE, client.upload(peer, ByteArray(1), tokens))
        tokens.current = "old"
        server.shutdown()
        assertEquals("no connection", Handover.NONE, client.upload(peer, ByteArray(1), tokens))
    }
}
