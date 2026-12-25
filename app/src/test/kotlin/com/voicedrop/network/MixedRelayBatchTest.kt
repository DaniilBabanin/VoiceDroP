package com.voicedrop.network

import android.util.Base64
import com.voicedrop.crypto.ContactMutexRegistry
import com.voicedrop.testing.TestClock
import com.voicedrop.testing.TestPhone
import com.voicedrop.testing.TestPhone.Companion.voice
import com.voicedrop.util.MessageIds
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import okhttp3.OkHttpClient
import okhttp3.mockwebserver.Dispatcher
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import okhttp3.mockwebserver.RecordedRequest
import okhttp3.mockwebserver.SocketPolicy
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.io.File
import java.util.Collections
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit

/** The relay's HTTP interface, storing frames in memory. */
private class HttpRelay : Dispatcher() {
    val stored: MutableMap<String, ByteArray> = Collections.synchronizedMap(sortedMapOf())
    /** What each acknowledgement removed. A repeated one removes nothing, and is not listed. */
    val removals = LinkedBlockingQueue<Set<String>>()
    @Volatile var validToken = "token"
    @Volatile var loseNextAckResponse = false

    override fun dispatch(request: RecordedRequest): MockResponse {
        if (request.getHeader("Authorization") != "Bearer $validToken") return MockResponse().setResponseCode(401)
        if (request.path!!.startsWith("/pull/")) return MockResponse().setBody(page())
        val ids = Regex("[0-9a-f]{64}").findAll(request.body.readUtf8()).map { it.value }
        val removed = ids.filter { stored.remove(it) != null }.toSet()
        if (removed.isNotEmpty()) removals += removed
        val response = MockResponse()
        if (loseNextAckResponse) {
            loseNextAckResponse = false
            response.socketPolicy = SocketPolicy.DISCONNECT_AFTER_REQUEST
        }
        return response
    }

    private fun page(): String = synchronized(stored) {
        val frames = stored.values.joinToString(",") { "\"${Base64.encodeToString(it, Base64.NO_WRAP)}\"" }
        """{"frames":[$frames],"ids":[${stored.keys.joinToString(",") { "\"$it\"" }}]}"""
    }
}

/** One pull that brings every kind of frame, through the real HTTP client, mailbox and receive path. */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [33])
class MixedRelayBatchTest {
    private val clock = TestClock()
    private val relay = HttpRelay()
    private val server = MockWebServer().apply { dispatcher = relay }
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
    private lateinit var alice: TestPhone
    private lateinit var bob: TestPhone
    @Volatile private var elapsed = 0L

    private val unwritable = "1".repeat(64)
    private val saved = "2".repeat(64)
    private val duplicate = "3".repeat(64)
    private val rateLimited = "4".repeat(64)

    @Before
    fun setUp() = runBlocking {
        ContactMutexRegistry.clear()
        val (lower, higher) = TestPhone.pair(clock)
        alice = lower
        bob = higher
        server.start()
    }

    @After
    fun tearDown() {
        scope.cancel()
        server.shutdown()
        alice.close()
        bob.close()
        ContactMutexRegistry.clear()
    }

    private suspend fun textsBobHas(): List<String> =
        bob.messages().sortedBy { it.createdAt }.map { File(it.encryptedFilePath!!).readText() }

    private suspend fun sendVoice(text: String): ByteArray {
        clock.now += 1
        return alice.send(voice(text))
    }

    private fun audioFile(frame: ByteArray): File {
        val uuid = (FrameCodec.decode(frame) as FrameCodec.DecodeResult.Ok).frame.uuid
        return File(bob.messagesDir, "${MessageIds.inbound(uuid)}.opus")
    }

    /** Stores the batch and leaves the rate limiter with room for exactly three frames. */
    private suspend fun prepareBatch(): File {
        val seen = sendVoice("seen before")
        bob.receive(seen)
        val blockedFrame = sendVoice("no room at first")
        val savedFrame = sendVoice("saved")
        relay.stored[unwritable] = blockedFrame
        relay.stored[saved] = savedFrame
        relay.stored[duplicate] = seen
        relay.stored[rateLimited] = sendVoice("too many at first")
        val flood = savedFrame.copyOf().also { it[it.lastIndex] = (it.last().toInt() xor 1).toByte() }
        repeat(IngestRateLimiter.INGEST_RATE_BURST - 1 - 3) { bob.receive(flood, lastTry = false) }
        // A directory in the place of the audio file makes writing this one message fail.
        return audioFile(blockedFrame).apply { mkdirs() }
    }

    private fun startMailbox(tokens: TokenSource): RelayMailbox {
        val client = RelayClient(OkHttpClient(), "ws://${server.hostName}:${server.port}/signal", bob.fingerprint)
        val mailbox = RelayMailbox(
            pull = { client.pull(alice.fingerprint, it, tokens) },
            acknowledge = { client.acknowledge(alice.fingerprint, it, tokens) },
            process = bob::receive,
            elapsedRealtime = { elapsed },
            eventLog = {}
        )
        scope.launch { mailbox.run() }
        return mailbox
    }

    private fun nextRemoval(): Set<String> {
        val ids = relay.removals.poll(10, TimeUnit.SECONDS)
        assertNotNull("no acknowledgement within 10 s", ids)
        return ids!!
    }

    private suspend fun assertOnlyRetryableFramesStayThenArrive(mailbox: RelayMailbox, blockedAudio: File) {
        assertEquals(setOf(saved, duplicate), nextRemoval())
        assertEquals(setOf(unwritable, rateLimited), relay.stored.keys.toSet())
        assertEquals(listOf("seen before", "saved"), textsBobHas())

        blockedAudio.delete()
        clock.now += 1_000
        elapsed += 60_000
        mailbox.wake()

        assertEquals(setOf(unwritable, rateLimited), nextRemoval())
        assertEquals(listOf("seen before", "no room at first", "saved", "too many at first"), textsBobHas())
        assertEquals(0, relay.stored.size)
        assertEquals(0, bob.contact().consecutive_aead_failures)
    }

    private val steadyToken = object : TokenSource {
        override suspend fun token() = "token"
        override suspend fun tokenAfterRejection(rejected: String): String? = null
    }

    @Test
    fun `only frames that can still succeed stay on the relay`() = runBlocking {
        val blockedAudio = prepareBatch()
        val mailbox = startMailbox(steadyToken)
        mailbox.wake()
        assertOnlyRetryableFramesStayThenArrive(mailbox, blockedAudio)
    }

    @Test
    fun `a lost answer to the acknowledgement changes nothing`() = runBlocking {
        val blockedAudio = prepareBatch()
        relay.loseNextAckResponse = true
        val mailbox = startMailbox(steadyToken)
        mailbox.wake()
        assertOnlyRetryableFramesStayThenArrive(mailbox, blockedAudio)
    }

    @Test
    fun `a token that expires before the acknowledgement is renewed`() = runBlocking {
        val blockedAudio = prepareBatch()
        val tokens = object : TokenSource {
            var current = "token"
            override suspend fun token() = current.also { relay.validToken = if (pulled) "renewed" else "token"; pulled = true }
            override suspend fun tokenAfterRejection(rejected: String): String {
                current = "renewed"
                return current
            }
            private var pulled = false
        }
        val mailbox = startMailbox(tokens)
        mailbox.wake()
        assertOnlyRetryableFramesStayThenArrive(mailbox, blockedAudio)
    }
}
