package com.voicedrop.network

import com.voicedrop.crypto.ContactMutexRegistry
import com.voicedrop.crypto.MessagePayload
import com.voicedrop.storage.PendingOutboundFrameEntity.Companion.FRAME_KIND_RESET
import com.voicedrop.testing.TestClock
import com.voicedrop.testing.TestPhone
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.advanceTimeBy
import kotlinx.coroutines.test.currentTime
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/** The relay as a map of stored frames, with the failures a phone meets. */
private class FakeRelay(private val pageSize: Int = 100) {
    val stored = sortedMapOf<String, ByteArray>()
    var pulls = 0
    var failedPulls = 0
    var failedAcks = 0

    fun store(frame: ByteArray, id: String = "%064x".format(stored.size + 1)): String {
        stored[id] = frame
        return id
    }

    fun pull(cursor: String?): RelayPage? {
        pulls++
        if (failedPulls > 0) return null.also { failedPulls-- }
        val rest = stored.entries.filter { cursor == null || it.key > cursor }
        val page = rest.take(pageSize).map { RelayItem(it.key, it.value) }
        return RelayPage(page, if (rest.size > pageSize) page.last().id else null)
    }

    fun acknowledge(ids: List<String>): Boolean {
        if (failedAcks > 0) return false.also { failedAcks-- }
        ids.forEach(stored::remove)
        return true
    }
}

@OptIn(ExperimentalCoroutinesApi::class)
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [33])
class RelayMailboxTest {
    private val phones = mutableListOf<TestPhone>()

    @After
    fun tearDown() {
        phones.forEach { it.close() }
        ContactMutexRegistry.clear()
    }

    private fun TestScope.start(
        relay: FakeRelay,
        process: suspend (ByteArray, Boolean) -> FrameOutcome
    ): RelayMailbox {
        val mailbox = RelayMailbox(relay::pull, relay::acknowledge, process, { currentTime }, {})
        backgroundScope.launch { mailbox.run() }
        runCurrent()
        return mailbox
    }

    /** A frame with only the header fields that the mailbox looks at. */
    private fun frame(kind: Byte, timestampMs: Long): ByteArray {
        val bytes = ByteArray(FrameCodec.AAD_LEN)
        bytes[FrameCodec.FRAME_LEN_BYTES] = kind
        java.nio.ByteBuffer.wrap(bytes).putLong(FrameCodec.AAD_LEN - FrameCodec.TIMESTAMP_BYTES, timestampMs)
        return bytes
    }

    @Test
    fun `one kept frame does not hold back the rest of its batch`() = runTest {
        val relay = FakeRelay()
        val kept = relay.store(frame(0, 1))
        relay.store(frame(0, 2))
        relay.store(ByteArray(3))
        var storageWorks = false
        val mailbox = start(relay) { bytes, _ ->
            if (FrameCodec.peekTimestampMs(bytes) == 1L && !storageWorks) FrameOutcome.RETRY else FrameOutcome.DONE
        }

        mailbox.wake()
        runCurrent()
        assertEquals(setOf(kept), relay.stored.keys)

        storageWorks = true
        advanceTimeBy(5_001)
        assertTrue("tried again without a new ping", relay.stored.isEmpty())
        val pulls = relay.pulls
        advanceTimeBy(3_600_000)
        assertEquals("an empty mailbox is left alone", pulls, relay.pulls)
    }

    @Test
    fun `a lost acknowledgement is repeated`() = runTest {
        val relay = FakeRelay().apply { store(frame(0, 1)); failedAcks = 1 }
        val mailbox = start(relay) { _, _ -> FrameOutcome.DONE }

        mailbox.wake()
        runCurrent()
        assertEquals(1, relay.stored.size)
        advanceTimeBy(5_001)
        assertTrue(relay.stored.isEmpty())
    }

    @Test
    fun `a failed pull is repeated with growing pauses`() = runTest {
        val relay = FakeRelay().apply { store(frame(0, 1)); failedPulls = 2 }
        val mailbox = start(relay) { _, _ -> FrameOutcome.DONE }

        mailbox.wake()
        advanceTimeBy(5_001)
        assertEquals(2, relay.pulls)
        advanceTimeBy(14_000)
        assertEquals(2, relay.pulls)
        advanceTimeBy(1_001)
        assertTrue(relay.stored.isEmpty())
    }

    @Test
    fun `an unreadable frame gets four tries and only the last one counts`() = runTest {
        val relay = FakeRelay().apply { store(frame(0, 1)) }
        val lastTryFlags = mutableListOf<Boolean>()
        val mailbox = start(relay) { _, lastTry -> lastTryFlags += lastTry; FrameOutcome.UNREADABLE }

        mailbox.wake()
        advanceTimeBy(80_001)

        assertEquals(listOf(false, false, false, true), lastTryFlags)
        assertTrue(relay.stored.isEmpty())
    }

    @Test
    fun `pings do not use up the tries of a kept frame`() = runTest {
        val relay = FakeRelay().apply { store(frame(0, 1)) }
        var tries = 0
        val mailbox = start(relay) { _, _ -> tries++; FrameOutcome.UNREADABLE }

        repeat(20) { mailbox.wake(); runCurrent() }
        assertEquals(1, tries)
    }

    @Test
    fun `all pages are collected, oldest frame first within a page`() = runTest {
        val relay = FakeRelay(pageSize = 2)
        listOf(40L, 30L, 20L, 10L, 50L).forEach { relay.store(frame(0, it)) }
        val order = mutableListOf<Long>()
        val mailbox = start(relay) { bytes, _ -> order += FrameCodec.peekTimestampMs(bytes); FrameOutcome.DONE }

        mailbox.wake()
        runCurrent()

        assertEquals(listOf(30L, 40L, 10L, 20L, 50L), order)
        assertTrue(relay.stored.isEmpty())
    }

    @Test
    fun `a message that overtook its reset is read right after the reset`() = runTest {
        val relay = FakeRelay(pageSize = 1).apply {
            store(frame(FrameCodec.FRAME_KIND_DATA, 2))
            store(frame(FrameCodec.FRAME_KIND_RESET, 1))
        }
        var newSession = false
        val mailbox = start(relay) { bytes, _ ->
            if (FrameCodec.peekKind(bytes) == FrameCodec.FRAME_KIND_RESET) newSession = true
            if (newSession) FrameOutcome.DONE else FrameOutcome.UNREADABLE
        }

        mailbox.wake()
        runCurrent()
        advanceTimeBy(1)
        assertTrue("without waiting for the timer", relay.stored.isEmpty())
    }

    @Test
    fun `an old frame of a finished session does not stay forever`() = runTest {
        val clock = TestClock()
        val (alice, bob) = runBlocking { TestPhone.pair(clock) }.also { phones += it.toList() }
        val relay = FakeRelay()
        runBlocking {
            relay.store(alice.send(MessagePayload.encodeHello()))
            alice.resetReceive.manualResetInitiate(alice.peerId)
            bob.receive(alice.takeOutbox(FRAME_KIND_RESET).single())
        }
        val mailbox = start(relay) { bytes, lastTry -> runBlocking { bob.receive(bytes, lastTry) } }

        mailbox.wake()
        advanceTimeBy(80_001)
        assertTrue(relay.stored.isEmpty())
    }

    @Test
    fun `between two phones, a message that overtook the reset reply is read`() = runTest {
        val clock = TestClock()
        val (alice, bob) = runBlocking { TestPhone.pair(clock) }.also { phones += it.toList() }
        val relay = FakeRelay(pageSize = 1)
        runBlocking {
            bob.resetReceive.manualResetInitiate(bob.peerId)
            alice.receive(bob.takeOutbox(FRAME_KIND_RESET).single())
            clock.now += 1_000
            // The higher ids come later, so the pages bring the message before the reply.
            relay.store(alice.send(TestPhone.voice()), id = "a".repeat(64))
            relay.store(alice.takeOutbox(FRAME_KIND_RESET).single(), id = "b".repeat(64))
        }
        val mailbox = start(relay) { bytes, lastTry -> runBlocking { bob.receive(bytes, lastTry) } }

        mailbox.wake()
        runCurrent()

        assertEquals(1, runBlocking { bob.messages() }.size)
        assertEquals(0, runBlocking { bob.contact() }.consecutive_aead_failures)
        assertTrue(relay.stored.isEmpty())
    }
}
