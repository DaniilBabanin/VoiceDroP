package com.voicedrop.network

import com.voicedrop.crypto.ContactMutexRegistry
import com.voicedrop.crypto.MessagePayload
import com.voicedrop.storage.MessageEntity
import com.voicedrop.storage.PendingOutboundFrameEntity.Companion.FRAME_KIND_DATA
import com.voicedrop.testing.TestClock
import com.voicedrop.testing.TestPhone
import com.voicedrop.testing.TestPhone.Companion.voice
import com.voicedrop.util.bytesToHex
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.Job
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.test.StandardTestDispatcher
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

/**
 * The outbox over time, with the production scheduler, outbox and crypto. Time is virtual:
 * the scheduler's timers and the clock of the phones run together.
 */
@OptIn(ExperimentalCoroutinesApi::class)
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [33])
class OutboxSchedulerTest {
    private val phones = mutableListOf<TestPhone>()

    @After
    fun tearDown() {
        phones.forEach { it.close() }
        ContactMutexRegistry.clear()
    }

    private class VirtualClock(private val scope: TestScope) : TestClock() {
        private val start = 1_800_000_000_000L
        override var now: Long
            get() = start + scope.currentTime
            set(_) = error("use advanceTimeBy")
    }

    /** The lower fingerprint first. Both can send. */
    private fun TestScope.pairedPhones(): Pair<TestPhone, TestPhone> = runBlocking {
        TestPhone.pair(VirtualClock(this@pairedPhones)).also { (lower, higher) ->
            phones += listOf(lower, higher)
            lower.send(MessagePayload.encodeHello())
            TestPhone.sync(lower, higher)
        }
    }

    private fun TestScope.startScheduler(
        phone: TestPhone,
        scope: CoroutineScope = backgroundScope,
        link: suspend (ByteArray) -> Handover
    ): OutboxScheduler {
        val outbox = phone.outbox(StandardTestDispatcher(testScheduler), link)
        val scheduler = OutboxScheduler(outbox, scope, clock = VirtualClock(this)::now, eventLog = { error(it) })
        phone.onQueued = { scheduler.wake(phone.peerId) }
        return scheduler
    }

    private fun TestPhone.deliver(frame: ByteArray) = runBlocking { receive(frame) }.let { Handover.DIRECT }

    private fun TestPhone.sendNow(text: String) = runBlocking { send(voice(text)) }

    private fun TestPhone.unconfirmed() = runBlocking { outboxRows(FRAME_KIND_DATA) }.size

    private fun TestPhone.sentStates() = runBlocking { messages() }
        .filter { it.direction == MessageEntity.DIRECTION_OUTBOUND }.map { it.delivery_state }

    @Test
    fun `two connected phones exchange a message and its receipt without any other event`() = runTest {
        val (one, other) = pairedPhones()
        startScheduler(one) { other.deliver(it) }
        startScheduler(other) { one.deliver(it) }

        one.sendNow("hi")
        runCurrent()

        assertEquals(listOf("hi"), runBlocking { other.inboundTexts() })
        assertEquals(listOf(MessageEntity.DELIVERY_DELIVERED), one.sentStates())
        assertEquals("within the same moment", 0L, currentTime)
    }

    @Test
    fun `two connected phones finish a reset by themselves`() = runTest {
        val (one, other) = pairedPhones()
        val scheduler = startScheduler(one) { other.deliver(it) }
        startScheduler(other) { one.deliver(it) }

        one.sendNow("before the reset")
        runBlocking { one.resetReceive.manualResetInitiate(one.peerId) }
        scheduler.wakeAll() // what the reset dialog asks the service to do
        runCurrent()

        assertEquals(listOf("before the reset"), runBlocking { other.inboundTexts() })
        assertEquals(0, runBlocking { one.outboxRows() + other.outboxRows() }.size)
        assertEquals("within the same moment", 0L, currentTime)
    }

    /** Decision 2, finding B: 30 tries used to be over in less than an hour. */
    @Test
    fun `a message survives a day offline and arrives when the peer is back`() = runTest {
        val (one, other) = pairedPhones()
        var online = false
        var tries = 0
        startScheduler(one) { tries++; if (online) other.deliver(it) else Handover.NONE }
        startScheduler(other) { one.deliver(it) }

        one.sendNow("patience")
        advanceTimeBy(DAY)
        assertTrue("$tries tries", tries in 31..200)
        assertEquals(listOf(MessageEntity.DELIVERY_PENDING), one.sentStates())

        online = true
        advanceTimeBy(15 * MINUTE)
        assertEquals(listOf("patience"), runBlocking { other.inboundTexts() })
        assertEquals(listOf(MessageEntity.DELIVERY_DELIVERED), one.sentStates())
    }

    @Test
    fun `a message fails after 30 days, and then nothing is tried any more`() = runTest {
        val (one, _) = pairedPhones()
        var tries = 0
        startScheduler(one) { tries++; Handover.RELAY }

        one.sendNow("lost")
        advanceTimeBy(30 * DAY)
        assertEquals(listOf(MessageEntity.DELIVERY_PENDING), one.sentStates())
        advanceTimeBy(1)
        runCurrent()
        assertEquals(listOf(MessageEntity.DELIVERY_GAVE_UP), one.sentStates())

        val triesBefore = tries
        advanceTimeBy(10 * DAY)
        assertEquals(triesBefore, tries)
    }

    /** Every try for the first contact takes 15 seconds, as looking for a direct path does. */
    @Test
    fun `a contact that cannot be reached does not touch the others`() = runTest {
        // The lowest fingerprint can send to both without a greeting.
        val (sender, offline, online) = List(3) { TestPhone(VirtualClock(this)) }.sortedBy { it.fingerprint }
        phones += listOf(sender, offline, online)
        runBlocking { sender.pairWith(offline); online.pairWith(sender) }
        repeat(5) { sender.sendNow("unreachable $it") }

        var offlineTries = 0
        val onlineTriedAt = mutableListOf<Long>()
        val scheduler = startScheduler(sender) { frame ->
            val recipient = (FrameCodec.decode(frame) as FrameCodec.DecodeResult.Ok).frame.recipFp
            if (bytesToHex(recipient) == online.fingerprint) {
                onlineTriedAt += currentTime
                Handover.RELAY
            } else {
                offlineTries++
                delay(15_000)
                Handover.NONE
            }
        }
        scheduler.wakeAll()
        advanceTimeBy(1_000)
        assertEquals("the first try for the offline contact is on its way", 1, offlineTries)

        runBlocking { sender.pairWith(online) }
        sender.sendNow("hi")
        advanceTimeBy(5 * HOUR)

        assertTrue("$offlineTries tries", offlineTries > 10)
        assertEquals("sent at once and only once", listOf(1_000L), onlineTriedAt)
        assertEquals(1, runBlocking { sender.outboxRows(FRAME_KIND_DATA) }.single().attempts)
    }

    @Test
    fun `network events are merged, and start the waits over`() = runTest {
        val (one, _) = pairedPhones()
        val triedAt = mutableListOf<Long>()
        val scheduler = startScheduler(one) { triedAt += currentTime; Handover.NONE }
        one.sendNow("hi")
        advanceTimeBy(HOUR)
        assertEquals("5, 10, 20, 40, 60 s, 2, 5 and 15 min", listOf(0L, 5, 15, 35, 75, 135, 255, 555, 1455, 2355, 3255), triedAt.map { it / 1000 })

        triedAt.clear()
        repeat(20) { scheduler.networkAvailable(); scheduler.peerReachable(one.peerId) }
        runCurrent()
        assertTrue("tried ${triedAt.size} times", triedAt.size in 1..2)
        advanceTimeBy(5_001)
        assertEquals("again after 5 s", currentTime / 1000, triedAt.last() / 1000)
    }

    /** A frame from the contact or a new message to another one says nothing about the way to it. */
    @Test
    fun `waking up with nothing due does not start the waits over`() = runTest {
        val (one, _) = pairedPhones()
        val triedAt = mutableListOf<Long>()
        val scheduler = startScheduler(one) { triedAt += currentTime / 1000; Handover.NONE }
        one.sendNow("hi")
        advanceTimeBy(HOUR)
        triedAt.clear()
        scheduler.wake(one.peerId)
        advanceTimeBy(HOUR)
        assertEquals("every 15 minutes, as before", listOf(4155L, 5055L, 5955L, 6855L), triedAt)
    }

    @Test
    fun `a network event leaves what the relay already has`() = runTest {
        val (one, _) = pairedPhones()
        var uploads = 0
        val scheduler = startScheduler(one) { uploads++; Handover.RELAY }
        one.sendNow("hi")
        advanceTimeBy(HOUR)
        scheduler.networkAvailable()
        advanceTimeBy(HOUR)
        assertEquals(1, uploads)
        advanceTimeBy(4 * HOUR + 1)
        assertEquals("again after 6 hours", 2, uploads)
    }

    @Test
    fun `a new message does not wait for the retries of an older one`() = runTest {
        val (one, other) = pairedPhones()
        var online = false
        startScheduler(one) { if (online) other.deliver(it) else Handover.NONE }
        one.sendNow("first")
        advanceTimeBy(HOUR)
        online = true
        one.sendNow("second")
        runCurrent()
        assertEquals(listOf("second"), runBlocking { other.inboundTexts() })
    }

    @Test
    fun `a restarted app goes on where it stopped`() = runTest {
        val (one, other) = pairedPhones()
        val firstProcess = CoroutineScope(StandardTestDispatcher(testScheduler) + Job())
        startScheduler(one, firstProcess) { Handover.NONE }
        one.sendNow("hi")
        advanceTimeBy(HOUR)
        firstProcess.cancel()
        runCurrent()

        val secondProcess = startScheduler(one) { other.deliver(it) }
        advanceTimeBy(HOUR)
        assertEquals("nobody started it", 1, one.unconfirmed())
        secondProcess.networkAvailable()
        runCurrent()
        assertEquals(listOf("hi"), runBlocking { other.inboundTexts() })
    }

    @Test
    fun `an error in the outbox is reported and tried again`() = runTest {
        val (one, other) = pairedPhones()
        val errors = mutableListOf<String>()
        var awake = 0
        val scheduler = OutboxScheduler(
            one.outbox(StandardTestDispatcher(testScheduler)) { other.deliver(it) },
            backgroundScope,
            keepAwake = { pass -> awake++; pass(); awake-- },
            clock = VirtualClock(this)::now,
            eventLog = { errors += it }
        )
        one.sendNow("hi")
        one.db.openHelper.writableDatabase.execSQL("ALTER TABLE pending_outbound_frames RENAME TO hidden")
        scheduler.wake(one.peerId)
        runCurrent()
        assertEquals(1, errors.size)
        one.db.openHelper.writableDatabase.execSQL("ALTER TABLE hidden RENAME TO pending_outbound_frames")
        advanceTimeBy(5_001)
        assertEquals(listOf("hi"), runBlocking { other.inboundTexts() })
        assertEquals("the phone may sleep again", 0, awake)
    }

    private companion object {
        const val MINUTE = 60_000L
        const val HOUR = 60 * MINUTE
        const val DAY = 24 * HOUR
    }
}
