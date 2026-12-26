package com.voicedrop.crypto

import com.voicedrop.network.Handover
import com.voicedrop.storage.MessageEntity
import com.voicedrop.storage.PendingOutboundFrameEntity.Companion.FRAME_KIND_RECEIPT
import com.voicedrop.storage.PendingOutboundFrameEntity.Companion.FRAME_KIND_RESET
import com.voicedrop.storage.PrekeyEpochEntity
import com.voicedrop.testing.TestClock
import com.voicedrop.testing.TestPhone
import com.voicedrop.testing.TestPhone.Companion.sync
import com.voicedrop.testing.TestPhone.Companion.voice
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.util.UUID

/**
 * Session resets between two phones, each of them as the one that starts it: the side
 * with the lower fingerprint and the side with the higher one play different roles.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [33])
class SessionResetTwoPhonesTest {
    private val clock = TestClock()
    private val phones = mutableListOf<TestPhone>()

    @After
    fun tearDown() {
        phones.forEach { it.close() }
        ContactMutexRegistry.clear()
    }

    private fun forEachInitiator(scenario: suspend (initiator: TestPhone, responder: TestPhone) -> Unit) = runBlocking {
        val initiatorWasLower = mutableListOf<Boolean>()
        for (lowerSideStarts in listOf(true, false)) {
            ContactMutexRegistry.clear()
            val (lower, higher) = TestPhone.pair(clock).also { phones += it.toList() }
            // The pairing greeting, so that both can send before the reset.
            lower.send(MessagePayload.encodeHello())
            sync(lower, higher)
            try {
                val (initiator, responder) = if (lowerSideStarts) lower to higher else higher to lower
                scenario(initiator, responder)
                initiatorWasLower += initiator.fingerprint < responder.fingerprint
            } catch (e: Throwable) {
                throw AssertionError("initiator is the ${if (lowerSideStarts) "lower" else "higher"} side: $e", e)
            }
        }
        assertEquals("ran with each side as the initiator", listOf(true, false), initiatorWasLower)
    }

    private suspend fun TestPhone.startReset() = resetReceive.manualResetInitiate(peerId)

    /** Both users send one message without waiting for the other, and both arrive exactly once. */
    private suspend fun assertBothCanSend(one: TestPhone, other: TestPhone) {
        val expected = one.inboundTexts() + "from other" to other.inboundTexts() + "from one"
        one.send(voice("from one"))
        other.send(voice("from other"))
        sync(one, other)
        assertEquals(expected, one.inboundTexts() to other.inboundTexts())
        for (phone in listOf(one, other)) {
            assertTrue(phone.messages().filter { it.direction == MessageEntity.DIRECTION_OUTBOUND }
                .all { it.delivery_state == MessageEntity.DELIVERY_DELIVERED })
            assertEquals("no failures counted", 0, phone.contact().consecutive_aead_failures)
            assertEquals("nothing left to send", 0, phone.outboxRows().size)
        }
    }

    @Test
    fun `after a reset both sides can send at once`() = forEachInitiator { initiator, responder ->
        initiator.startReset()
        sync(initiator, responder)
        assertBothCanSend(initiator, responder)
    }

    @Test
    fun `a second reset works like the first`() = forEachInitiator { initiator, responder ->
        initiator.startReset()
        sync(initiator, responder)
        responder.startReset()
        sync(initiator, responder)
        assertEquals(2, initiator.contact().reset_epoch)
        assertBothCanSend(initiator, responder)
    }

    @Test
    fun `a lost reply is sent again, also after an hour`() = forEachInitiator { initiator, responder ->
        initiator.startReset()
        initiator.flush { responder.receive(it); true }
        responder.flush { true } // handed over, but never arrives
        clock.now += 60 * 60 * 1000
        sync(initiator, responder)
        clock.now += 24 * 60 * 60 * 1000
        sync(initiator, responder)
        assertBothCanSend(initiator, responder)
    }

    @Test
    fun `a lost request is sent again`() = forEachInitiator { initiator, responder ->
        initiator.startReset()
        initiator.flush { true }
        clock.now += 24 * 60 * 60 * 1000
        sync(initiator, responder)
        assertBothCanSend(initiator, responder)
    }

    @Test
    fun `a peer that is offline for days still completes the reset`() = forEachInitiator { initiator, responder ->
        initiator.startReset()
        repeat(40) {
            initiator.flush { false }
            clock.now += 2 * 60 * 60 * 1000
        }
        sync(initiator, responder)
        assertBothCanSend(initiator, responder)
    }

    @Test
    fun `the side that lost its reply can start a reset itself`() = forEachInitiator { initiator, responder ->
        initiator.startReset()
        initiator.flush { responder.receive(it); true }
        responder.flush { true }
        clock.now += 60 * 60 * 1000
        responder.startReset()
        clock.now += 24 * 60 * 60 * 1000
        repeat(3) { sync(initiator, responder) }
        assertBothCanSend(initiator, responder)
    }

    /** The initiator never got the reply, so it can only ask with the prekey from before both resets. */
    @Test
    fun `the accepting side can still open an old prekey's request after asking itself`() =
        forEachInitiator { initiator, responder ->
            initiator.startReset()
            initiator.flush { responder.receive(it); true }
            responder.flush { true }
            responder.startReset()
            // The initiator's session is damaged twice, so it gets ahead of the responder.
            repeat(2) { initiator.resetReceive.manualResetInitiate(initiator.peerId, forceNewEpoch = true) }
            sync(initiator, responder)
            assertEquals(3 to 3, initiator.contact().reset_epoch to responder.contact().reset_epoch)
            assertBothCanSend(initiator, responder)
        }

    /** Its reply still waits for confirmation, so it has a previous prekey already when it asks. */
    @Test
    fun `one previous prekey is left when the accepting side asks for the next reset`() =
        forEachInitiator { initiator, responder ->
            initiator.startReset()
            initiator.flush { responder.receive(it); true }
            responder.startReset()
            sync(initiator, responder)
            for (phone in listOf(initiator, responder)) {
                val prekeys = phone.db.prekeyEpochDao().all(phone.peerId).associate { it.epoch to it.status }
                assertEquals(
                    mapOf(1 to PrekeyEpochEntity.STATUS_PREVIOUS, 2 to PrekeyEpochEntity.STATUS_ACTIVE), prekeys
                )
            }
            assertBothCanSend(initiator, responder)
        }

    @Test
    fun `asking again while waiting does not start another epoch`() = forEachInitiator { initiator, responder ->
        initiator.startReset()
        initiator.flush { responder.receive(it); true }
        initiator.startReset()
        initiator.startReset()
        assertEquals(1, initiator.contact().reset_epoch)
        sync(initiator, responder)
        assertBothCanSend(initiator, responder)
    }

    @Test
    fun `both sides asking at once end up in one session`() = forEachInitiator { first, second ->
        first.startReset()
        second.startReset()
        sync(first, second)
        assertEquals(1, first.contact().reset_epoch)
        assertBothCanSend(first, second)
    }

    @Test
    fun `messages queued before a reset arrive once`() = forEachInitiator { initiator, responder ->
        initiator.send(voice("queued by initiator"))
        responder.send(voice("queued by responder"))
        initiator.startReset()
        sync(initiator, responder)
        assertEquals(listOf("queued by initiator"), responder.inboundTexts())
        assertEquals(listOf("queued by responder"), initiator.inboundTexts())
        assertBothCanSend(initiator, responder)
    }

    /** The relay still has the old copy, which nobody can read any more. */
    @Test
    fun `an uploaded message goes out again right after the reset, with its own time`() =
        forEachInitiator { initiator, responder ->
            for (phone in listOf(initiator, responder)) {
                phone.send(voice("uploaded"))
                phone.outbox { Handover.RELAY }.sendDue(phone.peerId, TestPhone.RETRY_DELAY_MS)
            }
            val sentAt = clock.now
            clock.now += 60_000
            initiator.startReset()
            sync(initiator, responder)
            for (phone in listOf(initiator, responder)) {
                assertEquals(listOf("uploaded"), phone.inboundTexts())
                val received = phone.messages().single { it.direction == MessageEntity.DIRECTION_INBOUND }
                assertEquals(sentAt, received.createdAt)
            }
        }

    @Test
    fun `a message that arrived before the reset, but whose receipt was lost, is not shown twice`() =
        forEachInitiator { initiator, responder ->
            for ((sender, receiver) in listOf(initiator to responder, responder to initiator)) {
                sender.send(voice("once"))
                sender.flush { receiver.receive(it); true }
                receiver.takeOutbox(FRAME_KIND_RECEIPT)
            }
            initiator.startReset()
            sync(initiator, responder)
            clock.now += 24 * 60 * 60 * 1000
            sync(initiator, responder)
            assertEquals(listOf("once"), responder.inboundTexts())
            assertEquals(listOf("once"), initiator.inboundTexts())
            assertBothCanSend(initiator, responder)
        }

    @Test
    fun `queued played and delete signals survive a reset`() = forEachInitiator { initiator, responder ->
        responder.send(voice("to be played"))
        responder.send(voice("to be retracted"))
        sync(initiator, responder)
        val (played, retracted) = initiator.messages().sortedBy { java.io.File(it.encryptedFilePath!!).readText() }

        initiator.send(MessagePayload.encodePlayed(UUID.fromString(played.uuid)))
        val retractedId = com.voicedrop.util.MessageIds.toFrameUuid(retracted.uuid)!!
        responder.send(MessagePayload.encodeDelete(UUID.fromString(com.voicedrop.util.MessageIds.inbound(retractedId))))
        initiator.startReset()
        sync(initiator, responder)

        assertEquals(listOf("to be played"), initiator.inboundTexts())
        assertEquals(1, responder.messages().count { it.state == MessageEntity.STATE_PLAYED })
        assertBothCanSend(initiator, responder)
    }

    @Test
    fun `greetings stop after one from each side`() = forEachInitiator { initiator, responder ->
        initiator.startReset()
        var framesOnTheWire = 0
        repeat(6) {
            initiator.flush { framesOnTheWire++; responder.receive(it); true }
            responder.flush { framesOnTheWire++; initiator.receive(it); true }
        }
        // Request, reply, a HELLO from each side, and a receipt for each HELLO.
        assertEquals(6, framesOnTheWire)
        assertEquals(0, initiator.outboxRows().size + responder.outboxRows().size)
    }

    @Test
    fun `a receipt does not prove that the reply arrived, a message does`() = forEachInitiator { initiator, responder ->
        initiator.startReset()
        initiator.flush { responder.receive(it); true }
        val reply = responder.outboxRows(FRAME_KIND_RESET).single()
        fun previousPrekeyExpiry() = responder.db.prekeyEpochDao()
            .byStatusBlocking(responder.peerId, PrekeyEpochEntity.STATUS_PREVIOUS)!!.expires_at

        responder.flush { initiator.receive(it); true }
        // The initiator's receipt for a greeting, if the responder could send one.
        for (receipt in initiator.takeOutbox(FRAME_KIND_RECEIPT)) responder.receive(receipt)
        assertEquals(reply, responder.outboxRows(FRAME_KIND_RESET).single())
        assertNull("the peer may still ask with the old prekey", previousPrekeyExpiry())

        initiator.send(voice("after the reset"))
        sync(initiator, responder)
        assertEquals(0, responder.outboxRows(FRAME_KIND_RESET).size)
        assertEquals(clock.now + ResetReceive.PREVIOUS_TTL_MS, previousPrekeyExpiry())
    }

    /** A damaged session must not wait for a reply that belongs to it. */
    @Test
    fun `a new epoch also completes when the first reply was lost`() = forEachInitiator { initiator, responder ->
        initiator.startReset()
        initiator.flush { responder.receive(it); true }
        responder.flush { true }
        clock.now += 60 * 60 * 1000
        initiator.resetReceive.manualResetInitiate(initiator.peerId, forceNewEpoch = true)
        sync(initiator, responder)
        assertEquals(2 to 2, initiator.contact().reset_epoch to responder.contact().reset_epoch)
        assertBothCanSend(initiator, responder)
    }

    @Test
    fun `a message survives pairing again and is shown once`() = forEachInitiator { one, other ->
        one.send(voice("arrived, but not confirmed"))
        one.flush { other.receive(it); true }
        other.takeOutbox(FRAME_KIND_RECEIPT)
        one.send(voice("never arrived"))
        one.startReset()

        for (phone in listOf(one, other)) RePairWipe(phone.db).wipe(phone.peerId)
        val waiting = one.flush { error("there is no session to send in") }
        assertNull(waiting.reached)

        one.pairWith(other)
        other.pairWith(one)
        listOf(one, other).single { it.fingerprint < it.peerId }.send(MessagePayload.encodeHello())
        clock.now += 60_000
        sync(one, other)

        assertEquals(listOf("arrived, but not confirmed", "never arrived"), other.inboundTexts())
        assertBothCanSend(one, other)
    }

    @Test
    fun `a repeated old request changes nothing`() = forEachInitiator { initiator, responder ->
        initiator.startReset()
        val request = initiator.wireBytes(initiator.outboxRows(FRAME_KIND_RESET).single())
        sync(initiator, responder)
        repeat(3) { responder.receive(request) }
        sync(initiator, responder)
        assertEquals(1, responder.contact().reset_epoch)
        assertBothCanSend(initiator, responder)
    }

    /** The relay or a retry can deliver a request long after the reset it asked for is done. */
    @Test
    fun `a request repeated after the reset was confirmed is not answered`() = forEachInitiator { initiator, responder ->
        initiator.startReset()
        val request = initiator.wireBytes(initiator.outboxRows(FRAME_KIND_RESET).single())
        sync(initiator, responder)
        assertEquals("the reset is done", 0, initiator.outboxRows().size + responder.outboxRows().size)

        clock.now += 60_000
        responder.receive(request)

        assertEquals(0, responder.outboxRows().size)
        assertBothCanSend(initiator, responder)
    }

    @Test
    fun `a reply that is gone before it was confirmed is made again`() = forEachInitiator { initiator, responder ->
        initiator.startReset()
        initiator.flush { responder.receive(it); true }
        assertEquals("lost on the way", 1, responder.takeOutbox(FRAME_KIND_RESET).size)

        clock.now += 24 * 60 * 60 * 1000
        sync(initiator, responder)

        assertBothCanSend(initiator, responder)
    }
}
