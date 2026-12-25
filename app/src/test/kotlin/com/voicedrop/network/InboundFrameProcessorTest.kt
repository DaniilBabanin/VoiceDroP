package com.voicedrop.network

import com.voicedrop.crypto.ContactMutexRegistry
import com.voicedrop.crypto.MessagePayload
import com.voicedrop.storage.MessageEntity
import com.voicedrop.storage.OutboxMaintenance
import com.voicedrop.storage.PendingOutboundFrameEntity.Companion.FRAME_KIND_DATA
import com.voicedrop.storage.PendingOutboundFrameEntity.Companion.FRAME_KIND_RECEIPT
import com.voicedrop.storage.TransportType
import com.voicedrop.testing.TestClock
import com.voicedrop.testing.TestPhone
import com.voicedrop.util.MessageIds
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.io.File
import java.util.UUID

/** Two paired phones exchanging real frames through the production receive path. */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [33])
class InboundFrameProcessorTest {
    private val clock = TestClock()
    private lateinit var alice: TestPhone
    private lateinit var bob: TestPhone

    @Before
    fun setUp() = runBlocking {
        ContactMutexRegistry.clear()
        val (lower, higher) = TestPhone.pair(clock)
        alice = lower
        bob = higher
    }

    @After
    fun tearDown() {
        alice.close()
        bob.close()
        ContactMutexRegistry.clear()
    }

    private fun frameUuid(frame: ByteArray): ByteArray =
        (FrameCodec.decode(frame) as FrameCodec.DecodeResult.Ok).frame.uuid

    @Test
    fun `a voice message is saved with its audio, acknowledged and announced`() = runBlocking {
        val frame = alice.send(TestPhone.voice("hello"))
        val messageId = MessageIds.inbound(frameUuid(frame))

        assertEquals(FrameOutcome.DONE, bob.receive(frame))

        val message = bob.messages().single()
        assertEquals(messageId, message.uuid)
        assertArrayEquals("hello".toByteArray(), File(message.encryptedFilePath!!).readBytes())
        assertEquals(listOf(messageId), bob.notifiedMessageIds)

        alice.receive(bob.takeOutbox(FRAME_KIND_RECEIPT).single())
        assertEquals(MessageEntity.DELIVERY_DELIVERED, alice.messages().single().delivery_state)
        assertEquals("the confirmed frame leaves the outbox", 0, alice.outboxRows(FRAME_KIND_DATA).size)
    }

    @Test
    fun `repeats of frames without a message row are not taken for tampering`() = runBlocking {
        val target = UUID.randomUUID()
        val frames = listOf(
            MessagePayload.encodeHello(), MessagePayload.encodePlayed(target), MessagePayload.encodeDelete(target)
        ).map { alice.send(it) }

        repeat(5) { for (frame in frames) assertEquals(FrameOutcome.DONE, bob.receive(frame)) }

        assertEquals(0, bob.contact().consecutive_aead_failures)
        assertEquals(3, bob.outboxRows(FRAME_KIND_RECEIPT).size)
    }

    @Test
    fun `a repeat of a voice message that was deleted here is not saved again`() = runBlocking {
        val frame = alice.send(TestPhone.voice())
        bob.receive(frame)
        bob.db.openHelper.writableDatabase.execSQL("DELETE FROM messages")
        bob.notifiedMessageIds.clear()

        assertEquals(FrameOutcome.DONE, bob.receive(frame))

        assertEquals(0, bob.messages().size)
        assertTrue(bob.notifiedMessageIds.isEmpty())
        assertEquals(0, bob.contact().consecutive_aead_failures)
    }

    @Test
    fun `a repeat after the receipt was lost is acknowledged again, up to the cap`() = runBlocking {
        val frame = alice.send(TestPhone.voice())
        bob.receive(frame)
        bob.takeOutbox(FRAME_KIND_RECEIPT)

        repeat(OutboxMaintenance.RECEIPT_RESEND_CAP - 1) {
            bob.receive(frame)
            assertEquals(1, bob.takeOutbox(FRAME_KIND_RECEIPT).size)
        }
        bob.receive(frame)
        alice.receive(bob.takeOutbox(FRAME_KIND_RECEIPT).single())
        assertEquals(MessageEntity.DELIVERY_DELIVERED, alice.messages().single().delivery_state)

        bob.receive(frame)
        assertEquals("capped", 0, bob.outboxRows(FRAME_KIND_RECEIPT).size)
        assertEquals(1, bob.messages().size)
    }

    @Test
    fun `a played mark settles delivery when the receipt was lost`() = runBlocking {
        val frame = alice.send(TestPhone.voice())
        bob.receive(frame)
        bob.takeOutbox(FRAME_KIND_RECEIPT)

        alice.receive(bob.send(MessagePayload.encodePlayed(UUID.fromString(bob.messages().single().uuid))))

        val sent = alice.messages().single()
        assertEquals(MessageEntity.STATE_PLAYED, sent.state)
        assertEquals(MessageEntity.DELIVERY_DELIVERED, sent.delivery_state)
        assertEquals(clock.now, sent.deliveredAt)
        assertEquals("no more resends", 0, alice.outboxRows(FRAME_KIND_DATA).size)
    }

    @Test
    fun `a retraction removes the sender's own message and audio, nothing else`() = runBlocking {
        val frame = alice.send(TestPhone.voice())
        bob.receive(frame)
        val received = bob.messages().single()
        val ownFrame = bob.send(TestPhone.voice("mine"))

        alice.send(MessagePayload.encodeDelete(UUID.fromString(MessageIds.inbound(frameUuid(ownFrame)))))
            .let { bob.receive(it) }
        assertEquals("a peer cannot retract our message", 2, bob.messages().size)

        bob.receive(alice.send(MessagePayload.encodeDelete(UUID.fromString(received.uuid))))
        assertEquals(MessageEntity.DIRECTION_OUTBOUND, bob.messages().single().direction)
        assertTrue(!File(received.encryptedFilePath!!).exists())
    }

    /**
     * NotificationActionReceiver.ACTION_DELETE only exists on a notification for an
     * incoming message, and sends a DELETE keyed by the RECIPIENT's own inbound-row id
     * to the ORIGINAL SENDER. [InboundFrameProcessor] only ever retracts an INBOUND row
     * (a message the requester themselves sent — see the test above), so on the
     * sender's phone the target is an OUTBOUND row and this never matches: the
     * notification's delete is "delete for me" only, confirmed here rather than
     * assumed. Keep this test — it documents the guard the UI label depends on.
     */
    @Test
    fun `a recipient's local delete cannot touch the sender's own copy or file`() = runBlocking {
        // Bob (higher fingerprint) can't send first; warm the channel the other way.
        bob.receive(alice.send(TestPhone.voice("warmup")))
        val frame = bob.send(TestPhone.voice())
        alice.receive(frame)
        val aliceInbound = alice.messages().single { it.direction == MessageEntity.DIRECTION_INBOUND }
        val bobOutboundBefore = bob.messages().single { it.direction == MessageEntity.DIRECTION_OUTBOUND }

        bob.receive(alice.send(MessagePayload.encodeDelete(UUID.fromString(aliceInbound.uuid))))

        assertEquals("Bob's own sent row survives", 2, bob.messages().size)
        val bobOutboundAfter = bob.messages().single { it.direction == MessageEntity.DIRECTION_OUTBOUND }
        assertEquals(bobOutboundBefore.uuid, bobOutboundAfter.uuid)
        assertTrue(File(bobOutboundAfter.encryptedFilePath!!).exists())
    }

    @Test
    fun `storage that fails keeps the frame and a later try saves it`() = runBlocking {
        val frame = alice.send(TestPhone.voice())
        bob.messagesDir.deleteRecursively()
        bob.messagesDir.writeText("in the way")

        assertEquals(FrameOutcome.RETRY, bob.receive(frame))
        assertEquals("nothing half saved", 0, bob.messages().size)
        assertNull(bob.db.receivedFrameDao().find(bob.peerId, frameUuid(frame)))

        bob.messagesDir.delete()
        assertEquals(FrameOutcome.DONE, bob.receive(frame))
        assertEquals(1, bob.messages().size)
    }

    @Test
    fun `a frame id already used by another contact cannot replace that message`() = runBlocking {
        val frame = alice.send(TestPhone.voice("forged"))
        val messageId = MessageIds.inbound(frameUuid(frame))
        val audio = File(bob.messagesDir, "$messageId.opus").apply { writeText("original") }
        val other = bob.contact().copy(id = "other")
        bob.db.contactDao().upsert(other)
        bob.db.messageDao().insert(
            MessageEntity(
                uuid = messageId, contactId = other.id, direction = MessageEntity.DIRECTION_INBOUND,
                state = MessageEntity.STATE_DELIVERED, transport = TransportType.RELAY,
                encryptedFilePath = audio.absolutePath, durationMs = 1, deleteAfterMs = 0L, scheduledDeleteAt = 0L,
                transcription = null, createdAt = 1L, sentAt = 0L, deliveredAt = 1L
            )
        )

        assertEquals("not offered forever", FrameOutcome.DONE, bob.receive(frame))

        assertEquals("original", audio.readText())
        assertEquals("other", bob.db.messageDao().getByUuid(messageId)!!.contactId)
        assertTrue(bob.notifiedMessageIds.isEmpty())
    }

    @Test
    fun `only the last try of an unreadable frame counts as a failure`() = runBlocking {
        val frame = alice.send(TestPhone.voice())
        frame[frame.lastIndex] = (frame.last().toInt() xor 1).toByte()

        assertEquals(FrameOutcome.UNREADABLE, bob.receive(frame, lastTry = false))
        assertEquals(0, bob.contact().consecutive_aead_failures)
        assertEquals(FrameOutcome.UNREADABLE, bob.receive(frame, lastTry = true))
        assertEquals(1, bob.contact().consecutive_aead_failures)
    }

    @Test
    fun `frames that can never be used are finished`() = runBlocking {
        assertEquals("malformed", FrameOutcome.DONE, bob.receive(ByteArray(10)))
        assertEquals("sent by us, so not addressed to us", FrameOutcome.DONE, alice.receive(alice.send(TestPhone.voice())))
        val stranger = TestPhone(clock)
        stranger.use {
            it.pairWith(bob)
            // Whatever role the stranger got, its reset frame needs no earlier message.
            it.resetReceive.manualResetInitiate(it.peerId)
            assertEquals("unknown sender", FrameOutcome.DONE, bob.receive(it.takeOutbox(1).single()))
        }
        assertEquals(0, bob.messages().size)
    }

    @Test
    fun `a flood is offered again instead of lost`() = runBlocking {
        val frame = alice.send(TestPhone.voice())
        repeat(200) { bob.receive(frame.copyOf().also { copy -> copy[copy.lastIndex] = 0 }, lastTry = false) }
        assertEquals(FrameOutcome.RETRY, bob.receive(frame))
        clock.now += 1_000
        assertEquals(FrameOutcome.DONE, bob.receive(frame))
    }
}
