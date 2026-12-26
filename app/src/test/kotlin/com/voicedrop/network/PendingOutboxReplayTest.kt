package com.voicedrop.network

import android.content.Context
import androidx.room.Room
import androidx.test.core.app.ApplicationProvider
import com.voicedrop.crypto.ContactMutexRegistry
import com.voicedrop.crypto.MessagePayload
import com.voicedrop.crypto.RatchetSealer
import com.voicedrop.storage.AppDatabase
import com.voicedrop.storage.ContactEntity
import com.voicedrop.storage.MessageEntity
import com.voicedrop.storage.PendingOutboundFrameEntity
import com.voicedrop.storage.PendingOutboundFrameEntity.Companion.FRAME_KIND_DATA
import com.voicedrop.storage.PendingOutboundFrameEntity.Companion.FRAME_KIND_RECEIPT
import com.voicedrop.storage.PendingOutboundFrameEntity.Companion.FRAME_KIND_RESET
import com.voicedrop.storage.TransportType
import com.voicedrop.testing.FakeWrapMac
import com.voicedrop.testing.TestClock
import com.voicedrop.testing.TestPhone
import com.voicedrop.util.MessageIds
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/** What one pass over a contact's outbox does with each kind of row, for each outcome. */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [33])
class PendingOutboxReplayTest {

    private lateinit var db: AppDatabase
    private val wrapMac = FakeWrapMac()
    private val contactId = "a".repeat(64)
    private var now = 1_000L
    private val events = mutableListOf<String>()

    @Before
    fun setUp() = runBlocking {
        db = Room.inMemoryDatabaseBuilder(
            ApplicationProvider.getApplicationContext<Context>(), AppDatabase::class.java
        ).allowMainThreadQueries().build()
        db.contactDao().upsert(ContactEntity(contactId, "x", "dGVzdA==", addedAt = 0L))
    }

    @After
    fun tearDown() {
        db.close()
        ContactMutexRegistry.clear()
    }

    private suspend fun pass(transmit: suspend (ByteArray) -> Handover): PendingOutboxReplay.Pass =
        PendingOutboxReplay(
            db, wrapMac, RatchetSealer(db, wrapMac, ByteArray(32)),
            transmit = { _, frame -> transmit(frame) },
            clock = { now },
            eventLog = { events += it }
        ).sendDue(contactId, RETRY_DELAY)

    private fun row(id: Byte) = runBlocking { db.pendingOutboundFrameDao().getByUuid(uuid(id)) }

    private fun deliveryState(id: Byte) =
        db.messageDao().getByUuidBlocking(MessageIds.outbound(uuid(id)))!!.delivery_state

    // ---------- after a handover ----------

    @Test
    fun data_staysUntilItIsConfirmed_andWaitsLongerEachTime() = runBlocking {
        queue(1, FRAME_KIND_DATA)
        val sent = mutableListOf<ByteArray>()
        val waits = (1..5).map {
            val pass = pass { sent += it; Handover.DIRECT }
            assertEquals(true, pass.reached)
            val wait = pass.nextAttemptAt!! - now
            now = pass.nextAttemptAt!!
            wait / MINUTE
        }
        assertEquals(listOf(2L, 10L, 60L, 360L, 360L), waits)
        assertEquals(5, row(1)!!.attempts)
        sent.forEach { assertArrayEquals("the stored frame, unchanged", frameOf(1), it) }
    }

    @Test
    fun data_onTheRelay_isLeftThereForHours() = runBlocking {
        queue(1, FRAME_KIND_DATA)
        val waits = (1..4).map {
            val nextAttemptAt = pass { Handover.RELAY }.nextAttemptAt!!
            (nextAttemptAt - now).also { now = nextAttemptAt } / HOUR
        }
        assertEquals(listOf(6L, 12L, 24L, 24L), waits)
    }

    @Test
    fun rowThatIsNotDue_isNotSent() = runBlocking {
        queue(1, FRAME_KIND_DATA)
        pass { Handover.DIRECT }
        now += MINUTE
        val pass = pass { error("sent too early") }
        assertNull(pass.reached)
        now -= 3 * 24 * HOUR // the clock was set back: do not wait three days more
        assertEquals(true, pass { Handover.DIRECT }.reached)
    }

    @Test
    fun receipt_isDoneOnceHandedOver() = runBlocking {
        queue(1, FRAME_KIND_RECEIPT)
        val pass = pass { Handover.RELAY }
        assertNull(row(1))
        assertNull("nothing left to wait for", pass.nextAttemptAt)
    }

    /** Was: deleted after it was sent once. Then a lost frame left the reset unfinished. */
    @Test
    fun reset_staysUntilItIsAnswered() = runBlocking {
        queue(1, FRAME_KIND_RESET)
        pass { Handover.DIRECT }
        assertEquals(1, row(1)!!.attempts)
        assertEquals(now + 2 * MINUTE, row(1)!!.next_attempt_at)
    }

    @Test
    fun resetsGoFirst_thenReceipts_thenMessages_eachInOrder() = runBlocking {
        queue(1, FRAME_KIND_DATA, createdAt = 1)
        queue(2, FRAME_KIND_DATA, createdAt = 0)
        queue(3, FRAME_KIND_RECEIPT, createdAt = 2)
        queue(4, FRAME_KIND_RESET, createdAt = 3)
        val sent = mutableListOf<ByteArray>()
        pass { sent += it; Handover.DIRECT }
        assertEquals(listOf<Byte>(4, 3, 2, 1), sent.map { it[0] })
    }

    @Test
    fun frameThatTheRelayRefusesForItsSize_isFinal() = runBlocking {
        queue(1, FRAME_KIND_DATA, message = true)
        queue(2, FRAME_KIND_DATA)
        pass { if (it[0] == 1.toByte()) Handover.TOO_LARGE else Handover.RELAY }
        assertNull(row(1))
        assertEquals(MessageEntity.DELIVERY_TOO_LARGE, deliveryState(1))
        assertEquals("the next message is sent", 1, row(2)!!.attempts)
    }

    @Test
    fun handover_doesNotDelayARowThatAResetMarkedMeanwhile() = runBlocking {
        queue(1, FRAME_KIND_DATA)
        pass { db.pendingOutboundFrameDao().markDataForSealingBlocking(contactId); Handover.RELAY }
        assertEquals(0L, row(1)!!.next_attempt_at)
        assertEquals(PendingOutboundFrameEntity.SESSION_UNKNOWN, row(1)!!.session_epoch)
    }

    // ---------- failures ----------

    @Test
    fun unreachablePeer_endsThePass_andPostponesEverything() = runBlocking {
        queue(1, FRAME_KIND_DATA)
        queue(2, FRAME_KIND_DATA)
        var tries = 0
        val pass = pass { tries++; Handover.NONE }
        assertEquals("one wait for the peer, not one per message", 1, tries)
        assertEquals(false, pass.reached)
        assertEquals(now + RETRY_DELAY, pass.nextAttemptAt)
        assertEquals(listOf(now + RETRY_DELAY, now + RETRY_DELAY), listOf(row(1)!!.next_attempt_at, row(2)!!.next_attempt_at))
        assertEquals("a failure costs a message nothing", 0, row(1)!!.attempts)
    }

    @Test
    fun errorInOneRow_postponesOnlyThatRow() = runBlocking {
        queue(1, FRAME_KIND_DATA)
        queue(2, FRAME_KIND_DATA)
        pass { if (it[0] == 1.toByte()) throw RuntimeException("broken") else Handover.DIRECT }
        assertTrue(row(1)!!.next_attempt_at > now)
        assertEquals(0, row(1)!!.attempts)
        assertEquals(1, row(2)!!.attempts)
    }

    @Test
    fun cancellation_isNotAnError() = runBlocking {
        queue(1, FRAME_KIND_DATA)
        try {
            pass { throw CancellationException("service stops") }
            fail("cancellation was swallowed")
        } catch (_: CancellationException) {
        }
        assertEquals("due when the service is back", 0L, row(1)!!.next_attempt_at)
    }

    // ---------- giving up ----------

    /** Was: given up after 30 attempts, which an offline phone used up in under an hour. */
    @Test
    fun data_isGivenUpByAgeOnly() = runBlocking {
        queue(1, FRAME_KIND_DATA, message = true)
        repeat(100) {
            pass { Handover.NONE }
            now += RETRY_DELAY
        }
        repeat(40) { now = pass { Handover.DIRECT }.nextAttemptAt!! }
        now = PendingOutboxReplay.MAX_AGE_MS - 1
        assertEquals("the expiry is the next event", now + 1, pass { Handover.RELAY }.nextAttemptAt)
        assertEquals(MessageEntity.DELIVERY_PENDING, deliveryState(1))

        now = PendingOutboxReplay.MAX_AGE_MS
        pass { error("expired, must not be sent") }
        assertNull(row(1))
        assertEquals(MessageEntity.DELIVERY_GAVE_UP, deliveryState(1))
        assertTrue(events.any { it.startsWith("outbox.give_up") })
    }

    @Test
    fun rowThatExpiresWhileAnEarlierOneIsSent_isNotSent() = runBlocking {
        queue(1, FRAME_KIND_DATA, createdAt = 0, message = true)
        queue(2, FRAME_KIND_DATA, createdAt = 1_000, message = true)
        now = PendingOutboxReplay.MAX_AGE_MS - 1_000
        val sent = mutableListOf<ByteArray>()

        pass { sent += it; now += 15_000; Handover.DIRECT }

        assertArrayEquals("only the first", frameOf(1), sent.single())
        assertNull(row(2))
        assertEquals(MessageEntity.DELIVERY_GAVE_UP, deliveryState(2))
    }

    @Test
    fun receipt_isGivenUpAfterTenFailures() = runBlocking {
        queue(1, FRAME_KIND_RECEIPT)
        repeat(PendingOutboxReplay.RECEIPT_MAX_FAILURES) {
            assertNotNull(row(1))
            now = pass { Handover.NONE }.nextAttemptAt!!
        }
        pass { error("given up, must not be sent") }
        assertNull(row(1))
    }

    @Test
    fun receipt_isGivenUpAfterSevenDays() = runBlocking {
        queue(1, FRAME_KIND_RECEIPT)
        now = PendingOutboxReplay.RECEIPT_MAX_AGE_MS
        pass { error("expired, must not be sent") }
        assertNull(row(1))
    }

    /** Was: given up after 5 attempts or 10 minutes, so an offline peer never got it. */
    @Test
    fun reset_isGivenUpAfterThirtyDays() = runBlocking {
        queue(1, FRAME_KIND_RESET)
        repeat(20) { now = pass { Handover.DIRECT }.nextAttemptAt!! }
        assertNotNull(row(1))
        now = PendingOutboxReplay.MAX_AGE_MS
        pass { error("expired, must not be sent") }
        assertNull(row(1))
    }

    @Test
    fun damagedRow_isDropped_andItsMessageIsNotPendingForever() = runBlocking {
        val (wrapped, _) = wrapMac.wrapAndMac(RatchetSealer.COL_WRAPPED_FRAME, uuid(1), frameOf(1))
        insert(1, FRAME_KIND_DATA, createdAt = 0, wrapped, hmac = ByteArray(32))
        insertMessage(1)
        pass { error("a damaged frame must not be sent") }
        assertNull(row(1))
        assertEquals(MessageEntity.DELIVERY_GAVE_UP, deliveryState(1))
        assertTrue(events.any { "wrap.hmac_mismatch" in it })
    }

    // ---------- messages without a frame for the current session ----------

    /** What a manual retry queues: the old UUID, no frame, no session. */
    @Test
    fun rowWithoutFrame_isEncryptedAsSoonAsTheSessionAllowsIt() = runBlocking {
        val clock = TestClock()
        val (alice, bob) = TestPhone.pair(clock)
        try {
            // Bob cannot send before Alice's first message.
            val id = ByteArray(16) { 7 }
            val audio = java.io.File(bob.messagesDir, "retry.opus").apply { writeText("again") }
            bob.db.messageDao().insert(message(MessageIds.outbound(id), bob.peerId, audio.absolutePath))
            bob.db.pendingOutboundFrameDao().insert(
                PendingOutboundFrameEntity(
                    uuid = id, contact_id = bob.peerId, frame_kind = FRAME_KIND_DATA,
                    wrapped_frame = ByteArray(0), frame_hmac = ByteArray(0), created_at = clock.now,
                    payload_kind = MessagePayload.KIND_VOICE.toInt()
                )
            )
            val waiting = bob.flush { error("cannot be encrypted yet") }
            assertNull(waiting.reached)
            assertEquals("until then only its expiry matters", clock.now + PendingOutboxReplay.MAX_AGE_MS, waiting.nextAttemptAt)

            bob.receive(alice.send(MessagePayload.encodeHello()))
            bob.flush { alice.receive(it); true }

            assertEquals(listOf("again"), alice.inboundTexts())
            assertEquals(MessageIds.inbound(id), alice.messages().single().uuid)
        } finally {
            alice.close()
            bob.close()
        }
    }

    @Test
    fun rowWaitingForASession_expiresToo() = runBlocking {
        insert(1, FRAME_KIND_DATA, createdAt = 0, ByteArray(0), ByteArray(0), sessionEpoch = -1)
        insertMessage(1)
        now = PendingOutboxReplay.MAX_AGE_MS
        pass { error("nothing to send") }
        assertNull(row(1))
        assertEquals(MessageEntity.DELIVERY_GAVE_UP, deliveryState(1))
    }

    @Test
    fun rowWaitingForASession_isNotPostponedByOtherFailures() = runBlocking {
        insert(1, FRAME_KIND_DATA, createdAt = 0, ByteArray(0), ByteArray(0), sessionEpoch = -1)
        queue(2, FRAME_KIND_RESET)
        pass { Handover.NONE }
        assertEquals(0L, row(1)!!.next_attempt_at)
    }

    @Test
    fun receiptOfAnOldSession_isDropped() = runBlocking {
        insert(1, FRAME_KIND_RECEIPT, createdAt = 0, frameOf(1), ByteArray(32), sessionEpoch = 3)
        pass { error("the peer cannot read it any more") }
        assertNull(row(1))
    }

    // ---------- helpers ----------

    private fun uuid(id: Byte) = ByteArray(16) { id }

    private fun frameOf(id: Byte) = ByteArray(40) { id }

    private fun queue(id: Byte, kind: Int, createdAt: Long = 0L, message: Boolean = false) {
        val (wrapped, hmac) = wrapMac.wrapAndMac(RatchetSealer.COL_WRAPPED_FRAME, uuid(id), frameOf(id))
        insert(id, kind, createdAt, wrapped, hmac)
        if (message) insertMessage(id)
    }

    private fun insert(id: Byte, kind: Int, createdAt: Long, wrapped: ByteArray, hmac: ByteArray, sessionEpoch: Int = 0) =
        db.pendingOutboundFrameDao().insertBlocking(
            PendingOutboundFrameEntity(
                uuid = uuid(id), contact_id = contactId, frame_kind = kind,
                wrapped_frame = wrapped, frame_hmac = hmac, created_at = createdAt, session_epoch = sessionEpoch
            )
        )

    private fun insertMessage(id: Byte) =
        db.messageDao().insertBlocking(message(MessageIds.outbound(uuid(id)), contactId, audioPath = null))

    private fun message(id: String, contactId: String, audioPath: String?) = MessageEntity(
        uuid = id,
        contactId = contactId,
        direction = MessageEntity.DIRECTION_OUTBOUND,
        state = MessageEntity.STATE_SENT,
        transport = TransportType.UNKNOWN,
        encryptedFilePath = audioPath,
        durationMs = 0,
        deleteAfterMs = 0L,
        scheduledDeleteAt = 0L,
        transcription = null,
        createdAt = 0L,
        sentAt = 0L,
        deliveredAt = 0L
    )

    private companion object {
        const val RETRY_DELAY = 5_000L
        const val MINUTE = 60_000L
        const val HOUR = 60 * MINUTE
    }
}
