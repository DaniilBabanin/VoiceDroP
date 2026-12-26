package com.voicedrop.network

import com.voicedrop.crypto.ContactMutexRegistry
import com.voicedrop.storage.MessageEntity
import com.voicedrop.storage.OutboxMaintenance
import com.voicedrop.storage.PendingOutboundFrameEntity.Companion.FRAME_KIND_DATA
import com.voicedrop.storage.PendingOutboundFrameEntity.Companion.FRAME_KIND_RECEIPT
import com.voicedrop.testing.TestClock
import com.voicedrop.testing.TestPhone
import com.voicedrop.ui.ManualRetry
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/**
 * Manual retry across two real phones: it must reuse the message's own
 * frame UUID so a copy that did arrive is never shown twice, queue exactly once under
 * repeated taps, and wait out a session that cannot send yet.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [33])
class ManualRetryTwoPhonesTest {
    private val clock = TestClock()
    private val phones = mutableListOf<TestPhone>()

    private suspend fun pair(): Pair<TestPhone, TestPhone> =
        TestPhone.pair(clock).also { phones += it.toList() }

    @After
    fun tearDown() {
        phones.forEach { it.close() }
        ContactMutexRegistry.clear()
    }

    @Test
    fun failedAfter30Days_retried_arrivesOnce() = runBlocking {
        val (alice, bob) = pair()
        alice.send(TestPhone.voice("audio"))
        val uuid = alice.messages().single().uuid

        clock.now += PendingOutboxReplay.MAX_AGE_MS
        alice.flush { error("nothing should be due before give-up runs") }
        assertEquals(MessageEntity.DELIVERY_GAVE_UP, alice.messages().single().delivery_state)

        assertTrue(ManualRetry.retry(alice.db, uuid, clock.now))
        alice.flush { bob.receive(it); true }

        assertEquals(listOf("audio"), bob.inboundTexts())
        assertEquals(1, bob.messages().size)
    }

    @Test
    fun deliveredWithLostReceipt_retried_notShownTwiceOnThePeer() = runBlocking {
        val (alice, bob) = pair()
        alice.send(TestPhone.voice("audio"))
        val uuid = alice.messages().single().uuid

        // Bob receives it, but his RECEIPT never makes it back — drop it on the floor.
        alice.flush { bob.receive(it); true }
        assertEquals(1, bob.messages().size)
        bob.takeOutbox(FRAME_KIND_RECEIPT)

        // With no receipt, alice's own copy still gives up by age.
        clock.now += PendingOutboxReplay.MAX_AGE_MS
        alice.flush { error("already delivered once; give up by age, not by trying to send") }
        assertEquals(MessageEntity.DELIVERY_GAVE_UP, alice.messages().single().delivery_state)

        assertTrue(ManualRetry.retry(alice.db, uuid, clock.now))
        alice.flush { bob.receive(it); true }

        // The ledger (received_frames) recognises the same frame UUID: no second row.
        assertEquals(1, bob.messages().size)
        assertEquals(listOf("audio"), bob.inboundTexts())
    }

    @Test
    fun twoQuickTaps_queueOneSend() = runBlocking {
        val (alice, bob) = pair()
        alice.send(TestPhone.voice("audio"))
        val uuid = alice.messages().single().uuid

        clock.now += PendingOutboxReplay.MAX_AGE_MS
        alice.flush { error("give up by age only") }

        assertTrue("first tap queues it", ManualRetry.retry(alice.db, uuid, clock.now))
        assertFalse(
            "second tap sees it already sending, not failed — no-op",
            ManualRetry.retry(alice.db, uuid, clock.now)
        )
        assertEquals(1, alice.outboxRows(FRAME_KIND_DATA).size)

        alice.flush { bob.receive(it); true }
        assertEquals(1, bob.messages().size)
    }

    @Test
    fun retryWhileSessionCannotSendYet_deliveredOnceItCan() = runBlocking {
        val (alice, bob) = pair()
        alice.send(TestPhone.voice("audio"))
        val uuid = alice.messages().single().uuid

        clock.now += PendingOutboxReplay.MAX_AGE_MS
        alice.flush { error("give up by age only") }
        assertTrue(ManualRetry.retry(alice.db, uuid, clock.now))

        // A reset is in progress on alice's side: her session cannot send right now.
        alice.db.contactDao().upsert(alice.contact().copy(expecting_ack = 1))
        alice.flush { error("the session cannot send yet; nothing should reach the peer") }
        assertEquals(0, bob.messages().size)

        // The reset finishes.
        alice.db.contactDao().upsert(alice.contact().copy(expecting_ack = 0))
        alice.flush { bob.receive(it); true }

        assertEquals(1, bob.messages().size)
        assertEquals(listOf("audio"), bob.inboundTexts())
    }

    @Test
    fun receiptOfTheFirstCopy_arrivingAfterTheRetry_endsIt() = runBlocking {
        val (alice, bob) = pair()
        alice.send(TestPhone.voice("audio"))
        val uuid = alice.messages().single().uuid
        alice.flush { bob.receive(it); true }
        val lateReceipt = bob.takeOutbox(FRAME_KIND_RECEIPT).single()

        clock.now += PendingOutboxReplay.MAX_AGE_MS
        alice.flush { error("give up by age only") }
        assertTrue(ManualRetry.retry(alice.db, uuid, clock.now))
        alice.receive(lateReceipt)

        assertEquals(MessageEntity.DELIVERY_DELIVERED, alice.messages().single().delivery_state)
        assertEquals("nothing is sent again", 0, alice.outboxRows(FRAME_KIND_DATA).size)
        assertFalse("nor can it be retried", ManualRetry.retry(alice.db, uuid, clock.now))
    }

    /** Bob has the message, but [lostReceipts] receipts got lost, so Alice gave it up after 30 days. */
    private suspend fun giveUpAfterLosing(lostReceipts: Int, alice: TestPhone, bob: TestPhone): String {
        alice.send(TestPhone.voice("audio"))
        repeat(lostReceipts) {
            alice.flush { bob.receive(it); true }
            assertEquals("receipt ${it + 1}", 1, bob.takeOutbox(FRAME_KIND_RECEIPT).size)
            clock.now += DAY_MS
        }
        clock.now += PendingOutboxReplay.MAX_AGE_MS
        alice.flush { error("give up by age only") }
        assertEquals(MessageEntity.DELIVERY_GAVE_UP, alice.messages().single().delivery_state)
        return alice.messages().single().uuid
    }

    @Test
    fun allReceiptsOfTheFirstCopyLost_retried_isConfirmed() = runBlocking {
        val (alice, bob) = pair()
        val uuid = giveUpAfterLosing(1 + OutboxMaintenance.RECEIPT_RESEND_CAP, alice, bob)

        assertTrue(ManualRetry.retry(alice.db, uuid, clock.now))
        TestPhone.sync(alice, bob)

        assertEquals(MessageEntity.DELIVERY_DELIVERED, alice.messages().single().delivery_state)
        assertEquals(1, bob.messages().size)
        assertEquals("nothing left to send", 0, alice.outboxRows().size + bob.outboxRows().size)
    }

    /** Someone on the way could send a captured frame again as often as they like. */
    @Test
    fun repeatsOfTheRetriedCopy_haveTheirOwnCap() = runBlocking {
        val (alice, bob) = pair()
        val uuid = giveUpAfterLosing(1 + OutboxMaintenance.RECEIPT_RESEND_CAP, alice, bob)
        assertTrue(ManualRetry.retry(alice.db, uuid, clock.now))
        lateinit var retriedCopy: ByteArray
        alice.flush { retriedCopy = it; true }

        val receipts = (1..20).sumOf {
            bob.receive(retriedCopy)
            bob.takeOutbox(FRAME_KIND_RECEIPT).size
        }

        assertEquals(1 + OutboxMaintenance.RECEIPT_RESEND_CAP, receipts)
        assertEquals(1, bob.messages().size)
        assertEquals("not taken for tampering", 0, bob.contact().consecutive_aead_failures)
    }

    private companion object {
        const val DAY_MS = 24 * 60 * 60 * 1000L
    }
}
