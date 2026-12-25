package com.voicedrop.ui

import com.voicedrop.storage.MessageEntity
import com.voicedrop.storage.TransportType
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

private const val IN = MessageEntity.DIRECTION_INBOUND
private const val OUT = MessageEntity.DIRECTION_OUTBOUND

/** Every (direction, state, delivery_state) combination that the production code can produce. */
class MessageDisplayStatusTest {

    // Deletion wins over everything, either direction, whatever delivery_state holds.
    @Test
    fun `a deleted row is DELETED regardless of direction or delivery_state`() {
        assertEquals(
            MessageDisplayStatus.DELETED,
            messageDisplayStatus(IN, MessageEntity.STATE_DELETED, MessageEntity.DELIVERY_PENDING)
        )
        assertEquals(
            MessageDisplayStatus.DELETED,
            messageDisplayStatus(OUT, MessageEntity.STATE_DELETED, MessageEntity.DELIVERY_DELIVERED)
        )
        assertEquals(
            MessageDisplayStatus.DELETED,
            messageDisplayStatus(OUT, MessageEntity.STATE_DELETED, MessageEntity.DELIVERY_GAVE_UP)
        )
    }

    // PLAYED wins over everything else, including a delivery receipt that never arrived.
    @Test
    fun `PLAYED wins even when the receipt is still pending or was a give-up`() {
        assertEquals(
            "listened before any receipt arrived",
            MessageDisplayStatus.PLAYED,
            messageDisplayStatus(OUT, MessageEntity.STATE_PLAYED, MessageEntity.DELIVERY_PENDING)
        )
        assertEquals(
            MessageDisplayStatus.PLAYED,
            messageDisplayStatus(OUT, MessageEntity.STATE_PLAYED, MessageEntity.DELIVERY_DELIVERED)
        )
        assertEquals(
            "played before the give-up swept the row",
            MessageDisplayStatus.PLAYED,
            messageDisplayStatus(OUT, MessageEntity.STATE_PLAYED, MessageEntity.DELIVERY_GAVE_UP)
        )
        assertEquals(
            "local listen marker on an inbound row",
            MessageDisplayStatus.PLAYED,
            messageDisplayStatus(IN, MessageEntity.STATE_PLAYED, MessageEntity.DELIVERY_PENDING)
        )
    }

    @Test
    fun `inbound rows read state alone, delivery_state is never meaningful for them`() {
        assertEquals(MessageDisplayStatus.PENDING, messageDisplayStatus(IN, MessageEntity.STATE_OUTBOX, 0))
        assertEquals(MessageDisplayStatus.DELIVERED, messageDisplayStatus(IN, MessageEntity.STATE_SENT, 0))
        assertEquals(MessageDisplayStatus.DELIVERED, messageDisplayStatus(IN, MessageEntity.STATE_DELIVERED, 0))
        assertEquals(MessageDisplayStatus.FAILED, messageDisplayStatus(IN, MessageEntity.STATE_UNDELIVERABLE, 0))
    }

    @Test
    fun `an outbound receipt settles delivery even while state still reads SENT`() {
        assertEquals(
            MessageDisplayStatus.DELIVERED,
            messageDisplayStatus(OUT, MessageEntity.STATE_SENT, MessageEntity.DELIVERY_DELIVERED)
        )
        assertEquals(
            "delivered before the outbox row's state caught up",
            MessageDisplayStatus.DELIVERED,
            messageDisplayStatus(OUT, MessageEntity.STATE_OUTBOX, MessageEntity.DELIVERY_DELIVERED)
        )
    }

    @Test
    fun `DELIVERY_GAVE_UP and STATE_UNDELIVERABLE both mean failed`() {
        assertEquals(
            MessageDisplayStatus.FAILED,
            messageDisplayStatus(OUT, MessageEntity.STATE_SENT, MessageEntity.DELIVERY_GAVE_UP)
        )
        assertEquals(
            "gave up while still queued",
            MessageDisplayStatus.FAILED,
            messageDisplayStatus(OUT, MessageEntity.STATE_OUTBOX, MessageEntity.DELIVERY_GAVE_UP)
        )
        assertEquals(
            "every-recipient-failed placeholder row",
            MessageDisplayStatus.FAILED,
            messageDisplayStatus(OUT, MessageEntity.STATE_UNDELIVERABLE, MessageEntity.DELIVERY_PENDING)
        )
    }

    @Test
    fun `DELIVERY_TOO_LARGE is its own status, distinct from FAILED`() {
        assertEquals(
            MessageDisplayStatus.TOO_LARGE,
            messageDisplayStatus(OUT, MessageEntity.STATE_SENT, MessageEntity.DELIVERY_TOO_LARGE)
        )
    }

    @Test
    fun `an untouched outbound row is PENDING or SENT by its own state`() {
        assertEquals(
            MessageDisplayStatus.PENDING,
            messageDisplayStatus(OUT, MessageEntity.STATE_OUTBOX, MessageEntity.DELIVERY_PENDING)
        )
        assertEquals(
            MessageDisplayStatus.SENT,
            messageDisplayStatus(OUT, MessageEntity.STATE_SENT, MessageEntity.DELIVERY_PENDING)
        )
    }

    @Test
    fun `only FAILED can be retried, not TOO_LARGE or any other status`() {
        assertTrue(MessageDisplayStatus.FAILED.canRetry)
        assertFalse(MessageDisplayStatus.TOO_LARGE.canRetry)
        for (status in MessageDisplayStatus.entries) {
            if (status != MessageDisplayStatus.FAILED) assertFalse(status.name, status.canRetry)
        }
    }

    @Test
    fun `MessageEntity's displayStatus reads its own three fields`() {
        val message = MessageEntity(
            uuid = "u", contactId = "c", direction = OUT, state = MessageEntity.STATE_SENT,
            transport = TransportType.UNKNOWN, encryptedFilePath = null, durationMs = 0, deleteAfterMs = 0L,
            scheduledDeleteAt = 0L, transcription = null, createdAt = 0L, sentAt = 0L, deliveredAt = 0L,
            delivery_state = MessageEntity.DELIVERY_DELIVERED
        )
        assertEquals(MessageDisplayStatus.DELIVERED, message.displayStatus())
    }
}
