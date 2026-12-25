package com.voicedrop.ui

import com.voicedrop.storage.MessageEntity
import com.voicedrop.storage.TransportType
import org.junit.After
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.File
import java.util.UUID

/** [ManualRetry.isEligible] in isolation, without a database. */
class ManualRetryTest {

    private lateinit var audio: File

    @Before
    fun setUp() {
        audio = File.createTempFile("manual-retry-${UUID.randomUUID()}", ".opus")
    }

    @After
    fun tearDown() {
        audio.delete()
    }

    private fun message(
        direction: Int = MessageEntity.DIRECTION_OUTBOUND,
        state: Int = MessageEntity.STATE_SENT,
        deliveryState: Int = MessageEntity.DELIVERY_GAVE_UP,
        createdAt: Long = 0L,
        encryptedFilePath: String? = audio.absolutePath,
    ) = MessageEntity(
        uuid = "u", contactId = "c", direction = direction, state = state,
        transport = TransportType.UNKNOWN, encryptedFilePath = encryptedFilePath,
        durationMs = 1000, deleteAfterMs = 0L, scheduledDeleteAt = 0L, transcription = null,
        createdAt = createdAt, sentAt = 0L, deliveredAt = 0L, delivery_state = deliveryState,
    )

    @Test
    fun `a gave-up outbound message with its audio still there is eligible`() {
        assertTrue(ManualRetry.isEligible(message(), now = 0L))
    }

    @Test
    fun `an inbound message is never eligible`() {
        assertFalse(ManualRetry.isEligible(message(direction = MessageEntity.DIRECTION_INBOUND), now = 0L))
    }

    @Test
    fun `a message that is not FAILED is not eligible`() {
        for (deliveryState in listOf(MessageEntity.DELIVERY_PENDING, MessageEntity.DELIVERY_DELIVERED, MessageEntity.DELIVERY_TOO_LARGE)) {
            assertFalse(
                "delivery_state=$deliveryState",
                ManualRetry.isEligible(message(deliveryState = deliveryState), now = 0L)
            )
        }
    }

    @Test
    fun `the every-recipient-failed placeholder row is eligible too`() {
        val row = message(state = MessageEntity.STATE_UNDELIVERABLE, deliveryState = MessageEntity.DELIVERY_PENDING)
        assertTrue(ManualRetry.isEligible(row, now = 0L))
    }

    @Test
    fun `right at 60 days old is still eligible, a moment later is not`() {
        assertTrue(ManualRetry.isEligible(message(), now = ManualRetry.MAX_AGE_MS))
        assertFalse(ManualRetry.isEligible(message(), now = ManualRetry.MAX_AGE_MS + 1))
    }

    @Test
    fun `no audio file means no retry`() {
        assertFalse(ManualRetry.isEligible(message(encryptedFilePath = null), now = 0L))
        assertFalse(ManualRetry.isEligible(message(encryptedFilePath = "/does/not/exist.opus"), now = 0L))
    }
}
