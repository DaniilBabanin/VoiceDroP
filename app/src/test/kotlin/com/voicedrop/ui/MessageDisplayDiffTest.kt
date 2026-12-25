package com.voicedrop.ui

import android.graphics.drawable.ColorDrawable
import com.voicedrop.storage.MessageEntity
import com.voicedrop.storage.TransportType
import org.junit.Assert.assertFalse
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/**
 * A row that only differs in its delivery status must still trigger a rebind, in
 * both places the display rule renders: the message bubble and the contact-row
 * preview. Each DIFF_CALLBACK is exposed `internal` for exactly this test.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [33])
class MessageDisplayDiffTest {

    private fun message(deliveryState: Int) = MessageEntity(
        uuid = "u",
        contactId = "c",
        direction = MessageEntity.DIRECTION_OUTBOUND,
        state = MessageEntity.STATE_SENT,
        transport = TransportType.UNKNOWN,
        encryptedFilePath = null,
        durationMs = 1000,
        deleteAfterMs = 0L,
        scheduledDeleteAt = 0L,
        transcription = null,
        createdAt = 1L,
        sentAt = 1L,
        deliveredAt = 0L,
        delivery_state = deliveryState
    )

    @Test
    fun `a delivery_state change alone rebinds the message bubble`() {
        val gaveUp = message(MessageEntity.DELIVERY_GAVE_UP)
        val tooLarge = message(MessageEntity.DELIVERY_TOO_LARGE)

        // Both render the same "!" glyph — only the raw field differs.
        assertFalse(MessageAdapter.DIFF_CALLBACK.areContentsTheSame(gaveUp, tooLarge))
    }

    @Test
    fun `manual retry queueing the row again rebinds, so the retry button hides`() {
        val failed = message(MessageEntity.DELIVERY_GAVE_UP).copy(state = MessageEntity.STATE_SENT)
        // ManualRetry.retry's markSendingBlocking: delivery_state back to PENDING, state stays SENT.
        val sending = failed.copy(delivery_state = MessageEntity.DELIVERY_PENDING)

        assertFalse(MessageAdapter.DIFF_CALLBACK.areContentsTheSame(failed, sending))
    }

    private fun contactRow(previewDescription: CharSequence?) = ContactRowUiState(
        id = "c",
        name = "Name",
        avatarDrawable = ColorDrawable(),
        previewText = "!  0:01",
        previewDescription = previewDescription,
        timestampText = "now",
        badgeCount = 0,
        isActive = false,
    )

    @Test
    fun `a previewDescription change alone rebinds the contact row`() {
        // FAILED and TOO_LARGE render the identical "!  0:01" previewText — only
        // the screen-reader description differs between them.
        val failed = contactRow("Failed to send")
        val tooLarge = contactRow("Too large to send")

        assertFalse(ContactAdapter.DIFF_CALLBACK.areContentsTheSame(failed, tooLarge))
    }
}
