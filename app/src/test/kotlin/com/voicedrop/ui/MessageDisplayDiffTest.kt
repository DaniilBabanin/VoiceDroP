package com.voicedrop.ui

import android.content.Context
import android.graphics.drawable.ColorDrawable
import androidx.test.core.app.ApplicationProvider
import com.voicedrop.storage.MessageEntity
import com.voicedrop.storage.TransportType
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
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

    private fun contactRow(status: MessageDisplayStatus, previewText: String) = ContactRowUiState(
        id = "c",
        name = "Name",
        avatarDrawable = ColorDrawable(),
        previewText = previewText,
        previewStatus = status,
        previewDescription = null,
        timestampText = "now",
        badgeCount = 0,
        isActive = false,
    )

    @Test
    fun `a status change alone rebinds the contact row`() {
        // The same characters each time: only the colour or the description differs.
        val delivered = contactRow(MessageDisplayStatus.DELIVERED, "✓✓  0:01")
        val played = contactRow(MessageDisplayStatus.PLAYED, "✓✓  0:01")
        assertFalse(ContactAdapter.DIFF_CALLBACK.areContentsTheSame(delivered, played))

        val failed = contactRow(MessageDisplayStatus.FAILED, "!  0:01")
        val tooLarge = contactRow(MessageDisplayStatus.TOO_LARGE, "!  0:01")
        assertFalse(ContactAdapter.DIFF_CALLBACK.areContentsTheSame(failed, tooLarge))

        assertTrue(ContactAdapter.DIFF_CALLBACK.areContentsTheSame(played, played.copy()))
    }

    @Test
    fun `a screen reader hears a different text for every status`() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val visible = MessageDisplayStatus.entries - MessageDisplayStatus.DELETED
        val descriptions = visible.map { sentPreviewDescription(context, it, "0:01") }

        assertEquals(visible.size, descriptions.toSet().size)
        assertEquals("Played, 0:01", sentPreviewDescription(context, MessageDisplayStatus.PLAYED, "0:01"))
    }
}
