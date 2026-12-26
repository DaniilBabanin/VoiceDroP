package com.voicedrop.ui

import android.content.Context
import android.graphics.drawable.Drawable
import com.voicedrop.R

/**
 * §A — pre-rendered contact-list row state. Built on `Dispatchers.Default` from
 * `ContactRowMeta` once per emission so the adapter's `bind` does no work
 * beyond view assignment.
 *
 * `avatarDrawable` is intentionally excluded from structural equality (Drawable
 * equality is reference, would force unnecessary rebinds when the same content
 * round-trips through [AvatarFactory]'s cache). Compare elsewhere on
 * `(name, previewText.toString(), previewStatus, timestampText, badgeCount,
 * isActive)`; see `ContactAdapter.DIFF_CALLBACK`.
 */
data class ContactRowUiState(
    val id: String,
    val name: String,
    val avatarDrawable: Drawable,
    val previewText: CharSequence,
    /**
     * Status of the last message, null when there is none. Compared in DiffUtil, because
     * the characters of [previewText] do not tell every status apart: DELIVERED and PLAYED
     * differ only in colour, FAILED and TOO_LARGE only in [previewDescription].
     */
    val previewStatus: MessageDisplayStatus?,
    /** What a screen reader says instead of [previewText], see [sentPreviewDescription]. */
    val previewDescription: CharSequence?,
    val timestampText: String,
    val badgeCount: Int,
    val isActive: Boolean,
)

/**
 * Says the status of the last sent message, because a screen reader cannot tell the glyphs
 * and colours apart. Null when there is nothing to say.
 */
internal fun sentPreviewDescription(context: Context, status: MessageDisplayStatus, duration: String): String? {
    val statusText = when (status) {
        MessageDisplayStatus.PENDING -> R.string.message_status_pending_description
        MessageDisplayStatus.SENT -> R.string.message_status_sent_description
        MessageDisplayStatus.DELIVERED -> R.string.message_status_delivered_description
        MessageDisplayStatus.PLAYED -> R.string.message_status_played_description
        MessageDisplayStatus.FAILED -> R.string.message_status_failed_description
        MessageDisplayStatus.TOO_LARGE -> R.string.message_status_too_large_description
        MessageDisplayStatus.DELETED -> return null
    }
    return "${context.getString(statusText)}, $duration"
}
