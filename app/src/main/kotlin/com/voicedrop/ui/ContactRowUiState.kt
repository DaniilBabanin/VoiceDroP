package com.voicedrop.ui

import android.graphics.drawable.Drawable

/**
 * §A — pre-rendered contact-list row state. Built on `Dispatchers.Default` from
 * `ContactRowMeta` once per emission so the adapter's `bind` does no work
 * beyond view assignment.
 *
 * `avatarDrawable` is intentionally excluded from structural equality (Drawable
 * equality is reference, would force unnecessary rebinds when the same content
 * round-trips through [AvatarFactory]'s cache). Compare elsewhere on
 * `(name, previewText.toString(), previewDescription?.toString(), timestampText,
 * badgeCount, isActive)`; see `ContactAdapter.DIFF_CALLBACK`.
 */
data class ContactRowUiState(
    val id: String,
    val name: String,
    val avatarDrawable: Drawable,
    val previewText: CharSequence,
    /**
     * Set only for a failed/too-large last message, so a screen reader doesn't just
     * announce a bare "!". Null lets the view fall back to reading [previewText]
     * itself. Compared in DiffUtil alongside [previewText]: FAILED and TOO_LARGE
     * render the same "!" glyph but a different description, so previewText alone
     * can't stand in for it.
     */
    val previewDescription: CharSequence?,
    val timestampText: String,
    val badgeCount: Int,
    val isActive: Boolean,
)
