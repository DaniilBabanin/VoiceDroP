package com.voicedrop.crypto

import com.voicedrop.storage.ContactEntity

/**
 * How long a reset may take before pairing again is offered. Reasoned, not measured
 * (2026-12-25): one day covers a phone that is off overnight. The reset goes on in the
 * background and can still finish later.
 */
const val RESET_RECOVERY_AFTER_MS = 24L * 60 * 60 * 1000

/**
 * Whether to offer pairing again: we cannot send to this contact, and its reset has been
 * unfinished for a day, or nothing is queued any more that could finish it.
 *
 * [requestQueued] is [com.voicedrop.storage.PendingOutboundFrameDao.hasQueuedResetRequest].
 */
fun ContactEntity.shouldOfferRePairing(requestQueued: Boolean, now: Long): Boolean {
    val waitsForReply = expecting_ack != 0
    // The side with the higher fingerprint can send only after the peer's first message.
    val waitsForFirstMessage = reset_epoch > 0 && dhr_pub == null
    if (!waitsForReply && !waitsForFirstMessage) return false
    return now - reset_started_at >= RESET_RECOVERY_AFTER_MS || (waitsForReply && !requestQueued)
}
