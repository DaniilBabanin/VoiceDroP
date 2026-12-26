package com.voicedrop.ui

import com.voicedrop.storage.MessageEntity

/**
 * One status for a message, derived from the three persisted fields that together
 * describe it. Pure function (no Android views) so [MessageAdapter]'s bubble and
 * [ContactListActivity]'s contact-row preview always agree, and so it is
 * unit-testable without Robolectric.
 *
 * Precedence:
 *  - A played message is PLAYED regardless of how it got there — even if its
 *    delivery receipt never arrived — because listening proves delivery. Only
 *    deletion outranks it.
 *  - For an outbound row, `delivery_state` is authoritative once the peer has
 *    answered: RECEIPT/PLAYED set it while `state` can still read SENT. `state`
 *    only fills in while `delivery_state` is PENDING (nothing has answered yet).
 *  - Inbound rows never carry a meaningful `delivery_state` (always 0 — see
 *    [MessageEntity.delivery_state]), so only `state` is read for them.
 */
enum class MessageDisplayStatus {
    PENDING, SENT, DELIVERED, PLAYED, FAILED, TOO_LARGE, DELETED;

    /** A failed send can be retried; a permanently oversized one cannot. */
    val canRetry: Boolean get() = this == FAILED
}

fun messageDisplayStatus(direction: Int, state: Int, deliveryState: Int): MessageDisplayStatus {
    if (state == MessageEntity.STATE_DELETED) return MessageDisplayStatus.DELETED
    if (state == MessageEntity.STATE_PLAYED) return MessageDisplayStatus.PLAYED

    if (direction == MessageEntity.DIRECTION_INBOUND) {
        return when (state) {
            MessageEntity.STATE_OUTBOX -> MessageDisplayStatus.PENDING
            MessageEntity.STATE_UNDELIVERABLE -> MessageDisplayStatus.FAILED
            else -> MessageDisplayStatus.DELIVERED // SENT or DELIVERED: arrived, just unplayed
        }
    }

    return when (deliveryState) {
        MessageEntity.DELIVERY_DELIVERED -> MessageDisplayStatus.DELIVERED
        MessageEntity.DELIVERY_GAVE_UP -> MessageDisplayStatus.FAILED
        MessageEntity.DELIVERY_TOO_LARGE -> MessageDisplayStatus.TOO_LARGE
        else -> when (state) {
            MessageEntity.STATE_OUTBOX -> MessageDisplayStatus.PENDING
            MessageEntity.STATE_SENT -> MessageDisplayStatus.SENT
            MessageEntity.STATE_DELIVERED -> MessageDisplayStatus.DELIVERED
            MessageEntity.STATE_UNDELIVERABLE -> MessageDisplayStatus.FAILED
            else -> MessageDisplayStatus.PENDING
        }
    }
}

/** Convenience for the common case of having a whole row at hand. */
fun MessageEntity.displayStatus(): MessageDisplayStatus =
    messageDisplayStatus(direction, state, delivery_state)
