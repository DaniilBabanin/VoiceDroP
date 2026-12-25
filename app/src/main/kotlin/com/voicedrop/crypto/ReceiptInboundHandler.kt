package com.voicedrop.crypto

import android.util.Log
import com.voicedrop.storage.AppDatabase
import com.voicedrop.util.MessageIds

/**
 * DR11 §8.7 — applies a receipt: removes the acknowledged DATA row from the outbox
 * and marks the message delivered.
 *
 * Called by [RatchetDecryptAndPersist] inside the receive transaction. The receipt
 * frame is recorded as received in that same transaction, so a crash can never leave
 * it recorded but not applied.
 */
class ReceiptInboundHandler(
    private val db: AppDatabase,
    private val clock: () -> Long = { System.currentTimeMillis() },
    private val eventLog: (String) -> Unit = ::defaultLog
) {

    sealed class Outcome {
        /** Outbox row was cleared and / or the message transitioned to DELIVERED. */
        object Delivered : Outcome()
        /** Already delivered, or not a message we sent to this contact. */
        object NoChange : Outcome()
    }

    /** [ackedUuid] is the 16-byte UUID of the DATA frame that [contactId] confirms. */
    fun applyInsideTxn(contactId: String, ackedUuid: ByteArray): Outcome {
        val messageId = MessageIds.outbound(ackedUuid)
        val outboxDeleted = db.pendingOutboundFrameDao().deleteDataRowBlocking(contactId, ackedUuid)
        val messageMarked = db.messageDao().markDeliveredBlocking(messageId, contactId, clock())
        if (outboxDeleted == 0 && messageMarked == 0) return Outcome.NoChange
        eventLog(
            "outbox.delivered contact=${contactId.take(8)} acked=${messageId.take(8)} " +
                "outboxDeleted=$outboxDeleted messageMarked=$messageMarked"
        )
        return Outcome.Delivered
    }

    companion object {
        private const val TAG = "VoiceDrop/Receipt"

        private fun defaultLog(line: String) {
            Log.i(TAG, line)
        }
    }
}
