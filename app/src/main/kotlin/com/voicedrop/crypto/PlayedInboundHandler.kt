package com.voicedrop.crypto

import android.util.Log
import com.voicedrop.storage.AppDatabase
import com.voicedrop.util.MessageIds
import java.util.UUID

/**
 * Spec `16-played-receipt.md` §2 — applies a `KIND_PLAYED` payload: the peer listened
 * to a message we sent.
 *
 * Playing a message proves that it arrived, so this also settles its delivery and
 * stops resending it. That matters when the receipt itself was lost.
 *
 * Called inside the receive transaction, like [ReceiptInboundHandler]. A row that is
 * deleted or was never sent keeps its state; a row of another contact or an inbound
 * row is never touched.
 */
class PlayedInboundHandler(
    private val db: AppDatabase,
    private val clock: () -> Long = { System.currentTimeMillis() },
    private val eventLog: (String) -> Unit = ::defaultLog
) {

    sealed class Outcome {
        /** Row transitioned to STATE_PLAYED. */
        object Played : Outcome()
        /** Terminal state, already played, or unknown target. */
        object NoChange : Outcome()
    }

    fun applyInsideTxn(contactId: String, targetUuid: UUID): Outcome {
        val frameUuid = MessageIds.toBytes(targetUuid)
        val messageId = MessageIds.outbound(frameUuid)
        db.pendingOutboundFrameDao().deleteDataRowBlocking(contactId, frameUuid)
        val rows = db.messageDao().markPlayedBlocking(messageId, contactId, clock())
        if (rows == 0) return Outcome.NoChange
        eventLog("played.applied contact=${contactId.take(8)} target=${messageId.take(8)} rows=$rows")
        return Outcome.Played
    }

    companion object {
        private const val TAG = "VoiceDrop/Played"

        private fun defaultLog(line: String) {
            Log.i(TAG, line)
        }
    }
}
