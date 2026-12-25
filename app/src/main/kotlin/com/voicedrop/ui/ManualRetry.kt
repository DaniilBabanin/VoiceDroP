package com.voicedrop.ui

import com.voicedrop.crypto.MessagePayload
import com.voicedrop.storage.AppDatabase
import com.voicedrop.storage.MessageEntity
import com.voicedrop.storage.PendingOutboundFrameEntity
import com.voicedrop.util.MessageIds
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.File
import java.util.concurrent.Callable

/**
 * Queues a failed outbound message again from its own history row.
 * [com.voicedrop.network.PendingOutboxReplay] already re-encrypts and sends a DATA row
 * that has no frame yet, from the stored audio, as soon as the session allows it (see
 * `rowWithoutFrame_isEncryptedAsSoonAsTheSessionAllowsIt`) — queuing such a row under the
 * message's own frame UUID is all a retry has to do.
 */
object ManualRetry {

    /**
     * A sender may retry manually until the message is this old (review 4). The last
     * same-ID upload this allows is then at most 30 more days out — day 90 total, inside
     * [com.voicedrop.storage.ReceivedFrameEntity.RETENTION_MS], which is sized for exactly
     * that total.
     */
    const val MAX_AGE_MS = 60L * 24 * 60 * 60 * 1000

    /** Whether [message] may be retried as of [now]. Re-checked inside [retry] against the live row. */
    fun isEligible(message: MessageEntity, now: Long): Boolean =
        message.direction == MessageEntity.DIRECTION_OUTBOUND &&
            message.displayStatus().canRetry &&
            now - message.createdAt <= MAX_AGE_MS &&
            message.encryptedFilePath?.let { File(it).exists() } == true

    /**
     * Queues [messageId] again and marks it sending, in one transaction. A receipt can
     * arrive between showing the retry button and the tap, so eligibility is re-read from
     * the row as it stands now, not as it stood when the button was drawn. The caller wakes
     * the outbox (e.g. `VoiceDropService.flushOutboxIntent`) after this returns true.
     */
    suspend fun retry(db: AppDatabase, messageId: String, now: Long = System.currentTimeMillis()): Boolean =
        withContext(Dispatchers.IO) {
            db.runInTransaction(Callable { retryInsideTxn(db, messageId, now) })
        }

    private fun retryInsideTxn(db: AppDatabase, messageId: String, now: Long): Boolean {
        val message = db.messageDao().getByUuidBlocking(messageId) ?: return false
        if (!isEligible(message, now)) return false
        // The message's own id is the frame UUID, hex without dashes (MessageIds.outbound);
        // reusing it is what lets the peer recognise a copy that did arrive after all.
        val frameUuid = MessageIds.toFrameUuid(messageId) ?: return false
        db.pendingOutboundFrameDao().insertRetryBlocking(
            PendingOutboundFrameEntity(
                uuid = frameUuid,
                contact_id = message.contactId,
                frame_kind = PendingOutboundFrameEntity.FRAME_KIND_DATA,
                wrapped_frame = ByteArray(0),
                frame_hmac = ByteArray(0),
                created_at = now,
                payload_kind = MessagePayload.KIND_VOICE.toInt(),
                session_epoch = PendingOutboundFrameEntity.SESSION_UNKNOWN
            )
        )
        db.messageDao().markSendingBlocking(messageId)
        return true
    }
}
