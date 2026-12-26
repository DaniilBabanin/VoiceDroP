package com.voicedrop.network

import com.voicedrop.crypto.MessagePayload
import com.voicedrop.storage.AppDatabase
import com.voicedrop.storage.MessageEntity
import com.voicedrop.storage.PendingOutboundFrameEntity
import com.voicedrop.storage.ReceivedFrameEntity
import com.voicedrop.storage.SharedAudio
import com.voicedrop.util.MessageIds
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.File
import java.util.UUID
import java.util.concurrent.Callable

/**
 * Deletes a message on both phones. Either person may do it, whoever sent the message
 * (decided by the owner, 2026-12-26).
 */
object MessageDeletion {

    /**
     * Deletes [messageId] here and queues a request for the other phone, in one
     * transaction. The request waits in the outbox like a voice message, so the other
     * phone may be offline. The caller wakes the outbox after this returns true. False
     * when the message is already gone.
     */
    suspend fun deleteOnBothPhones(
        db: AppDatabase,
        messageId: String,
        now: Long = System.currentTimeMillis()
    ): Boolean = withContext(Dispatchers.IO) {
        val unusedAudio = db.runInTransaction(Callable {
            val message = db.messageDao().getByUuidBlocking(messageId) ?: return@Callable null
            val frameUuid = MessageIds.toFrameUuid(messageId)
            // An undeliverable message was never encrypted, so the other phone cannot have it.
            if (frameUuid != null && message.state != MessageEntity.STATE_UNDELIVERABLE) {
                db.pendingOutboundFrameDao().insertBlocking(requestFor(message.contactId, frameUuid, now))
            }
            deleteInsideTxn(db, message)
        }) ?: return@withContext false
        unusedAudio.forEach { SharedAudio.eraseIfUnused(db.messageDao(), it) }
        true
    }

    /**
     * Applies the request of [contactId] to delete the message sent as [frameUuid], by
     * either of us. Returns what was deleted; after the commit, the caller passes the audio
     * to [SharedAudio.eraseIfUnused].
     */
    fun applyRequestInsideTxn(db: AppDatabase, contactId: String, frameUuid: ByteArray, now: Long): Deleted {
        val messages = db.messageDao().findInConversationBlocking(
            contactId, listOf(MessageIds.inbound(frameUuid), MessageIds.outbound(frameUuid))
        )
        if (messages.isEmpty()) {
            // The request can overtake the message, for example when only the message went
            // through the relay. Recorded as received, it is not shown when it arrives.
            db.receivedFrameDao().insertIfAbsent(ReceivedFrameEntity(contactId, frameUuid, received_at = now))
        }
        return Deleted(messages.map { it.uuid }, messages.flatMap { deleteInsideTxn(db, it) })
    }

    class Deleted(val messageIds: List<String>, val unusedAudio: List<File>)

    /** Returns the audio file, unless a message to someone else still uses it. */
    private fun deleteInsideTxn(db: AppDatabase, message: MessageEntity): List<File> {
        db.messageDao().deleteByUuidBlocking(message.uuid)
        // Not worth sending any more.
        MessageIds.toFrameUuid(message.uuid)?.let {
            db.pendingOutboundFrameDao().deleteDataRowBlocking(message.contactId, it)
        }
        val path = message.encryptedFilePath ?: return emptyList()
        return if (db.messageDao().countByEncryptedFilePathBlocking(path) == 0) listOf(File(path)) else emptyList()
    }

    /** Without a frame: the outbox encrypts it as soon as the session allows. */
    private fun requestFor(contactId: String, frameUuid: ByteArray, now: Long) = PendingOutboundFrameEntity(
        uuid = MessageIds.toBytes(UUID.randomUUID()),
        contact_id = contactId,
        frame_kind = PendingOutboundFrameEntity.FRAME_KIND_DATA,
        wrapped_frame = ByteArray(0),
        frame_hmac = ByteArray(0),
        created_at = now,
        payload_kind = MessagePayload.KIND_DELETE.toInt(),
        target_uuid = frameUuid,
        session_epoch = PendingOutboundFrameEntity.SESSION_UNKNOWN
    )
}
