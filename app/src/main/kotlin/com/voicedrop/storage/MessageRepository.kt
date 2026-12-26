package com.voicedrop.storage

import kotlinx.coroutines.flow.Flow
import java.io.File

class MessageRepository(
    private val contactDao: ContactDao,
    private val messageDao: MessageDao,
    private val pendingActionDao: PendingActionDao
) {
    // Contacts
    fun getAllContacts(): Flow<List<ContactEntity>> = contactDao.getAll()

    fun getAllContactsWithMeta(): Flow<List<ContactRowMeta>> = contactDao.getAllWithMeta()

    suspend fun getContact(id: String): ContactEntity? = contactDao.getById(id)

    suspend fun upsertContact(contact: ContactEntity) = contactDao.upsert(contact)

    suspend fun updateAutoDelete(contactId: String, autoDeleteAfterMs: Long): Int =
        contactDao.updateAutoDelete(contactId, autoDeleteAfterMs)

    suspend fun deleteContact(contact: ContactEntity) = contactDao.delete(contact)

    // Messages
    fun getMessages(contactId: String): Flow<List<MessageEntity>> =
        messageDao.getByContact(contactId)

    suspend fun insertMessage(message: MessageEntity) = messageDao.insert(message)

    suspend fun updateMessageState(uuid: String, state: Int) =
        messageDao.updateState(uuid, state)

    suspend fun updateMessageStateSent(uuid: String, state: Int, sentAt: Long) =
        messageDao.updateStateSent(uuid, state, sentAt)

    suspend fun updateMessageStateDelivered(uuid: String, state: Int, deliveredAt: Long) =
        messageDao.updateStateDelivered(uuid, state, deliveredAt)

    suspend fun updateTranscription(uuid: String, transcription: String) =
        messageDao.updateTranscription(uuid, transcription)

    suspend fun updateTransport(uuid: String, transport: TransportType) =
        messageDao.updateTransport(uuid, transport)

    suspend fun updateWaveformPeaks(uuid: String, peaks: ByteArray): Int =
        messageDao.updateWaveformPeaks(uuid, peaks)

    suspend fun getMessage(uuid: String): MessageEntity? = messageDao.getByUuid(uuid)

    suspend fun getMessagesForContact(contactId: String): List<MessageEntity> =
        messageDao.getByContactList(contactId)

    suspend fun getScheduledDeletes(now: Long): List<MessageEntity> =
        messageDao.getScheduledDeletes(now)

    suspend fun getExpiredOutbox(olderThanMs: Long): List<MessageEntity> =
        messageDao.getExpiredOutbox(olderThanMs)

    /** Rows still referencing [path] — used by the orphan-blob sweep. */
    suspend fun countReferencesToFile(path: String): Int =
        messageDao.countByEncryptedFilePath(path)

    /**
     * Hard-delete a message row and, if no other row references the same
     * on-disk opus file, secure-delete the file. The refcount makes fan-out
     * safe: N rows can share one file; only the last delete removes the bytes.
     *
     * Deletion removes the row outright — there is no soft-deleted, tombstone
     * state; the received-frame ledger already makes a late repeat of a
     * retracted or expired frame harmless on its own. Used by timed
     * deletion (AutoDeleteWorker) and by deleting a contact; a deletion by the
     * user goes through [com.voicedrop.network.MessageDeletion]. A
     * message deleted twice at once — the same row from two callers, or two
     * rows that share a file — never double-wipes or leaves an orphaned blob;
     * see [MessageDao.deleteAndCountRemaining].
     */
    suspend fun deleteMessageWithBlobCleanup(message: MessageEntity) {
        val path = message.encryptedFilePath
        val remaining = messageDao.deleteAndCountRemaining(message.uuid, path)
        if (path != null && remaining == 0) secureDeleteFile(File(path))
    }

    /**
     * Used by the contact-delete cascade: enumerate every message row for the
     * contact and hard-delete each via [deleteMessageWithBlobCleanup] so any
     * fanned-out opus files referenced by another contact's row are preserved.
     */
    suspend fun deleteAllMessagesForContactWithBlobCleanup(contactId: String) {
        val messages = messageDao.getByContactList(contactId)
        for (m in messages) deleteMessageWithBlobCleanup(m)
    }

    private fun secureDeleteFile(file: File) = secureDelete(file)

    companion object {
        /**
         * Best-effort secure delete: overwrite the existing bytes in place
         * (no truncation — FileOutputStream would O_TRUNC and free the original
         * blocks before any zeros are written), flush to disk, then delete.
         * On wear-leveled flash this is best-effort, not a guarantee.
         */
        fun secureDelete(file: File) {
            if (!file.exists()) return
            try {
                val length = file.length()
                if (length > 0) {
                    java.io.RandomAccessFile(file, "rwd").use { raf ->
                        raf.seek(0)
                        val zeros = ByteArray(minOf(length, 65536).toInt())
                        var remaining = length
                        while (remaining > 0) {
                            val toWrite = minOf(remaining, zeros.size.toLong()).toInt()
                            raf.write(zeros, 0, toWrite)
                            remaining -= toWrite
                        }
                    }
                }
            } finally {
                file.delete()
            }
        }
    }

    // Pending actions
    suspend fun insertPendingAction(action: PendingActionEntity): Long =
        pendingActionDao.insert(action)

    suspend fun deletePendingAction(id: Long) = pendingActionDao.deleteById(id)

    suspend fun getPendingActionsForContact(contactId: String): List<PendingActionEntity> =
        pendingActionDao.getByContact(contactId)

    suspend fun getAllPendingActions(): List<PendingActionEntity> =
        pendingActionDao.getAll()

    suspend fun getExpiredPendingActions(olderThanMs: Long): List<PendingActionEntity> =
        pendingActionDao.getExpired(olderThanMs)

    suspend fun incrementRetryCount(id: Long) = pendingActionDao.incrementRetry(id)
}
