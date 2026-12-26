package com.voicedrop.storage

import androidx.room.Dao
import androidx.room.Insert
import androidx.room.Query
import androidx.room.Transaction
import kotlinx.coroutines.flow.Flow

@Dao
interface MessageDao {
    @Insert
    suspend fun insert(message: MessageEntity)

    /** For the ratchet transactions, which cannot call suspend functions. */
    @Insert
    fun insertBlocking(message: MessageEntity)

    @Query("UPDATE messages SET state = :state WHERE uuid = :uuid")
    suspend fun updateState(uuid: String, state: Int)

    @Query("UPDATE messages SET state = :state, sentAt = :sentAt WHERE uuid = :uuid")
    suspend fun updateStateSent(uuid: String, state: Int, sentAt: Long)

    @Query("UPDATE messages SET state = :state, deliveredAt = :deliveredAt WHERE uuid = :uuid")
    suspend fun updateStateDelivered(uuid: String, state: Int, deliveredAt: Long)

    /**
     * The peer confirmed that it received this message. That is the last word: it also
     * corrects a message we had given up on. The earliest delivery time is kept.
     */
    @Query(
        "UPDATE messages SET delivery_state = ${MessageEntity.DELIVERY_DELIVERED}, " +
            "deliveredAt = CASE WHEN deliveredAt = 0 THEN :deliveredAt ELSE deliveredAt END " +
            "WHERE uuid = :uuid AND contactId = :contactId " +
            "AND direction = ${MessageEntity.DIRECTION_OUTBOUND} " +
            "AND delivery_state != ${MessageEntity.DELIVERY_DELIVERED}"
    )
    fun markDeliveredBlocking(uuid: String, contactId: String, deliveredAt: Long): Int

    /**
     * DR11 §8.6 — outbox give-up path for DATA marks the sender-side message as
     * GAVE_UP (terminal). UI surfaces the per-message red dot + retry button.
     * Idempotent under the same PENDING guard.
     */
    @Query(
        "UPDATE messages SET delivery_state = ${MessageEntity.DELIVERY_GAVE_UP} " +
            "WHERE uuid = :uuid AND delivery_state = ${MessageEntity.DELIVERY_PENDING}"
    )
    fun markGaveUpBlocking(uuid: String): Int

    /** The relay refused the frame for its size. */
    @Query(
        "UPDATE messages SET delivery_state = ${MessageEntity.DELIVERY_TOO_LARGE} " +
            "WHERE uuid = :uuid AND delivery_state = ${MessageEntity.DELIVERY_PENDING}"
    )
    fun markTooLargeBlocking(uuid: String): Int

    /** [com.voicedrop.ui.ManualRetry] queued the message again; show it as sending, as at first send. */
    @Query(
        "UPDATE messages SET state = ${MessageEntity.STATE_SENT}, " +
            "delivery_state = ${MessageEntity.DELIVERY_PENDING} WHERE uuid = :uuid"
    )
    fun markSendingBlocking(uuid: String): Int

    /**
     * Played-receipt (spec `16-played-receipt.md` §2). The guards keep a peer from
     * changing inbound rows, messages sent to someone else, or a deleted or never sent
     * message. A played message was delivered, so its delivery is settled here too.
     */
    @Query(
        "UPDATE messages SET state = ${MessageEntity.STATE_PLAYED}, " +
            "delivery_state = ${MessageEntity.DELIVERY_DELIVERED}, " +
            "deliveredAt = CASE WHEN deliveredAt = 0 THEN :playedAt ELSE deliveredAt END " +
            "WHERE uuid = :uuid AND contactId = :contactId " +
            "AND direction = ${MessageEntity.DIRECTION_OUTBOUND} " +
            "AND state IN (${MessageEntity.STATE_SENT}, ${MessageEntity.STATE_DELIVERED})"
    )
    fun markPlayedBlocking(uuid: String, contactId: String, playedAt: Long): Int

    @Query("UPDATE messages SET transcription = :transcription WHERE uuid = :uuid")
    suspend fun updateTranscription(uuid: String, transcription: String)

    @Query("UPDATE messages SET transport = :transport WHERE uuid = :uuid")
    suspend fun updateTransport(uuid: String, transport: TransportType)

    @Query("SELECT * FROM messages WHERE contactId = :contactId ORDER BY createdAt ASC")
    fun getByContact(contactId: String): Flow<List<MessageEntity>>

    @Query("SELECT * FROM messages WHERE scheduledDeleteAt > 0 AND scheduledDeleteAt <= :now AND state != ${MessageEntity.STATE_DELETED}")
    suspend fun getScheduledDeletes(now: Long): List<MessageEntity>

    @Query("SELECT * FROM messages WHERE state = ${MessageEntity.STATE_OUTBOX} AND createdAt < :olderThanMs")
    suspend fun getExpiredOutbox(olderThanMs: Long): List<MessageEntity>

    @Query("SELECT * FROM messages WHERE uuid = :uuid")
    fun getByUuidBlocking(uuid: String): MessageEntity?

    @Query("SELECT EXISTS(SELECT 1 FROM messages WHERE uuid = :uuid)")
    fun existsBlocking(uuid: String): Boolean

    @Query("SELECT * FROM messages WHERE uuid = :uuid")
    suspend fun getByUuid(uuid: String): MessageEntity?

    @Query("SELECT * FROM messages WHERE contactId = :contactId")
    suspend fun getByContactList(contactId: String): List<MessageEntity>

    @Query("SELECT COUNT(*) FROM messages WHERE encryptedFilePath = :path")
    suspend fun countByEncryptedFilePath(path: String): Int

    /** Restricted to [contactId]: a contact may only name messages of their own conversation. */
    @Query("SELECT * FROM messages WHERE contactId = :contactId AND uuid IN (:messageIds)")
    fun findInConversationBlocking(contactId: String, messageIds: List<String>): List<MessageEntity>

    @Query("SELECT COUNT(*) FROM messages WHERE encryptedFilePath = :path")
    fun countByEncryptedFilePathBlocking(path: String): Int

    @Query("DELETE FROM messages WHERE uuid = :uuid")
    suspend fun deleteByUuid(uuid: String): Int

    @Query("DELETE FROM messages WHERE uuid = :uuid")
    fun deleteByUuidBlocking(uuid: String): Int

    /**
     * Deletes [uuid] and, in the same transaction, counts what is left at [path] — so
     * two concurrent deletes of rows sharing one file can never both see "nothing left"
     * and both wipe it (or both see "something left" and neither does): SQLite's writer
     * lock serializes the two transactions, so whichever runs second always sees the
     * first one's delete already applied. -1 means this call deleted nothing (someone
     * else already removed [uuid]) — the caller must not touch the file on its account.
     */
    @Transaction
    suspend fun deleteAndCountRemaining(uuid: String, path: String?): Int {
        if (deleteByUuid(uuid) == 0) return -1
        return if (path == null) 0 else countByEncryptedFilePath(path)
    }

    /**
     * §D — lazy backfill of cached waveform peaks on first playback. The
     * `waveformPeaks IS NULL` guard makes the update idempotent against
     * concurrent playbacks (only the first writer wins; the rest no-op).
     */
    @Query("UPDATE messages SET waveformPeaks = :peaks WHERE uuid = :uuid AND waveformPeaks IS NULL")
    suspend fun updateWaveformPeaks(uuid: String, peaks: ByteArray): Int
}
