package com.voicedrop.storage

import androidx.room.Dao
import androidx.room.Delete
import androidx.room.Insert
import androidx.room.Query
import androidx.room.Update

/**
 * Outbox DAO. The encrypt path ([dr7]) inserts; the replay worker ([dr11])
 * reads, increments `attempts`, and deletes on RECEIPT.
 *
 * `attempts` increments are owned by the replay worker, not by encrypt — a row
 * is born with `attempts=0` and stays until a RECEIPT lands or per-kind give-up
 * caps fire ([dr11] §6.6).
 */
@Dao
interface PendingOutboundFrameDao {

    @Insert
    suspend fun insert(row: PendingOutboundFrameEntity)

    @Insert
    fun insertBlocking(row: PendingOutboundFrameEntity)

    @Update
    suspend fun update(row: PendingOutboundFrameEntity)

    @Delete
    suspend fun delete(row: PendingOutboundFrameEntity)

    @Query("DELETE FROM pending_outbound_frames WHERE uuid = :uuid")
    suspend fun deleteByUuid(uuid: ByteArray)

    @Query("DELETE FROM pending_outbound_frames WHERE uuid = :uuid")
    fun deleteByUuidBlocking(uuid: ByteArray): Int

    /** The peer [contactId] confirmed a DATA frame. Its word counts for nothing else. */
    @Query(
        "DELETE FROM pending_outbound_frames WHERE uuid = :uuid AND contact_id = :contactId " +
            "AND frame_kind = ${PendingOutboundFrameEntity.FRAME_KIND_DATA}"
    )
    fun deleteDataRowBlocking(contactId: String, uuid: ByteArray): Int

    @Query("UPDATE pending_outbound_frames SET attempts = attempts + 1 WHERE uuid = :uuid")
    fun incrementAttemptsBlocking(uuid: ByteArray): Int

    @Query(
        "UPDATE pending_outbound_frames SET wrapped_frame = :wrappedFrame, frame_hmac = :frameHmac, " +
            "session_epoch = :sessionEpoch WHERE uuid = :uuid"
    )
    fun replaceFrameBlocking(uuid: ByteArray, wrappedFrame: ByteArray, frameHmac: ByteArray, sessionEpoch: Int): Int

    @Query("SELECT * FROM pending_outbound_frames WHERE uuid = :uuid LIMIT 1")
    suspend fun getByUuid(uuid: ByteArray): PendingOutboundFrameEntity?

    @Query("SELECT * FROM pending_outbound_frames WHERE contact_id = :contactId ORDER BY created_at ASC")
    suspend fun getByContact(contactId: String): List<PendingOutboundFrameEntity>

    @Query("SELECT * FROM pending_outbound_frames ORDER BY created_at ASC")
    suspend fun getAll(): List<PendingOutboundFrameEntity>

    /**
     * Every row in send order, without its frame. A frame can be larger than
     * Android's 2 MB cursor window, so selecting it here would throw and take the
     * whole list down. Read it with [readWrappedFrameBlocking].
     */
    @Query(
        "SELECT uuid, contact_id, frame_kind, frame_hmac, created_at, attempts, " +
            "LENGTH(wrapped_frame) AS wrapped_frame_size " +
            "FROM pending_outbound_frames ORDER BY created_at ASC"
    )
    fun getAllHeadersBlocking(): List<OutboxRowHeader>

    /** [offset] is 1-based, as in SQL. */
    @Query("SELECT SUBSTR(wrapped_frame, :offset, :length) FROM pending_outbound_frames WHERE uuid = :uuid")
    fun readWrappedFrameChunkBlocking(uuid: ByteArray, offset: Int, length: Int): ByteArray?

    /** The wrapped frame of [row], or null when the row was deleted in the meantime. */
    fun readWrappedFrameBlocking(row: OutboxRowHeader): ByteArray? {
        val frame = ByteArray(row.wrapped_frame_size)
        var position = 0
        while (position < frame.size) {
            val chunk = readWrappedFrameChunkBlocking(row.uuid, position + 1, FRAME_CHUNK_BYTES)
            if (chunk == null || chunk.isEmpty()) return null
            chunk.copyInto(frame, position)
            position += chunk.size
        }
        return frame
    }

    @Query("SELECT COUNT(*) FROM pending_outbound_frames WHERE contact_id = :contactId")
    suspend fun countForContact(contactId: String): Int

    /**
     * B1 idempotency: true iff a RECEIPT row acking [ackedUuid] is already queued
     * for [contactId]. Blocking — runs inside the decrypt-path transaction.
     */
    @Query(
        "SELECT EXISTS(SELECT 1 FROM pending_outbound_frames " +
            "WHERE contact_id = :contactId " +
            "AND frame_kind = ${PendingOutboundFrameEntity.FRAME_KIND_RECEIPT} " +
            "AND acked_uuid = :ackedUuid)"
    )
    fun existsPendingReceiptForAckedBlocking(contactId: String, ackedUuid: ByteArray): Boolean

    /**
     * B2 backstop: number of pending RECEIPT rows for [contactId]. Blocking —
     * runs inside the decrypt-path transaction.
     */
    @Query(
        "SELECT COUNT(*) FROM pending_outbound_frames " +
            "WHERE contact_id = :contactId " +
            "AND frame_kind = ${PendingOutboundFrameEntity.FRAME_KIND_RECEIPT}"
    )
    fun countPendingReceiptsForContactBlocking(contactId: String): Int

    private companion object {
        /** Well below the 2 MB cursor window. */
        const val FRAME_CHUNK_BYTES = 512 * 1024
    }
}

/** An outbox row without its frame. See [PendingOutboundFrameDao.getAllHeadersBlocking]. */
class OutboxRowHeader(
    val uuid: ByteArray,
    val contact_id: String,
    val frame_kind: Int,
    val frame_hmac: ByteArray,
    val created_at: Long,
    val attempts: Int,
    val wrapped_frame_size: Int
)
