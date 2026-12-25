package com.voicedrop.storage

import androidx.room.Dao
import androidx.room.Delete
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.Query
import androidx.room.Update

/**
 * Outbox DAO. The send, receive and reset paths insert; the outbox pass
 * ([com.voicedrop.network.PendingOutboxReplay]) reads and schedules; a RECEIPT from
 * the peer deletes DATA rows.
 *
 * `attempts` belongs to the outbox pass. For DATA and RESET it counts handovers to the
 * peer or the relay and selects the next interval. For RECEIPT it counts failed tries.
 */
@Dao
interface PendingOutboundFrameDao {

    @Insert
    suspend fun insert(row: PendingOutboundFrameEntity)

    @Insert
    fun insertBlocking(row: PendingOutboundFrameEntity)

    /**
     * Manual retry re-queues the message's own frame UUID ([com.voicedrop.ui.ManualRetry]).
     * A leftover row from an earlier retry of the same message is left in place.
     */
    @Insert(onConflict = OnConflictStrategy.IGNORE)
    fun insertRetryBlocking(row: PendingOutboundFrameEntity)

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

    /** A RECEIPT could not be handed over. */
    @Query(
        "UPDATE pending_outbound_frames SET attempts = attempts + 1 " +
            "WHERE uuid = :uuid AND frame_kind = ${PendingOutboundFrameEntity.FRAME_KIND_RECEIPT}"
    )
    fun countFailedReceiptBlocking(uuid: ByteArray): Int

    /**
     * The frame sealed for [sessionEpoch] was handed over. Changes nothing when a reset
     * marked the row for sealing in the meantime: that row stays due.
     */
    @Query(
        "UPDATE pending_outbound_frames SET attempts = attempts + 1, next_attempt_at = :nextAttemptAt " +
            "WHERE uuid = :uuid AND session_epoch = :sessionEpoch"
    )
    fun recordHandoverBlocking(uuid: ByteArray, sessionEpoch: Int, nextAttemptAt: Long): Int

    @Query("UPDATE pending_outbound_frames SET next_attempt_at = :until WHERE uuid = :uuid")
    fun postponeRowBlocking(uuid: ByteArray, until: Long): Int

    /**
     * [contactId] cannot be reached before [until]. Rows that wait for a session
     * ([canSeal] false) were not tried and stay due.
     */
    @Query(
        "UPDATE pending_outbound_frames SET next_attempt_at = :until " +
            "WHERE contact_id = :contactId AND next_attempt_at < :until AND $SENDABLE"
    )
    fun postponeContactBlocking(contactId: String, until: Long, sessionEpoch: Int, canSeal: Boolean): Int

    /** Makes the rows of [contactId] due that would be tried by [horizon] anyway. */
    @Query(
        "UPDATE pending_outbound_frames SET next_attempt_at = 0 " +
            "WHERE contact_id = :contactId AND next_attempt_at <= :horizon"
    )
    fun bringForwardBlocking(contactId: String, horizon: Long): Int

    /**
     * The session changed, so the peer can open no queued frame any more. DATA rows are
     * encrypted again by the outbox pass, with the same UUID.
     */
    @Query(
        "UPDATE pending_outbound_frames SET session_epoch = ${PendingOutboundFrameEntity.SESSION_UNKNOWN}, " +
            "next_attempt_at = 0, attempts = 0 " +
            "WHERE contact_id = :contactId AND frame_kind = ${PendingOutboundFrameEntity.FRAME_KIND_DATA}"
    )
    fun markDataForSealingBlocking(contactId: String): Int

    /** A greeting belongs to one session. Encrypting it again would only repeat it. */
    @Query("DELETE FROM pending_outbound_frames WHERE contact_id = :contactId AND payload_kind = :payloadKind")
    fun deletePayloadKindBlocking(contactId: String, payloadKind: Int): Int

    @Query("DELETE FROM pending_outbound_frames WHERE contact_id = :contactId AND frame_kind = :frameKind")
    fun deleteKindBlocking(contactId: String, frameKind: Int): Int

    @Query("DELETE FROM pending_outbound_frames WHERE contact_id = :contactId AND reset_role = :resetRole")
    fun deleteResetRoleBlocking(contactId: String, resetRole: Int): Int

    /** Sends the queued RESET of this role again, now. 0 when there is none. */
    @Query(
        "UPDATE pending_outbound_frames SET next_attempt_at = 0 " +
            "WHERE contact_id = :contactId AND reset_role = :resetRole"
    )
    fun makeResetDueBlocking(contactId: String, resetRole: Int): Int

    /** Whether our own reset request is still queued, see [com.voicedrop.crypto.shouldOfferRePairing]. */
    @Query(
        "SELECT EXISTS(SELECT 1 FROM pending_outbound_frames WHERE contact_id = :contactId " +
            "AND reset_role = ${PendingOutboundFrameEntity.RESET_ROLE_INITIATION})"
    )
    suspend fun hasQueuedResetRequest(contactId: String): Boolean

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
     * The rows of a contact in send order, without their frames. A frame can be larger
     * than Android's 2 MB cursor window, so selecting it here would throw and take the
     * whole list down. Read it with [readWrappedFrameBlocking].
     */
    @Query("SELECT $HEADER_COLUMNS FROM pending_outbound_frames WHERE contact_id = :contactId ORDER BY $SEND_ORDER")
    fun getHeadersBlocking(contactId: String): List<OutboxRowHeader>

    /**
     * The next row to send. A time after [latest] can only come from a clock that was
     * set back since, so it counts as due.
     */
    @Query(
        "SELECT $HEADER_COLUMNS FROM pending_outbound_frames " +
            "WHERE contact_id = :contactId AND (next_attempt_at <= :now OR next_attempt_at > :latest) AND $SENDABLE " +
            "ORDER BY $SEND_ORDER LIMIT 1"
    )
    fun nextDueBlocking(
        contactId: String, now: Long, latest: Long, sessionEpoch: Int, canSeal: Boolean
    ): OutboxRowHeader?

    @Query("SELECT DISTINCT contact_id FROM pending_outbound_frames")
    fun contactsWithRowsBlocking(): List<String>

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

        const val HEADER_COLUMNS = "uuid, contact_id, frame_kind, frame_hmac, created_at, attempts, " +
            "next_attempt_at, session_epoch, payload_kind, target_uuid, LENGTH(wrapped_frame) AS wrapped_frame_size"

        /** A reset comes first: without it the peer cannot read the rest. */
        const val SEND_ORDER = "CASE frame_kind WHEN ${PendingOutboundFrameEntity.FRAME_KIND_RESET} THEN 0 " +
            "WHEN ${PendingOutboundFrameEntity.FRAME_KIND_RECEIPT} THEN 1 ELSE 2 END, created_at"

        /** Not a message that waits for a session it can be encrypted for. */
        const val SENDABLE = "(:canSeal OR frame_kind != ${PendingOutboundFrameEntity.FRAME_KIND_DATA} " +
            "OR session_epoch = :sessionEpoch)"
    }
}

/** An outbox row without its frame. See [PendingOutboundFrameDao.getHeadersBlocking]. */
class OutboxRowHeader(
    val uuid: ByteArray,
    val contact_id: String,
    val frame_kind: Int,
    val frame_hmac: ByteArray,
    val created_at: Long,
    val attempts: Int,
    val next_attempt_at: Long,
    val session_epoch: Int,
    val payload_kind: Int?,
    val target_uuid: ByteArray?,
    val wrapped_frame_size: Int
)
