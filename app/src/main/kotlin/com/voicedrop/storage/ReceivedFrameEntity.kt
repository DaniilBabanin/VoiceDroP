package com.voicedrop.storage

import androidx.room.ColumnInfo
import androidx.room.Dao
import androidx.room.Entity
import androidx.room.ForeignKey
import androidx.room.Index
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.Query

/**
 * One row per DATA or RECEIPT frame that was opened, written in the receive
 * transaction. It recognizes a repeated frame even when no message row exists:
 * HELLO, PLAYED and DELETE never have one, and a voice message can be deleted, even
 * before it arrives.
 *
 * Must outlive every way a frame can arrive again, see [RETENTION_MS].
 */
@Entity(
    tableName = "received_frames",
    primaryKeys = ["contact_id", "frame_uuid"],
    foreignKeys = [ForeignKey(
        entity = ContactEntity::class,
        parentColumns = ["id"],
        childColumns = ["contact_id"],
        onDelete = ForeignKey.CASCADE
    )],
    indices = [Index("received_at")]
)
class ReceivedFrameEntity(
    val contact_id: String,
    val frame_uuid: ByteArray,
    val received_at: Long,
    /** Receipts sent again for the last copy that was opened, see [OutboxMaintenance.RECEIPT_RESEND_CAP]. */
    @ColumnInfo(defaultValue = "0")
    val receipt_resends: Int = 0
) {
    companion object {
        /**
         * A sender may offer manual retry until a message is 60 days old, keeps that
         * retry for 30 days, and the relay stores an upload for 7 days plus a sweep
         * interval of 6 hours. 100 days covers those 97.25 days (2026-12-25).
         */
        const val RETENTION_MS = 100L * 24 * 60 * 60 * 1000
    }
}

@Dao
interface ReceivedFrameDao {

    @Insert
    fun insert(row: ReceivedFrameEntity)

    /** For a message that was deleted before it arrived, see [com.voicedrop.network.MessageDeletion]. */
    @Insert(onConflict = OnConflictStrategy.IGNORE)
    fun insertIfAbsent(row: ReceivedFrameEntity)

    @Query("SELECT * FROM received_frames WHERE contact_id = :contactId AND frame_uuid = :frameUuid")
    fun find(contactId: String, frameUuid: ByteArray): ReceivedFrameEntity?

    @Query(
        "UPDATE received_frames SET receipt_resends = :resends " +
            "WHERE contact_id = :contactId AND frame_uuid = :frameUuid"
    )
    fun setReceiptResends(contactId: String, frameUuid: ByteArray, resends: Int): Int

    @Query("DELETE FROM received_frames WHERE received_at < :before")
    suspend fun deleteOlderThan(before: Long): Int
}
