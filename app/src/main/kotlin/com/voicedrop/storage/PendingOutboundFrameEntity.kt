package com.voicedrop.storage

import androidx.room.ColumnInfo
import androidx.room.Entity
import androidx.room.ForeignKey
import androidx.room.Index
import androidx.room.PrimaryKey

/**
 * Outbox row: persists an outbound DATA / RECEIPT / RESET frame between commit and authenticated
 * acknowledgement so a crash between "ratchet advanced" and "frame on the wire" is recoverable.
 * [com.voicedrop.network.OutboxScheduler] decides when it is sent,
 * [com.voicedrop.network.PendingOutboxReplay] sends it and gives it up.
 *
 * `frame_kind` mirrors the wire `frameKind` byte (overview §7) and is stored unencrypted so the
 * outbox can order and expire rows without unwrapping them.
 *
 * The serialized frame itself is wrapped under voicedrop_wrap_v2 + HMAC-bound per DR2 so DB-file
 * exfiltration leaks neither the in-AAD fingerprints / dhPub / chain positions nor the ciphertext.
 */
@Entity(
    tableName = "pending_outbound_frames",
    foreignKeys = [ForeignKey(
        entity = ContactEntity::class,
        parentColumns = ["id"],
        childColumns = ["contact_id"],
        onDelete = ForeignKey.CASCADE
    )],
    indices = [
        Index(value = ["contact_id", "created_at"]),
        Index(value = ["contact_id", "acked_uuid"])
    ]
)
data class PendingOutboundFrameEntity(
    @PrimaryKey val uuid: ByteArray,
    val contact_id: String,
    val frame_kind: Int,
    val wrapped_frame: ByteArray,
    val frame_hmac: ByteArray,
    val created_at: Long,
    val attempts: Int = 0,
    /**
     * Finding #2 / B1: for RECEIPT rows (frame_kind = FRAME_KIND_RECEIPT), the
     * 16-byte UUID of the inbound DATA frame this RECEIPT acknowledges. Null for
     * DATA / RESET rows. Lets the decrypt path query "is a RECEIPT for X already
     * pending?" without unwrapping the encrypted frame body.
     */
    val acked_uuid: ByteArray? = null,

    // --- Scheduling, resets and encrypting again (NEW in v8) ---

    /** The row is not sent before this time. 0 = due at once. */
    @ColumnInfo(defaultValue = "0")
    val next_attempt_at: Long = 0L,
    /** RESET rows only. */
    val reset_role: Int? = null,
    /**
     * `contacts.reset_epoch` when the frame was sealed. The peer can no longer open a
     * DATA or RECEIPT frame from another epoch. A DATA row of another epoch, also one
     * without a frame, is encrypted before it is sent.
     */
    @ColumnInfo(defaultValue = "$SESSION_UNKNOWN")
    val session_epoch: Int = SESSION_UNKNOWN,
    /** DATA rows: the [com.voicedrop.crypto.MessagePayload] kind, so the payload can be built again. */
    val payload_kind: Int? = null,
    /** DATA rows for PLAYED and DELETE: the message they refer to. */
    val target_uuid: ByteArray? = null
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is PendingOutboundFrameEntity) return false
        return uuid.contentEquals(other.uuid)
    }

    override fun hashCode(): Int = uuid.contentHashCode()

    companion object {
        const val FRAME_KIND_DATA = 0
        const val FRAME_KIND_RESET = 1
        const val FRAME_KIND_RECEIPT = 2

        /** Our own request for a reset. Kept until the peer's reply arrives. */
        const val RESET_ROLE_INITIATION = 0
        /** Our answer to the peer's request. Kept until the peer uses the new session. */
        const val RESET_ROLE_REPLY = 1

        /** Not sealed for any known session; must be encrypted before sending. */
        const val SESSION_UNKNOWN = -1
    }
}
