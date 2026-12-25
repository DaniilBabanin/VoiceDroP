package com.voicedrop.storage

import androidx.room.ColumnInfo
import androidx.room.Entity
import androidx.room.ForeignKey
import androidx.room.Index
import androidx.room.PrimaryKey

/**
 * Outbox row: persists an outbound DATA / RECEIPT / RESET frame between commit and authenticated
 * acknowledgement so a crash between "ratchet advanced" and "frame on the wire" is recoverable.
 * Replayed on startup and on `NetworkCallback.onAvailable`. See plan/08-dr/dr3-db-schema-v3.md §7.3
 * and dr11-outbox-and-receipt.md / dr15-reset-retransmit.md for replay policy and give-up caps.
 *
 * `frame_kind` mirrors the wire `frameKind` byte (overview §7) and is stored unencrypted so the
 * replay loop can apply per-kind retry/give-up caps without unwrapping every row.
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
    /** RESET rows only. Null on rows from version 7 whose role is not known yet. */
    val reset_role: Int? = null,
    /**
     * `contacts.reset_epoch` when the frame was sealed. The peer can no longer open a
     * DATA or RECEIPT frame from another epoch.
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
