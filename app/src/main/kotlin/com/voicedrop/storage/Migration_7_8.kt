package com.voicedrop.storage

import androidx.room.migration.Migration
import androidx.sqlite.db.SupportSQLiteDatabase
import com.voicedrop.util.MessageIds

/**
 * Message reliability (2026-12-25): the received-frame ledger, and what the outbox
 * needs to schedule each row, finish a reset and encrypt a row again.
 *
 * Version 7 state is converted as well, because its reset handling could leave a
 * contact that nothing would ever unblock.
 */
val Migration_7_8 = object : Migration(7, 8) {

    override fun migrate(db: SupportSQLiteDatabase) {
        createReceivedFrames(db)
        fillReceivedFrames(db)
        // Deletion now removes the row outright — no soft-deleted placeholder. A row
        // soft-deleted by an older version must disappear too, once its frame id is
        // safely in the ledger above (inbound soft deletes already nulled their path,
        // so there is no file to clean up here).
        db.execSQL("DELETE FROM messages WHERE state = ${MessageEntity.STATE_DELETED}")
        addOutboxColumns(db)
        db.execSQL("ALTER TABLE contacts ADD COLUMN reset_started_at INTEGER NOT NULL DEFAULT 0")
        assignResetRoles(db)
        settlePlayedMessages(db)
        // Placeholder rows for failed sends had a dashed id, which outbound lookups never match.
        db.execSQL(
            "UPDATE messages SET uuid = REPLACE(uuid, '-', '') " +
                "WHERE direction = ${MessageEntity.DIRECTION_OUTBOUND} AND LENGTH(uuid) = 36"
        )
    }

    private fun createReceivedFrames(db: SupportSQLiteDatabase) {
        db.execSQL(
            "CREATE TABLE IF NOT EXISTS received_frames (contact_id TEXT NOT NULL, frame_uuid BLOB NOT NULL, " +
                "received_at INTEGER NOT NULL, receipt_resends INTEGER NOT NULL DEFAULT 0, " +
                "PRIMARY KEY(contact_id, frame_uuid), " +
                "FOREIGN KEY(contact_id) REFERENCES contacts(id) ON UPDATE NO ACTION ON DELETE CASCADE)"
        )
        db.execSQL("CREATE INDEX IF NOT EXISTS index_received_frames_received_at ON received_frames (received_at)")
    }

    /** Messages received before the upgrade can still be sent again. In Kotlin, because SQLite's unhex() is too new. */
    private fun fillReceivedFrames(db: SupportSQLiteDatabase) {
        db.query(
            "SELECT uuid, contactId, CASE WHEN deliveredAt > 0 THEN deliveredAt ELSE createdAt END, receipt_resends " +
                "FROM messages WHERE direction = ${MessageEntity.DIRECTION_INBOUND}"
        ).use { cursor ->
            while (cursor.moveToNext()) {
                val frameUuid = MessageIds.toFrameUuid(cursor.getString(0)) ?: continue
                db.execSQL(
                    "INSERT OR IGNORE INTO received_frames (contact_id, frame_uuid, received_at, receipt_resends) " +
                        "VALUES (?, ?, ?, ?)",
                    arrayOf<Any>(cursor.getString(1), frameUuid, cursor.getLong(2), cursor.getInt(3))
                )
            }
        }
    }

    private fun addOutboxColumns(db: SupportSQLiteDatabase) {
        db.execSQL("ALTER TABLE pending_outbound_frames ADD COLUMN next_attempt_at INTEGER NOT NULL DEFAULT 0")
        db.execSQL("ALTER TABLE pending_outbound_frames ADD COLUMN reset_role INTEGER")
        db.execSQL(
            "ALTER TABLE pending_outbound_frames ADD COLUMN session_epoch INTEGER NOT NULL " +
                "DEFAULT ${PendingOutboundFrameEntity.SESSION_UNKNOWN}"
        )
        db.execSQL("ALTER TABLE pending_outbound_frames ADD COLUMN payload_kind INTEGER")
        db.execSQL("ALTER TABLE pending_outbound_frames ADD COLUMN target_uuid BLOB")
        // A contact that was never reset has had only one session.
        db.execSQL(
            "UPDATE pending_outbound_frames SET session_epoch = 0 " +
                "WHERE contact_id IN (SELECT id FROM contacts WHERE reset_epoch = 0)"
        )
        // Version 7 counted every try. For these kinds the number now selects how long to wait.
        db.execSQL(
            "UPDATE pending_outbound_frames SET attempts = 0 " +
                "WHERE frame_kind != ${PendingOutboundFrameEntity.FRAME_KIND_RECEIPT}"
        )
    }

    /**
     * An `active` prekey at the current epoch means the peer started this reset and we
     * accepted it. Version 7 then blocked sending until an acknowledgement that no
     * version ever sends. Any other reset row is our own request. Version 7 could also
     * queue replies while it was waiting, but it dropped every reset row after ten
     * minutes, so telling those apart is not worth opening the frames.
     */
    private fun assignResetRoles(db: SupportSQLiteDatabase) {
        val respondedToReset =
            "SELECT c.id FROM contacts c JOIN prekey_epochs p ON p.contact_id = c.id AND p.epoch = c.reset_epoch " +
                "WHERE c.reset_epoch > 0 AND p.status = '${PrekeyEpochEntity.STATUS_ACTIVE}'"
        db.execSQL(
            "UPDATE pending_outbound_frames SET reset_role = ${PendingOutboundFrameEntity.RESET_ROLE_REPLY} " +
                "WHERE frame_kind = ${PendingOutboundFrameEntity.FRAME_KIND_RESET} AND contact_id IN ($respondedToReset)"
        )
        db.execSQL(
            "UPDATE pending_outbound_frames SET reset_role = ${PendingOutboundFrameEntity.RESET_ROLE_INITIATION} " +
                "WHERE frame_kind = ${PendingOutboundFrameEntity.FRAME_KIND_RESET} AND reset_role IS NULL"
        )
        db.execSQL("UPDATE contacts SET expecting_ack = 0 WHERE expecting_ack != 0 AND id IN ($respondedToReset)")
    }

    /** A played message was delivered, whether or not its receipt arrived. */
    private fun settlePlayedMessages(db: SupportSQLiteDatabase) {
        val played = "direction = ${MessageEntity.DIRECTION_OUTBOUND} AND state = ${MessageEntity.STATE_PLAYED}"
        db.execSQL("UPDATE messages SET delivery_state = ${MessageEntity.DELIVERY_DELIVERED} WHERE $played")
        db.execSQL(
            "DELETE FROM pending_outbound_frames WHERE frame_kind = ${PendingOutboundFrameEntity.FRAME_KIND_DATA} " +
                "AND LOWER(HEX(uuid)) IN (SELECT uuid FROM messages WHERE $played)"
        )
    }
}
