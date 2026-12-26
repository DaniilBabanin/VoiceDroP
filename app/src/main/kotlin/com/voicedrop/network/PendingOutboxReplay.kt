package com.voicedrop.network

import android.util.Log
import com.voicedrop.crypto.ContactMutexRegistry
import com.voicedrop.crypto.FrameTooLarge
import com.voicedrop.crypto.MessagePayload
import com.voicedrop.crypto.RatchetSealer
import com.voicedrop.crypto.WrapHmacMismatch
import com.voicedrop.crypto.WrapMac
import com.voicedrop.storage.AppDatabase
import com.voicedrop.storage.ContactEntity
import com.voicedrop.storage.MessageEntity
import com.voicedrop.storage.OutboxRowHeader
import com.voicedrop.storage.PendingOutboundFrameEntity
import com.voicedrop.util.MessageIds
import com.voicedrop.util.bytesToHex
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import java.io.File
import java.util.concurrent.Callable

/**
 * Sends what is due in the outbox (`pending_outbound_frames`) of one contact, and writes
 * down when to try each row again. [OutboxScheduler] decides when to run it, never twice
 * at once for the same contact.
 *
 * What ends a row:
 *
 *   | kind    | done when                             | given up after              |
 *   |---------|---------------------------------------|-----------------------------|
 *   | DATA    | the peer's RECEIPT or PLAYED arrives  | 30 days                     |
 *   | RESET   | the peer answers, see `ResetReceive`  | 30 days                     |
 *   | RECEIPT | it was handed over                    | 10 failed tries, or 7 days  |
 *
 * Every row expires by age, so an offline phone alone never costs a message. A lost
 * RECEIPT costs nothing either: the peer sends its message again and gets a new one.
 *
 * A stored frame is sent as it is. Only DATA of an earlier session (see
 * `session_epoch`), or without a frame, is encrypted first, from the stored audio and
 * with the same UUID, as soon as the session can send.
 */
class PendingOutboxReplay(
    private val db: AppDatabase,
    private val wrapMac: WrapMac,
    private val sealer: RatchetSealer,
    private val transmit: suspend (contactId: String, frame: ByteArray) -> Handover,
    private val clock: () -> Long = { System.currentTimeMillis() },
    private val eventLog: (String) -> Unit = ::defaultLog,
    private val dispatcher: CoroutineDispatcher = Dispatchers.IO
) {

    /**
     * [reached]: whether the last frame could be handed over, or null when none was tried.
     * [nextAttemptAt]: when the next row is due or expires, or null when nothing is queued.
     */
    class Pass(val reached: Boolean?, val nextAttemptAt: Long?)

    /**
     * Tries every due row of [contactId] once: resets, then receipts, then messages.
     * When the contact cannot be reached, the pass ends and nothing is tried again for
     * [retryDelayMs]. An error in one row postpones only that row.
     */
    suspend fun sendDue(contactId: String, retryDelayMs: Long): Pass {
        giveUpExpired(contactId)
        var reached: Boolean? = null
        while (reached != false) {
            val contact = io { db.contactDao().getByIdBlocking(contactId) } ?: break
            val row = io { nextDueRow(contact) } ?: break
            // Sending the rows before this one may have taken a while.
            if (giveUpIfExpired(row)) continue
            try {
                if (needsSealing(row, contact)) {
                    prepare(row) // it stays due, so the next turn sends it
                } else {
                    reached = send(row) ?: reached
                }
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                log("error", row, "err=${e::class.simpleName}")
                io { db.pendingOutboundFrameDao().postponeRowBlocking(row.uuid, clock() + ERROR_DELAY_MS) }
            }
            if (reached == false) postponeContact(contact, retryDelayMs)
        }
        return Pass(reached, nextAttemptAt(contactId))
    }

    private fun nextDueRow(contact: ContactEntity): OutboxRowHeader? {
        val now = clock()
        return db.pendingOutboundFrameDao().nextDueBlocking(
            contact.id, now, latest = now + LONGEST_INTERVAL_MS, contact.reset_epoch, RatchetSealer.canSend(contact)
        )
    }

    /** Contacts with anything queued. */
    suspend fun contactsWithRows(): List<String> = io { db.pendingOutboundFrameDao().contactsWithRowsBlocking() }

    /** Makes the rows of [contactId] due that wait no longer than [withinMs]. */
    suspend fun bringForward(contactId: String, withinMs: Long) {
        io { db.pendingOutboundFrameDao().bringForwardBlocking(contactId, clock() + withinMs) }
    }

    /**
     * RESET frames are not part of a session: our reply to an older request stays useful
     * while we ask for a new one, see ResetReceive.
     */
    private fun needsSealing(row: OutboxRowHeader, contact: ContactEntity): Boolean =
        row.session_epoch != contact.reset_epoch && row.frame_kind != PendingOutboundFrameEntity.FRAME_KIND_RESET

    /** Encrypts a message for the current session. A receipt is not worth it, see above. */
    private suspend fun prepare(row: OutboxRowHeader) {
        if (row.frame_kind == PendingOutboundFrameEntity.FRAME_KIND_RECEIPT) giveUp(row, "old_session") else sealAgain(row)
    }

    /** Whether the contact could be reached, or null when there was nothing to send. */
    private suspend fun send(row: OutboxRowHeader): Boolean? {
        val frame = readFrame(row) ?: return null
        when (val handover = transmit(row.contact_id, frame)) {
            Handover.DIRECT -> recordHandover(row, handover, DIRECT_INTERVALS_MS)
            Handover.RELAY -> recordHandover(row, handover, RELAY_INTERVALS_MS)
            Handover.TOO_LARGE -> giveUp(row, "too_large", db.messageDao()::markTooLargeBlocking)
            Handover.NONE -> {
                log("unreachable", row)
                io { db.pendingOutboundFrameDao().countFailedReceiptBlocking(row.uuid) }
                return false
            }
        }
        return true
    }

    private suspend fun recordHandover(row: OutboxRowHeader, handover: Handover, intervalsMs: LongArray) {
        log("sent", row, "via=$handover")
        io {
            val outbox = db.pendingOutboundFrameDao()
            if (row.frame_kind == PendingOutboundFrameEntity.FRAME_KIND_RECEIPT) {
                outbox.deleteByUuidBlocking(row.uuid)
            } else {
                val interval = intervalsMs[row.attempts.coerceAtMost(intervalsMs.lastIndex)]
                outbox.recordHandoverBlocking(row.uuid, row.session_epoch, clock() + interval)
            }
        }
    }

    private suspend fun postponeContact(contact: ContactEntity, delayMs: Long) = io {
        db.pendingOutboundFrameDao().postponeContactBlocking(
            contact.id, clock() + delayMs, contact.reset_epoch, RatchetSealer.canSend(contact)
        )
    }

    /** The stored frame, or null when the row is gone or was damaged. */
    private suspend fun readFrame(row: OutboxRowHeader): ByteArray? = try {
        io {
            db.pendingOutboundFrameDao().readWrappedFrameBlocking(row)?.let { wrappedFrame ->
                wrapMac.unwrapAndVerify(RatchetSealer.COL_WRAPPED_FRAME, row.uuid, wrappedFrame, row.frame_hmac)
            }
        }
    } catch (e: WrapHmacMismatch) {
        // Changed outside the app. Not a reason for a session reset ([dr14]).
        giveUp(row, "wrap.hmac_mismatch")
        null
    }

    private suspend fun sealAgain(row: OutboxRowHeader) {
        val payload = io { rebuildPayload(row) }
        if (payload == null) {
            giveUp(row, "nothing_to_send")
            return
        }
        try {
            ContactMutexRegistry.forContact(row.contact_id).withLock {
                io {
                    db.runInTransaction(Callable {
                        sealer.sealAgainInsideTxn(row.contact_id, row.uuid, row.created_at, payload)
                    })
                }
            }
            log("sealed_again", row)
        } catch (_: FrameTooLarge) {
            giveUp(row, "too_large", db.messageDao()::markTooLargeBlocking)
        }
    }

    /**
     * What [row] said, or null when that is not known any more: the message or its audio
     * was deleted, or the row comes from version 7, which did not store the kind.
     */
    private fun rebuildPayload(row: OutboxRowHeader): ByteArray? = when (row.payload_kind?.toByte()) {
        null, MessagePayload.KIND_VOICE -> db.messageDao().getByUuidBlocking(MessageIds.outbound(row.uuid))
            ?.takeIf { it.contactId == row.contact_id && it.direction == MessageEntity.DIRECTION_OUTBOUND }
            ?.let { message ->
                val audio = message.encryptedFilePath?.let(::File)?.takeIf { it.exists() }
                audio?.let { MessagePayload.encodeVoice(message.durationMs, message.deleteAfterMs, it.readBytes()) }
            }
        MessagePayload.KIND_PLAYED -> row.target_uuid?.let { MessagePayload.encodePlayed(MessageIds.toUuid(it)) }
        MessagePayload.KIND_DELETE -> row.target_uuid?.let { MessagePayload.encodeDelete(MessageIds.toUuid(it)) }
        else -> null
    }

    /** Also reaches rows that wait for a session, which are never due. */
    private suspend fun giveUpExpired(contactId: String) {
        io { db.pendingOutboundFrameDao().getHeadersBlocking(contactId) }.forEach { giveUpIfExpired(it) }
    }

    private suspend fun giveUpIfExpired(row: OutboxRowHeader): Boolean {
        val isWornOut = row.frame_kind == PendingOutboundFrameEntity.FRAME_KIND_RECEIPT &&
            row.attempts >= RECEIPT_MAX_FAILURES
        val isExpired = isWornOut || clock() >= expiresAt(row)
        if (isExpired) giveUp(row, "expired")
        return isExpired
    }

    private suspend fun giveUp(
        row: OutboxRowHeader,
        reason: String,
        markMessage: (messageId: String) -> Int = db.messageDao()::markGaveUpBlocking
    ) {
        io {
            db.runInTransaction(Callable {
                db.pendingOutboundFrameDao().deleteByUuidBlocking(row.uuid)
                if (row.frame_kind == PendingOutboundFrameEntity.FRAME_KIND_DATA) {
                    markMessage(MessageIds.outbound(row.uuid))
                }
            })
        }
        log("give_up", row, "reason=$reason ageMs=${clock() - row.created_at}")
    }

    private suspend fun nextAttemptAt(contactId: String): Long? {
        val contact = io { db.contactDao().getByIdBlocking(contactId) } ?: return null
        val rows = io { db.pendingOutboundFrameDao().getHeadersBlocking(contactId) }
        return rows.minOfOrNull { row ->
            val waitsForSession = row.frame_kind == PendingOutboundFrameEntity.FRAME_KIND_DATA &&
                row.session_epoch != contact.reset_epoch && !RatchetSealer.canSend(contact)
            if (waitsForSession) expiresAt(row) else minOf(row.next_attempt_at, expiresAt(row))
        }
    }

    private fun expiresAt(row: OutboxRowHeader): Long = row.created_at +
        if (row.frame_kind == PendingOutboundFrameEntity.FRAME_KIND_RECEIPT) RECEIPT_MAX_AGE_MS else MAX_AGE_MS

    private suspend fun <T> io(block: () -> T): T = withContext(dispatcher) { block() }

    private fun log(event: String, row: OutboxRowHeader, details: String = "") = eventLog(
        "outbox.$event contact=${row.contact_id.take(8)} kind=${row.frame_kind} " +
            "uuid=${bytesToHex(row.uuid).take(8)} attempts=${row.attempts} $details"
    )

    companion object {
        private const val MINUTE_MS = 60_000L
        private const val HOUR_MS = 60 * MINUTE_MS
        private const val DAY_MS = 24 * HOUR_MS

        /** For DATA and RESET. Decided by the owner, 2026-12-25: a message fails by age only. */
        const val MAX_AGE_MS = 30 * DAY_MS

        // Canonical values: plan/08-dr/00-overview.md §2.
        const val RECEIPT_MAX_FAILURES = 10
        const val RECEIPT_MAX_AGE_MS = 7 * DAY_MS

        /*
         * How long to wait for the peer's answer before sending the same frame again, by
         * the number of times it was handed over. Reasoned, not measured (2026-12-25).
         */

        /** A connection can break unnoticed, so the first repeat comes early. */
        private val DIRECT_INTERVALS_MS = longArrayOf(2 * MINUTE_MS, 10 * MINUTE_MS, HOUR_MS, 6 * HOUR_MS)

        /** The relay keeps a frame for 7 days, and every upload can cost the user 5 MB. */
        private val RELAY_INTERVALS_MS = longArrayOf(6 * HOUR_MS, 12 * HOUR_MS, DAY_MS)

        private const val LONGEST_INTERVAL_MS = DAY_MS

        /**
         * After an unexpected error in one row, such as damaged session keys. Reasoned, not
         * measured (2026-12-25): it may well fail again, so not as often as a lost connection.
         */
        private const val ERROR_DELAY_MS = 5 * MINUTE_MS

        private const val TAG = "VoiceDrop/Outbox"

        private fun defaultLog(line: String) {
            Log.i(TAG, line)
        }
    }
}
