package com.voicedrop.network

import android.util.Log
import com.voicedrop.crypto.AutoResetTrigger
import com.voicedrop.crypto.InvalidFrame
import com.voicedrop.crypto.InvalidPayload
import com.voicedrop.crypto.MessagePayload
import com.voicedrop.crypto.PlayedInboundHandler
import com.voicedrop.crypto.RatchetCryptoFailure
import com.voicedrop.crypto.RatchetDecryptAndPersist
import com.voicedrop.crypto.RatchetStatePersistence
import com.voicedrop.crypto.ResetReceive
import com.voicedrop.crypto.SessionNotReady
import com.voicedrop.crypto.SkipLimitExceeded
import com.voicedrop.notification.IncomingNotifier
import com.voicedrop.storage.AppDatabase
import com.voicedrop.storage.ContactEntity
import com.voicedrop.storage.MessageEntity
import com.voicedrop.storage.MessageRepository
import com.voicedrop.storage.TransportType
import com.voicedrop.util.MessageIds
import com.voicedrop.util.bytesToHex
import kotlinx.coroutines.CancellationException
import java.io.File

/** What the relay may do with its copy of a frame. */
enum class FrameOutcome {
    /** Saved, already known, or never going to be usable. The copy can go. */
    DONE,

    /** A problem on this phone that can pass: storage, rate limit, anything unexpected. */
    RETRY,

    /** No key for it now. A reset frame that makes it readable may still be on its way. */
    UNREADABLE
}

/**
 * Single entry point for delivered wire bytes: decode → admit → route.
 *
 *   1. [FrameCodec.decode]; malformed frames are dropped.
 *   2. Frames for another device or from an unknown sender are dropped.
 *   3. [IngestRateLimiter] (DR10).
 *   4. DATA and RECEIPT go to [RatchetDecryptAndPersist.receive], RESET to [ResetReceive].
 */
class InboundFrameProcessor(
    private val db: AppDatabase,
    private val messagesDir: File,
    private val ownFingerprint: String,
    private val ratchetReceiver: RatchetDecryptAndPersist,
    private val resetReceive: ResetReceive,
    private val autoResetTrigger: AutoResetTrigger,
    private val ingestRateLimiter: IngestRateLimiter,
    private val notifier: IncomingNotifier,
    /** Cheap check without database access. May only say "stranger" when it is sure. */
    private val isKnownStranger: (senderFp: String) -> Boolean,
    /** A frame of this contact was processed, so a receipt or a reset reply may be queued. */
    private val onProcessed: (contactId: String) -> Unit,
    private val clock: () -> Long = { System.currentTimeMillis() }
) {
    private val playedHandler = PlayedInboundHandler(db, clock)

    /** [lastTry] is false when the caller will offer an [FrameOutcome.UNREADABLE] frame again. */
    suspend fun process(bytes: ByteArray, transport: TransportType, lastTry: Boolean = true): FrameOutcome {
        val frame = when (val decoded = FrameCodec.decode(bytes)) {
            is FrameCodec.DecodeResult.Ok -> decoded.frame
            is FrameCodec.DecodeResult.Drop -> {
                Log.w(TAG, "decode dropped reason=${decoded.reason}")
                return FrameOutcome.DONE
            }
        }
        // Finding #3: drop frames not addressed to this device before the rate
        // limiter. Removes recipFp as an attack axis and lets the limiter key on
        // senderFp alone (bounded map).
        if (bytesToHex(frame.recipFp) != ownFingerprint) {
            Log.w(TAG, "recipFp not ours — dropped")
            return FrameOutcome.DONE
        }
        val senderId = bytesToHex(frame.senderFp)
        // Before bucket creation: a spoofed-fp flood on the open port must not allocate
        // rate-limit buckets or hit the DB per packet. Relay frames come from a room that
        // only the two of us can write to, and dropping one there deletes it.
        if (transport != TransportType.RELAY && isKnownStranger(senderId)) {
            Log.w(TAG, "unknown sender ${senderId.take(8)}")
            return FrameOutcome.DONE
        }
        // IngestRateLimiter aggregates drop telemetry; nothing to log here.
        if (!ingestRateLimiter.tryAdmit(frame.senderFp)) return FrameOutcome.RETRY

        return try {
            val contact = db.contactDao().getById(senderId)
            if (contact == null) {
                Log.w(TAG, "unknown sender ${senderId.take(8)}")
                FrameOutcome.DONE
            } else {
                val outcome =
                    if (frame.kind == FrameCodec.FRAME_KIND_RESET) processReset(contact, frame)
                    else processDataOrReceipt(contact, frame, transport, lastTry)
                if (outcome == FrameOutcome.DONE) onProcessed(contact.id)
                outcome
            }
        } catch (e: CancellationException) {
            throw e
        } catch (e: Throwable) {
            Log.e(TAG, "unexpected error for ${senderId.take(8)} — ${e::class.simpleName}: ${e.message}")
            FrameOutcome.RETRY
        }
    }

    private suspend fun processReset(contact: ContactEntity, frame: FrameCodec.DecodedFrame): FrameOutcome =
        when (resetReceive.onResetFrame(contact.id, frame)) {
            // Sealed with a prekey we do not have yet: our copy of the peer's reply may be behind it.
            ResetReceive.Outcome.AeadFailure -> FrameOutcome.UNREADABLE
            else -> FrameOutcome.DONE
        }

    private suspend fun processDataOrReceipt(
        contact: ContactEntity,
        frame: FrameCodec.DecodedFrame,
        transport: TransportType,
        lastTry: Boolean
    ): FrameOutcome {
        val fp = contact.id.take(8)
        val result = try {
            ratchetReceiver.receive(contact.id, frame, countFailure = lastTry) { plaintext, _, frameUuid, timestampMs ->
                applyPayloadInsideTxn(plaintext, frameUuid, timestampMs, contact, transport)
            }
        } catch (e: RatchetCryptoFailure) {
            // The counter bump (dr8 §8.2) feeds the soft-prompt banner (dr14).
            Log.w(TAG, "AEAD failed for $fp")
            return FrameOutcome.UNREADABLE
        } catch (e: SessionNotReady) {
            Log.w(TAG, "session not ready for $fp")
            return FrameOutcome.UNREADABLE
        } catch (e: RatchetStatePersistence.RatchetNotBootstrapped) {
            Log.w(TAG, "no session with $fp")
            return FrameOutcome.UNREADABLE
        } catch (e: RatchetStatePersistence.RatchetStateCorrupt) {
            Log.e(TAG, "structural corruption for $fp — firing auto-reset evaluator")
            autoResetTrigger.onStructuralCorruption(contact.id, e)
            onProcessed(contact.id)
            return FrameOutcome.UNREADABLE
        } catch (e: SkipLimitExceeded) {
            Log.w(TAG, "skip limit for $fp gap=${e.gap} — dropped")
            return FrameOutcome.DONE
        } catch (e: InvalidFrame) {
            Log.w(TAG, "invalid frame from $fp — ${e.message}")
            return FrameOutcome.DONE
        }
        // Committed. From here on nothing may turn the outcome into a retry.
        if (result is RatchetDecryptAndPersist.Result.Delivered) {
            try {
                finishDelivery(result, contact)
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                Log.w(TAG, "after delivery from $fp: ${e.message}")
            }
        }
        return FrameOutcome.DONE
    }

    /**
     * Runs inside the ratchet receive transaction: the message row, a retraction and a
     * PLAYED mark commit together with the session state, the ledger and our RECEIPT.
     * Returns the message to save, if any. Files other than the new recording and
     * notifications wait for [finishDelivery].
     */
    private fun applyPayloadInsideTxn(
        plaintext: ByteArray,
        frameUuid: ByteArray,
        wireTimestampMs: Long,
        contact: ContactEntity,
        transport: TransportType
    ): MessageEntity? {
        val fp = contact.id.take(8)
        val parsed = try {
            MessagePayload.parse(plaintext)
        } catch (e: InvalidPayload) {
            // Malformed after AEAD success: a peer with a broken codec. Throwing would
            // roll back the txn and jam the sender's outbox.
            Log.w(TAG, "malformed payload from $fp — ${e.message}")
            return null
        }
        when (parsed) {
            is MessagePayload.Parsed.Voice ->
                return saveVoice(parsed, frameUuid, wireTimestampMs, contact, transport)
            is MessagePayload.Parsed.Hello ->
                Log.i(TAG, "HELLO from $fp — RECEIPT will clear sender's outbox")
            is MessagePayload.Parsed.Delete -> {
                // contactId + INBOUND guards: a peer may only retract messages THEY sent
                // to us — never our outbound rows, never other contacts'.
                val targetId = parsed.targetUuid.toString()
                val deleted = db.openHelper.writableDatabase.delete(
                    "messages",
                    "uuid = ? AND contactId = ? AND direction = ${MessageEntity.DIRECTION_INBOUND}",
                    arrayOf(targetId, contact.id)
                )
                Log.i(TAG, "DELETE from $fp target=${targetId.take(8)} rowsDeleted=$deleted")
            }
            is MessagePayload.Parsed.Played ->
                playedHandler.applyInsideTxn(contact.id, parsed.targetUuid)
            is MessagePayload.Parsed.Unknown ->
                // Forward-compat contract: the RECEIPT still goes out, the payload is dropped.
                Log.i(TAG, "unknown kind=${parsed.kind} bodyLen=${parsed.bodyLen} from $fp — dropped")
        }
        return null
    }

    private fun saveVoice(
        voice: MessagePayload.Parsed.Voice,
        frameUuid: ByteArray,
        wireTimestampMs: Long,
        contact: ContactEntity,
        transport: TransportType
    ): MessageEntity? {
        val messageId = MessageIds.inbound(frameUuid)
        // The peer chose the id. Checked before writing, so that it cannot replace the
        // audio of a message from someone else.
        if (db.messageDao().existsBlocking(messageId)) {
            Log.w(TAG, "message id ${messageId.take(8)} is taken, voice from ${contact.id.take(8)} dropped")
            return null
        }
        messagesDir.mkdirs()
        val opusFile = File(messagesDir, "$messageId.opus")
        // Plaintext audio at rest (dr17.5 decision 2b — trusts Android FS encryption).
        // Inside the txn, so a failed write means nothing was received and the frame is kept.
        opusFile.writeBytes(voice.opusBytes)
        val now = clock()
        return MessageEntity(
            uuid = messageId,
            contactId = contact.id,
            direction = MessageEntity.DIRECTION_INBOUND,
            state = MessageEntity.STATE_DELIVERED,
            transport = transport,
            encryptedFilePath = opusFile.absolutePath,
            durationMs = voice.durationMs,
            deleteAfterMs = voice.deleteAfterMs,
            scheduledDeleteAt = if (voice.deleteAfterMs > 0) now + voice.deleteAfterMs else 0L,
            transcription = null,
            // Computed when the history shows it. Decoding here would let one bad packet
            // roll back the message, every time it is delivered again.
            waveformPeaks = null,
            createdAt = wireTimestampMs,
            sentAt = 0L,
            deliveredAt = now
        )
    }

    /** Effects outside the database, after the commit. */
    private suspend fun finishDelivery(result: RatchetDecryptAndPersist.Result.Delivered, contact: ContactEntity) {
        val parsed = try {
            MessagePayload.parse(result.plaintext)
        } catch (_: InvalidPayload) {
            return
        }
        when (parsed) {
            is MessagePayload.Parsed.Voice -> {
                val messageId = MessageIds.inbound(result.frameUuid)
                if (db.messageDao().getByUuid(messageId)?.contactId == contact.id) {
                    notifier.notifyIncoming(contact, messageId, parsed.durationMs)
                }
            }
            is MessagePayload.Parsed.Delete -> {
                // Refcount before wiping, so audio still referenced by another row (or by
                // a retraction that did not match) survives.
                val targetId = parsed.targetUuid.toString()
                val opusFile = File(messagesDir, "$targetId.opus")
                if (opusFile.exists() && db.messageDao().countByEncryptedFilePath(opusFile.absolutePath) == 0) {
                    MessageRepository.secureDelete(opusFile)
                }
                notifier.cancelNotification(targetId.hashCode())
            }
            else -> Unit
        }
    }

    private companion object {
        const val TAG = "VoiceDrop/Inbound"
    }
}
