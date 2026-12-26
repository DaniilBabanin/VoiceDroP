package com.voicedrop.service

import com.voicedrop.crypto.FrameTooLarge
import com.voicedrop.crypto.MessagePayload
import com.voicedrop.crypto.SentFrame
import com.voicedrop.storage.MessageDao
import com.voicedrop.storage.MessageEntity
import com.voicedrop.storage.SharedAudio
import com.voicedrop.storage.TransportType
import kotlinx.coroutines.CancellationException
import java.io.File
import java.util.UUID

/**
 * Fan-out send helper: one opus blob written to disk once, N per-recipient
 * `encryptAndSend` calls, N `MessageEntity` rows all referencing the same path.
 *
 * Per-recipient failures (typically [com.voicedrop.crypto.AwaitingFirstReceive]
 * for a freshly paired contact, or transient ratchet errors) are logged via
 * the returned [SendResult] but do not abort the broadcast — the surviving
 * recipients still receive the message. A failed recipient gets a failed row
 * ([undeliverableRecipientRow]), so the recording can be retried from history
 * instead of being lost. The file is held until all rows are saved, see [SharedAudio].
 *
 * The class is intentionally framework-light (no Android imports) so it can
 * be unit-tested without spinning up [VoiceDropService].
 */
class MultiRecipientSender(
    private val messagesDir: File,
    private val messageDao: MessageDao,
    private val encryptAndSend: suspend (
        contactId: String,
        plaintext: ByteArray,
        buildMessage: (frameUuidHex: String, frameUuidBytes: ByteArray, now: Long) -> MessageEntity?
    ) -> SentFrame,
) {

    data class SendResult(
        val successfulRecipientIds: List<String>,
        val failedRecipientIds: List<String>,
        /** The recording does not fit the relay, for any recipient. */
        val tooLarge: Boolean = false,
    )

    /**
     * Encrypts and sends [opusBytes] (wrapped in a [MessagePayload.encodeVoice]
     * KIND_VOICE frame) to every id in [recipientIds]. The on-disk opus path is
     * derived from a fresh UUID so the file is decoupled from any single
     * recipient's frame UUID — all per-recipient rows reference that same path.
     *
     * [waveformPeaks] is the record-time downsampled peak array (from
     * `PeakAccumulator.build()` — §D / Phase B). The same byte array is
     * persisted on every per-recipient `MessageEntity` row so the playback
     * waveform bar renders immediately without re-decoding the opus file.
     *
     * Returns a partition of recipients into success/failure lists, preserving
     * input order within each list.
     */
    suspend fun sendVoice(
        recipientIds: List<String>,
        opusBytes: ByteArray,
        durationMs: Int,
        deleteAfterMsByContact: Map<String, Long>,
        waveformPeaks: ByteArray,
    ): SendResult {
        if (recipientIds.isEmpty()) {
            return SendResult(emptyList(), emptyList())
        }

        messagesDir.mkdirs()
        // Use a fresh UUID for the shared filename; it does NOT have to equal any
        // wire-frame UUID (each recipient's row carries its own per-frame UUID).
        // Decoupling the file path from any single recipient's frame UUID keeps
        // refcount semantics straightforward.
        val sharedFile = File(messagesDir, "${UUID.randomUUID()}.opus").absoluteFile
        return SharedAudio.holdWhile(messageDao, sharedFile) {
            sharedFile.writeBytes(opusBytes)
            sendAndSaveRows(sharedFile.path, recipientIds, opusBytes, durationMs, deleteAfterMsByContact, waveformPeaks)
        }
    }

    private suspend fun sendAndSaveRows(
        sharedPath: String,
        recipientIds: List<String>,
        opusBytes: ByteArray,
        durationMs: Int,
        deleteAfterMsByContact: Map<String, Long>,
        waveformPeaks: ByteArray,
    ): SendResult {
        val successes = mutableListOf<String>()
        val failures = mutableListOf<String>()
        var tooLarge = false

        for (contactId in recipientIds) {
            // Payload bytes are identical across recipients — but we encode per
            // recipient because deleteAfterMs is per-contact (per the contact's
            // configured auto-delete window). If deleteAfterMs were uniform we
            // could encode once outside the loop.
            val deleteAfterMs = deleteAfterMsByContact[contactId] ?: 0L
            val payload = MessagePayload.encodeVoice(durationMs, deleteAfterMs, opusBytes)
            try {
                encryptAndSend(contactId, payload) { frameUuidHex, _, now ->
                    MessageEntity(
                        uuid = frameUuidHex,
                        contactId = contactId,
                        direction = MessageEntity.DIRECTION_OUTBOUND,
                        state = MessageEntity.STATE_SENT,
                        transport = TransportType.UNKNOWN,
                        encryptedFilePath = sharedPath,
                        durationMs = durationMs,
                        deleteAfterMs = deleteAfterMs,
                        scheduledDeleteAt = 0L,
                        transcription = null,
                        createdAt = now,
                        sentAt = now,
                        deliveredAt = 0L,
                        delivery_state = MessageEntity.DELIVERY_PENDING,
                        waveformPeaks = waveformPeaks,
                    )
                }
                successes.add(contactId)
            } catch (e: CancellationException) {
                throw e
            } catch (e: Throwable) {
                if (e is FrameTooLarge) tooLarge = true
                failures.add(contactId)
            }
        }

        val now = System.currentTimeMillis()
        for (contactId in failures) {
            messageDao.insert(
                undeliverableRecipientRow(
                    contactId = contactId,
                    sharedPath = sharedPath,
                    durationMs = durationMs,
                    deleteAfterMs = deleteAfterMsByContact[contactId] ?: 0L,
                    waveformPeaks = waveformPeaks,
                    tooLarge = tooLarge,
                    now = now,
                )
            )
        }
        return SendResult(successes, failures, tooLarge = tooLarge)
    }
}
