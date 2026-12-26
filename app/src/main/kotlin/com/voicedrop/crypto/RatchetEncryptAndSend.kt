package com.voicedrop.crypto

import com.voicedrop.storage.AppDatabase
import com.voicedrop.storage.MessageEntity
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import java.nio.ByteBuffer
import java.util.UUID
import java.util.concurrent.Callable

/**
 * DR7 — Encrypt-and-send: persistence + concurrency wiring around the pure
 * [Ratchet.advanceSend] crypto.
 *
 * Order is load-bearing — see [dr7-encrypt-path.md] §8.1:
 *
 *   1. Acquire per-contact [ContactMutexRegistry] mutex.
 *   2. On [Dispatchers.IO], inside a Room `runInTransaction`:
 *        [RatchetSealer.enqueueInsideTxn] -> INSERT messages.
 *   3. AFTER commit and AFTER releasing the mutex: `transmit`. The frame is
 *      already in the outbox, which owns every further try.
 *
 * The mutex spans (2) so a concurrent decrypt cannot observe a half-applied state,
 * AND so two encrypts cannot race to derive `mk` for the same `n` and AEAD-reuse
 * the zero nonce ([dr7] §8.3). It does not span (3): a slow connection would
 * otherwise keep us from receiving from the same contact.
 */
class RatchetEncryptAndSend(
    private val db: AppDatabase,
    wrapMac: WrapMac,
    /** SHA-256(ownIdentityPub) — 32 bytes. See [Bootstrap.fingerprintBytes]. */
    ownFingerprint32: ByteArray,
    /** Called once the frame is queued. The app wakes its outbox here. */
    private val transmit: suspend (contactId: String, frameBytes: ByteArray) -> Unit,
    private val clock: () -> Long = { System.currentTimeMillis() },
    private val newUuid: () -> ByteArray = ::defaultUuidBytes
) {
    private val sealer = RatchetSealer(db, wrapMac, ownFingerprint32)

    /**
     * Encrypts [plaintext] for [contactId], persists the new ratchet state +
     * outbox row + message row in a single SQLite transaction, then transmits
     * the frame.
     *
     * @param buildMessage caller-supplied factory for the user-visible
     *   [MessageEntity]. Receives the wire-frame UUID (both hex and bytes) and
     *   the same `now` timestamp that landed in the frame header so the row's
     *   `createdAt` lines up with the wire timestamp. **Returning null skips the
     *   `messages` row** — used for non-user-visible kinds (DR17.5 inner
     *   schema: HELLO sentinel) where state-advance + outbox-row are wanted
     *   but the `messages` table should NOT acquire a phantom outbound row.
     *
     * Throws:
     *   - [SessionResetInProgress] — `contact.expecting_ack != 0`. UI gates send.
     *   - [AwaitingFirstReceive] — Bob has not yet decrypted Alice's first frame.
     *   - [RatchetStatePersistence.RatchetNotBootstrapped] — pre-bootstrap row.
     *   - [WrapHmacMismatch] — DB tamper on ratchet columns (DR2 §9).
     *   - [WrapBudgetExhausted] — 2^30 wrap budget reached (DR2 §9.5).
     *   - [FrameTooLarge] — the relay could never carry the frame.
     */
    suspend fun encryptAndSend(
        contactId: String,
        plaintext: ByteArray,
        buildMessage: (frameUuidHex: String, frameUuidBytes: ByteArray, now: Long) -> MessageEntity?
    ): SentFrame {
        val frame = ContactMutexRegistry.forContact(contactId).withLock {
            withContext(Dispatchers.IO) {
                db.runInTransaction(Callable {
                    val now = clock()
                    val queued = sealer.enqueueInsideTxn(contactId, plaintext, newUuid(), now)
                    buildMessage(queued.frameUuidHex, queued.frameUuid, now)?.let(db.messageDao()::insertBlocking)
                    queued
                })
            }
        }
        try {
            transmit(contactId, frame.wireBytes)
        } catch (e: CancellationException) {
            throw e
        } catch (_: Exception) {
            // The outbox has the frame and tries again.
        }
        return frame
    }

    companion object {
        /**
         * Largest frame the relay can store. Cloudflare limits a key and its value to
         * 8 MB together (docs read 2026-12-25), and the relay stores base64:
         * 5.5 MiB becomes 7.69 MB. Same value as MAX_RELAY_BODY in the Worker.
         */
        const val MAX_FRAME_BYTES = 5_767_168

        // We deliberately do NOT use Room's `withTransaction` coroutine extension —
        // `runInTransaction(Callable {...})` on the IO dispatcher gives us strict
        // "commit completes before .also runs" ordering. See DR7 §8.1.

        private fun defaultUuidBytes(): ByteArray {
            val u = UUID.randomUUID()
            return ByteBuffer.allocate(16)
                .putLong(u.mostSignificantBits)
                .putLong(u.leastSignificantBits)
                .array()
        }
    }
}

/** Result of [RatchetEncryptAndSend.encryptAndSend]. */
class SentFrame(
    val frameUuid: ByteArray,
    val frameUuidHex: String,
    val wireBytes: ByteArray,
    val dhPub: ByteArray,
    val pn: Int,
    val n: Int
)

/**
 * Send blocked by an in-flight session reset. `contacts.expecting_ack != 0`.
 *
 * Owned-and-cleared by the reset state machine in [dr13]/[dr15]; DR7 only
 * raises the signal. UI surfaces this as a "session reset in progress" banner.
 */
class SessionResetInProgress(contactId: String) :
    RuntimeException("ratchet: session reset in progress for contact=$contactId")

/** The sealed frame exceeds [RatchetEncryptAndSend.MAX_FRAME_BYTES]. Nothing was queued. */
class FrameTooLarge(sizeBytes: Int) :
    RuntimeException("frame of $sizeBytes bytes is too large for the relay")
