package com.voicedrop.crypto

import com.voicedrop.network.FrameCodec
import com.voicedrop.storage.AppDatabase
import com.voicedrop.storage.ContactEntity
import com.voicedrop.storage.PendingOutboundFrameEntity
import com.voicedrop.util.bytesToHex

/**
 * Turns a payload into a queued DATA frame: advances the sending chain, seals, wraps,
 * and saves the contact and the outbox row.
 *
 * Every function runs inside the caller's transaction and under the contact's mutex
 * ([ContactMutexRegistry]), so that no key is ever used for two payloads.
 */
class RatchetSealer(
    private val db: AppDatabase,
    private val wrapMac: WrapMac,
    /** SHA-256(ownIdentityPub) — 32 bytes. See [Bootstrap.fingerprintBytes]. */
    private val ownFingerprint32: ByteArray
) {
    init {
        require(ownFingerprint32.size == 32) { "ownFingerprint32 must be 32 bytes" }
    }

    /** Queues [payload] as a new frame. Throws like [RatchetEncryptAndSend.encryptAndSend]. */
    fun enqueueInsideTxn(contactId: String, payload: ByteArray, frameUuid: ByteArray, now: Long): SentFrame {
        require(frameUuid.size == FrameCodec.UUID_BYTES) { "frame uuid must be ${FrameCodec.UUID_BYTES} bytes" }
        val contact = loadContact(contactId)
        val frame = seal(contact, payload, frameUuid, now)
        val (wrappedFrame, frameHmac) = wrapMac.wrapAndMac(COL_WRAPPED_FRAME, frameUuid, frame.wireBytes)
        db.pendingOutboundFrameDao().insertBlocking(
            PendingOutboundFrameEntity(
                uuid = frameUuid,
                contact_id = contactId,
                frame_kind = PendingOutboundFrameEntity.FRAME_KIND_DATA,
                wrapped_frame = wrappedFrame,
                frame_hmac = frameHmac,
                created_at = now,
                session_epoch = contact.reset_epoch,
                payload_kind = MessagePayload.kindOf(payload),
                target_uuid = MessagePayload.targetOf(payload)
            )
        )
        return frame
    }

    /**
     * Seals [payload] for the current session into the queued row [frameUuid], which was
     * created at [createdAt]. The peer recognises a copy that did arrive by the same UUID.
     * Does nothing when the session cannot send or a reset is in progress again.
     */
    fun sealAgainInsideTxn(contactId: String, frameUuid: ByteArray, createdAt: Long, payload: ByteArray) {
        val contact = loadContact(contactId)
        if (!canSend(contact)) return
        val frame = seal(contact, payload, frameUuid, createdAt)
        val (wrappedFrame, frameHmac) = wrapMac.wrapAndMac(COL_WRAPPED_FRAME, frameUuid, frame.wireBytes)
        db.pendingOutboundFrameDao().replaceFrameBlocking(frameUuid, wrappedFrame, frameHmac, contact.reset_epoch)
    }

    private fun seal(contact: ContactEntity, payload: ByteArray, frameUuid: ByteArray, timestampMs: Long): SentFrame {
        if (contact.expecting_ack != 0) throw SessionResetInProgress(contact.id)

        val state = RatchetStatePersistence.loadRatchetState(contact, wrapMac)
        val step = try {
            Ratchet.advanceSend(state) // throws AwaitingFirstReceive if DHr null
        } catch (t: Throwable) {
            state.zeroize()
            throw t
        }
        saveRatchetColumns(RatchetStatePersistence.saveRatchetState(contact, state, wrapMac))

        val peerFingerprint32 = Bootstrap.fingerprintBytes(
            android.util.Base64.decode(contact.publicKeyBase64, android.util.Base64.NO_WRAP)
        )
        val wireBytes = try {
            FrameCodec.encode(
                kind = FrameCodec.FRAME_KIND_DATA,
                senderFp = ownFingerprint32,
                recipFp = peerFingerprint32,
                dhPub = step.dhPub,
                pn = step.pn,
                n = step.n,
                uuid = frameUuid,
                timestampMs = timestampMs,
                key = step.mk,
                plaintext = payload
            )
        } finally {
            step.mk.fill(0)
        }
        // Thrown before anything is saved for good: the transaction rolls back.
        if (wireBytes.size > RatchetEncryptAndSend.MAX_FRAME_BYTES) throw FrameTooLarge(wireBytes.size)
        return SentFrame(frameUuid, bytesToHex(frameUuid), wireBytes, step.dhPub, step.pn, step.n)
    }

    private fun loadContact(contactId: String): ContactEntity =
        db.contactDao().getByIdBlocking(contactId) ?: throw IllegalStateException("contact $contactId not found")

    /**
     * The columns that a sending step changes. An UPDATE, not INSERT OR REPLACE: replacing
     * the contact row would cascade to its messages and to the outbox.
     */
    private fun saveRatchetColumns(contact: ContactEntity) {
        val values = android.content.ContentValues().apply {
            put("dhs_priv_wrapped", contact.dhs_priv_wrapped); put("dhs_priv_hmac", contact.dhs_priv_hmac)
            put("dhs_pub", contact.dhs_pub); put("dhr_pub", contact.dhr_pub)
            put("rk_wrapped", contact.rk_wrapped); put("rk_hmac", contact.rk_hmac)
            put("cks_wrapped", contact.cks_wrapped); put("cks_hmac", contact.cks_hmac)
            put("ckr_wrapped", contact.ckr_wrapped); put("ckr_hmac", contact.ckr_hmac)
            put("ns", contact.ns); put("nr", contact.nr); put("pn", contact.pn)
        }
        val rows = db.openHelper.writableDatabase.update(
            "contacts", android.database.sqlite.SQLiteDatabase.CONFLICT_ABORT, values,
            "id = ?", arrayOf<Any>(contact.id)
        )
        check(rows == 1) { "expected exactly one contact row updated, got $rows for id=${contact.id}" }
    }

    companion object {
        const val COL_WRAPPED_FRAME = "pending_outbound_frames.wrapped_frame"

        /** Whether [contact] has a session in which this phone may send. */
        fun canSend(contact: ContactEntity): Boolean =
            contact.expecting_ack == 0 && contact.dhr_pub != null && contact.rk_wrapped.isNotEmpty()
    }
}
