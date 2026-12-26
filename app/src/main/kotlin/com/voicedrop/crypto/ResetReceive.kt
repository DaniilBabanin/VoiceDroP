package com.voicedrop.crypto

import com.google.crypto.tink.subtle.X25519
import com.voicedrop.network.FrameCodec
import com.voicedrop.storage.AppDatabase
import com.voicedrop.storage.ContactEntity
import com.voicedrop.storage.PendingOutboundFrameEntity
import com.voicedrop.storage.PrekeyEpochEntity
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import java.nio.ByteBuffer
import java.util.UUID
import java.util.concurrent.Callable

/**
 * DR13 — Reset receive logic (§6.3) and manual initiation.
 *
 * Inbound: [onResetFrame] runs the §6.3 pseudocode end-to-end on the per-contact
 * [ContactMutexRegistry] mutex inside a single Room transaction. Pre-AEAD drops
 * (replayed `R`, +16 jump cap, budget-exhausted window) short-circuit before any
 * crypto. Post-AEAD inbound rate limit (4 fresh-R / 24h) trips a 7-day budget
 * exhaustion window — applied AFTER AEAD so unauthenticated spam can't burn the
 * budget ([dr10] already bounds raw inbound rate).
 *
 * Outbound (manual): [manualResetInitiate] wipes ratchet state, bootstraps a new
 * `RK_0` via [Bootstrap.deriveResetRootKey], generates a fresh `dhs` ephemeral
 * (Bob-role only), persists `reset_nonce` + `expecting_ack=true`, and INSERTs a
 * RESET row into `pending_outbound_frames` — all inside one transaction.
 *
 * How a reset survives loss (2026-12-25). Both frames stay in the outbox, which sends
 * them again until they are answered:
 *   - The request stays until the reply arrives. Only the side that asked waits
 *     (`expecting_ack`); the side that accepts may send at once.
 *   - The reply stays until the peer sends DATA in the new session. A RECEIPT is not
 *     enough: it can be sent before the reply was processed. So that this does not
 *     depend on the user, the lower fingerprint greets with HELLO and the higher one
 *     answers it ([RatchetDecryptAndPersist]).
 *   - Until then the peer may still need the prekey from before this reset, so it does
 *     not expire.
 *   - If both sides ask at once, the request of the lower fingerprint wins.
 * Queued messages are encrypted again for the new session, see
 * [com.voicedrop.network.PendingOutboxReplay].
 *
 * Identity-shared-secret retrieval is indirected via [idSharedSecretFor] so this
 * class stays decoupled from `AndroidKeyStore`. Production passes a lambda that
 * computes `X25519(idPriv, peerIdPub)` via [KeyManager]; tests inject a fixture.
 */
class ResetReceive(
    private val db: AppDatabase,
    private val wrapMac: WrapMac,
    /** SHA-256(ownIdentityPub) — 32 bytes. */
    private val ownFingerprint32: ByteArray,
    /** Returns `X25519(ourIdentityPriv, contact.peerIdPub)`. Caller may pre-cache; we wipe the result. */
    private val idSharedSecretFor: suspend (contactId: String) -> ByteArray,
    private val clock: () -> Long = { System.currentTimeMillis() },
    private val newUuid: () -> ByteArray = ::defaultUuidBytes,
    private val newX25519: () -> X25519KeyPair = ::generateX25519KeyPair,
    private val eventLog: (String) -> Unit = { android.util.Log.i("ResetReceive", it) }
) {

    init {
        require(ownFingerprint32.size == FrameCodec.FP_BYTES) {
            "ownFingerprint32 must be ${FrameCodec.FP_BYTES} bytes"
        }
    }

    private val sealer = RatchetSealer(db, wrapMac, ownFingerprint32)

    /** Result of [onResetFrame] / [manualResetInitiate]. Caller maps to UI banners + telemetry. */
    sealed class Outcome {
        /** A request we had not seen: ratchet wiped, RK_0 rebootstrapped, ack=1 enqueued. */
        object FreshReset : Outcome()
        /** Inbound `R_in == contact.R` && expecting_ack && ack==1: peer acked our init; expecting_ack cleared. */
        object Acknowledged : Outcome()
        /** The request we already accepted, again: our reply is due again. */
        object Reacked : Outcome()
        /** Both sides asked for the same epoch, and our request wins: the peer will accept it. */
        object KeptOwnReset : Outcome()
        /** Inbound `R_in == contact.R` && !expecting_ack && ack==1: a reply we already have; no-op. */
        object DuplicateAck : Outcome()
        /** Inbound `R_in < contact.R`, or a request whose reset is done: replay or stale; ratchet untouched. */
        object Replayed : Outcome()
        /** Inbound `R_in > contact.R + 16`: jump-ahead cap; ratchet untouched. */
        object JumpAheadCapped : Outcome()
        /** Inbound during the 7d budget-exhausted refuse window; ratchet untouched. */
        object BudgetExhausted : Outcome()
        /** AEAD failed (wrong key, tamper, or bounce-back direction mismatch). State untouched. */
        object AeadFailure : Outcome()
        /** AEAD opened but plaintext size != 33 (§6.1). State untouched. */
        object InvalidPlaintext : Outcome()
        /** Bob-role peer presented all-zero or low-order `postResetEphPub`. State untouched. */
        object PostResetEphRejected : Outcome()
        /** 4-fresh-R-per-24h cap hit: 7d budget-exhausted window set; ratchet bump refused. */
        object InboundRateLimited : Outcome()
        /** Our request is queued: a new one, or the one that still waits for its reply. */
        object InitiatedReset : Outcome()
        /** Manual initiation refused because the budget-exhausted window is active. */
        object InitiationRefusedBudget : Outcome()
    }

    /**
     * Handle an inbound RESET frame already structurally validated by
     * [FrameCodec.decode]. Caller routes on the returned [Outcome].
     *
     * Runs under the per-contact ratchet mutex so it serializes against DR7
     * encrypts and DR8 decrypts. The entire state mutation (R bump + ratchet
     * wipe + RK_0 derive + outbox INSERT) happens in one Room transaction — a
     * crash mid-reset cannot leave `R` ahead of the ratchet.
     */
    suspend fun onResetFrame(contactId: String, frame: FrameCodec.DecodedFrame): Outcome {
        require(frame.kind == FrameCodec.FRAME_KIND_RESET) { "frame.kind must be RESET" }
        val idShared = idSharedSecretFor(contactId)
        return try {
            ContactMutexRegistry.forContact(contactId).withLock {
                withContext(Dispatchers.IO) {
                    db.runInTransaction(Callable { processInsideTxn(contactId, frame, idShared) })
                }
            }
        } finally {
            idShared.fill(0)
        }
    }

    /**
     * Trigger a manual reset (user-initiated retry button per §6.4). Atomic:
     * wipe ratchet, bootstrap new `RK_0`, generate post-reset ephemeral if Bob,
     * persist `reset_nonce` + `expecting_ack=true`, INSERT outbound RESET row.
     *
     * While an earlier request still waits for its reply, that one is sent again. A new
     * epoch would only throw away what the peer may already have accepted.
     * [forceNewEpoch] is for a session state that is damaged and cannot be waited for.
     */
    suspend fun manualResetInitiate(contactId: String, forceNewEpoch: Boolean = false): Outcome {
        val idShared = idSharedSecretFor(contactId)
        return try {
            ContactMutexRegistry.forContact(contactId).withLock {
                withContext(Dispatchers.IO) {
                    db.runInTransaction(Callable { initInsideTxn(contactId, idShared, forceNewEpoch) })
                }
            }
        } finally {
            idShared.fill(0)
        }
    }

    // ----- inside-txn paths -----

    private fun processInsideTxn(
        contactId: String,
        frame: FrameCodec.DecodedFrame,
        idShared: ByteArray
    ): Outcome {
        val rIn = ResetCrypto.extractR(frame)
        val resetNonce = ResetCrypto.extractResetNonce(frame)
        val now = clock()
        val contact = loadContactBlocking(contactId)

        // §6.3 ordered pre-AEAD drops.
        if (contact.budget_exhausted_until > now) {
            eventLog("reset.dropped budget_exhausted contact=$contactId R_in=$rIn until=${contact.budget_exhausted_until}")
            return Outcome.BudgetExhausted
        }
        if (rIn < contact.reset_epoch) {
            eventLog("reset.dropped replayed R_in=$rIn current=${contact.reset_epoch}")
            return Outcome.Replayed
        }
        if (rIn > contact.reset_epoch + JUMP_AHEAD_CAP) {
            eventLog("reset.dropped jump_ahead_cap R_in=$rIn current=${contact.reset_epoch}")
            return Outcome.JumpAheadCapped
        }

        val opened = when (val result = openFrame(contactId, frame, idShared, resetNonce, rIn, now)) {
            is OpenResult.Opened -> result
            is OpenResult.Failed -> {
                eventLog("reset.dropped ${result.outcome::class.simpleName} R_in=$rIn")
                return result.outcome
            }
        }
        val plaintext = opened.plaintext
        val prekeySS = opened.prekeySS

        // Role split per [dr5] fingerprint-based ordering. From this side: peer = senderFp, me = recipFp.
        val peerIsBob = compareUnsignedBytes(frame.senderFp, frame.recipFp) >= 0
        val myRoleIsBob = !peerIsBob

        if (peerIsBob && !isValidX25519Public(plaintext.postResetEphPub)) {
            eventLog("reset.dropped post_reset_eph_invalid R_in=$rIn")
            prekeySS.fill(0)
            return Outcome.PostResetEphRejected
        }
        // §3.2 §8 — low-order / all-zero `stagedPrekeyPub` is rejected unconditionally.
        if (!isValidX25519Public(plaintext.stagedPrekeyPub)) {
            eventLog("reset.dropped staged_prekey_pub_invalid R_in=$rIn")
            prekeySS.fill(0)
            // §3.2 plan: reuse PostResetEphRejected — both signal "peer-provided public key
            // failed low-order check" and callers treat them identically (drop without state effect).
            return Outcome.PostResetEphRejected
        }

        try {
            return when {
                plaintext.ack == ResetCrypto.ACK_ACKNOWLEDGER && rIn == contact.reset_epoch ->
                    if (contact.expecting_ack != 0) applyReply(contact, plaintext, peerIsBob, now)
                    else Outcome.DuplicateAck.also { eventLog("reset.duplicate_ack_dropped contact=$contactId R=$rIn") }
                // Never reset, so there is nothing at this epoch to answer.
                rIn == contact.reset_epoch && contact.reset_nonce == null -> Outcome.Replayed
                rIn == contact.reset_epoch && resetNonce.contentEquals(contact.reset_nonce) ->
                    if (isReplyConfirmed(contactId)) Outcome.Replayed.also { eventLog("reset.dropped done R_in=$rIn") }
                    else repeatReply(contact, idShared, prekeySS, myRoleIsBob, now)
                rIn == contact.reset_epoch && !myRoleIsBob -> {
                    eventLog("reset.kept_own contact=$contactId R=$rIn")
                    Outcome.KeptOwnReset
                }
                else -> applyFreshReset(
                    contact = contact,
                    rIn = rIn,
                    resetNonce = resetNonce,
                    opened = opened,
                    peerIsBob = peerIsBob,
                    myRoleIsBob = myRoleIsBob,
                    idShared = idShared,
                    now = now
                )
            }
        } finally {
            prekeySS.fill(0)
        }
    }

    private sealed class OpenResult {
        /** [prekeySS] belongs to the caller, who wipes it. */
        class Opened(
            val plaintext: ResetCrypto.Plaintext,
            val prekeySS: ByteArray,
            val withPreviousPrekey: Boolean
        ) : OpenResult()
        class Failed(val outcome: Outcome) : OpenResult()
    }

    /** §3.2 §6.5 — tries the active prekey, then the one before it, unless that expired. */
    private fun openFrame(
        contactId: String,
        frame: FrameCodec.DecodedFrame,
        idShared: ByteArray,
        resetNonce: ByteArray,
        rIn: Int,
        now: Long
    ): OpenResult {
        for (withPrevious in listOf(false, true)) {
            val prekey = (if (withPrevious) loadPreviousPrekeySS(contactId, now) else loadActivePrekeySS(contactId))
                ?: continue
            var keep = false
            try {
                // A reset into an epoch is always sealed with a prekey from before it.
                if (prekey.epoch >= rIn) continue
                val kReset = ResetCrypto.deriveKReset(
                    idShared, prekey.sharedSecret, frame.senderFp, frame.recipFp, resetNonce, rIn
                )
                val decoded = try {
                    ResetCrypto.decrypt(frame, kReset)
                } finally {
                    kReset.fill(0)
                }
                when (decoded) {
                    is ResetCrypto.DecodeOutcome.Ok -> {
                        keep = true
                        return OpenResult.Opened(decoded.plaintext, prekey.sharedSecret, withPrevious)
                    }
                    is ResetCrypto.DecodeOutcome.InvalidPlaintext -> return OpenResult.Failed(Outcome.InvalidPlaintext)
                    is ResetCrypto.DecodeOutcome.AeadFailure -> Unit
                }
            } finally {
                if (!keep) prekey.sharedSecret.fill(0)
            }
        }
        return OpenResult.Failed(Outcome.AeadFailure)
    }

    /**
     * Adopts the session that the peer asks for. Usually `R_in > contact.R`. At the same
     * epoch it replaces our own request, because the lower fingerprint wins.
     */
    private fun applyFreshReset(
        contact: ContactEntity,
        rIn: Int,
        resetNonce: ByteArray,
        opened: OpenResult.Opened,
        peerIsBob: Boolean,
        myRoleIsBob: Boolean,
        idShared: ByteArray,
        now: Long
    ): Outcome {
        val plaintext = opened.plaintext
        val prekeySS = opened.prekeySS
        // Inbound rate limit — applied AFTER AEAD success so unauthenticated spam doesn't burn it.
        val (windowStart, count) = rollInboundWindow(contact, now)
        if (count >= INBOUND_MAX_PER_24H) {
            val budgetEnd = now + BUDGET_EXHAUSTED_MS
            eventLog("reset.inbound_rate_limited contact=${contact.id} R_in=$rIn until=$budgetEnd")
            upsertContactBlocking(
                contact.copy(
                    inbound_reset_window_start = windowStart,
                    inbound_reset_count_24h = INBOUND_MAX_PER_24H,
                    budget_exhausted_until = budgetEnd
                )
            )
            return Outcome.InboundRateLimited
        }

        // §6.3 step (2): derive post-reset RK_0 under the prekeySS that opened the inbound,
        // BEFORE promoting prekey rows — Bob's outbound ack=1 still needs to key under the
        // same prekeySS Alice used. Promotion happens after the outbound is enqueued.
        val rk0 = Bootstrap.deriveResetRootKey(idShared, prekeySS, rIn, resetNonce)
        val rowId = contact.id.toByteArray(Charsets.UTF_8)
        val (rkW, rkH) = wrapMac.wrapAndMac(COL_RK, rowId, rk0)
        rk0.fill(0)

        var wiped = contact.copy(
            // ensureMyPostResetEph: filled below if Bob.
            dhs_priv_wrapped = null,
            dhs_priv_hmac = null,
            dhs_pub = null,
            // ensurePeerPostResetEph: filled below if peerIsBob.
            dhr_pub = null,
            rk_wrapped = rkW,
            rk_hmac = rkH,
            cks_wrapped = null,
            cks_hmac = null,
            ckr_wrapped = null,
            ckr_hmac = null,
            ns = 0,
            nr = 0,
            pn = 0,
            reset_epoch = rIn,
            reset_nonce = resetNonce.copyOf(),
            // Only the side that asked waits for a reply. No version ever acknowledges a
            // reply, so waiting here (as §6.3 says) blocked the responder for good.
            expecting_ack = 0,
            reset_started_at = now,
            inbound_reset_window_start = windowStart,
            inbound_reset_count_24h = count + 1,
            // Reset counter is cleared on every successful AEAD per the DR8 pattern.
            consecutive_aead_failures = 0,
            consecutive_aead_failures_window_start = 0L
        )
        wiped = ensureMyPostResetEph(wiped, myRoleIsBob)
        wiped = ensurePeerPostResetEph(wiped, peerIsBob, plaintext.postResetEphPub)

        // Our own request, or a reply to an older one, is superseded.
        discardFramesOfOldSession(contact.id)
        db.pendingOutboundFrameDao().deleteKindBlocking(contact.id, PendingOutboundFrameEntity.FRAME_KIND_RESET)

        // Keep the prekey that opened this request as `previous`: until the peer has our
        // reply, it seals its requests with that one. Usually it is the active one. It is
        // the previous one when the peer never got our last reply.
        val raw = db.openHelper.writableDatabase
        val (kept, dropped) =
            if (opened.withPreviousPrekey) "previous" to "active" else "active" to "previous"
        raw.execSQL(
            "DELETE FROM prekey_epochs WHERE contact_id = ? AND status IN (?, 'pending')",
            arrayOf<Any>(contact.id, dropped)
        )
        // No expiry yet: that starts when the peer uses the new session.
        raw.execSQL(
            "UPDATE prekey_epochs SET status = 'previous', expires_at = NULL WHERE contact_id = ? AND status = ?",
            arrayOf<Any>(contact.id, kept)
        )

        // §6.3 step (3): insert fresh active(R).
        val newKp = Prekey.generate()
        val newRowId = PrekeyEpochEntity.rowIdFor(contact.id, rIn)
        val (privW, privH) = wrapMac.wrapAndMac(
            PrekeyEpochEntity.COL_MY_PRIV, newRowId, newKp.priv
        )
        newKp.priv.fill(0)

        db.prekeyEpochDao().insertBlocking(
            PrekeyEpochEntity(
                contact_id = contact.id,
                epoch = rIn,
                status = PrekeyEpochEntity.STATUS_ACTIVE,
                my_priv_wrapped = privW,
                my_priv_hmac = privH,
                my_pub = newKp.pub.copyOf(),
                peer_pub = plaintext.stagedPrekeyPub.copyOf(),
                expires_at = null
            )
        )

        upsertContactBlocking(wiped)

        if (plaintext.ack == ResetCrypto.ACK_INITIATOR) {
            enqueueResetOutbound(
                contact = wiped,
                idShared = idShared,
                prekeySS = prekeySS,
                resetNonce = resetNonce,
                ack = ResetCrypto.ACK_ACKNOWLEDGER,
                myRoleIsBob = myRoleIsBob,
                stagedPrekeyPub = newKp.pub,
                now = now
            )
        }
        greetIfPossible(wiped, now)
        eventLog("reset.fresh contact=${contact.id} R=$rIn role=${if (myRoleIsBob) "bob" else "alice"} ack=${plaintext.ack.toInt() and 0xff}")
        return Outcome.FreshReset
    }

    /** The peer accepted our request: the new session is complete. */
    private fun applyReply(
        contact: ContactEntity,
        plaintext: ResetCrypto.Plaintext,
        peerIsBob: Boolean,
        now: Long
    ): Outcome {
        val completed = ensurePeerPostResetEph(contact, peerIsBob, plaintext.postResetEphPub).copy(expecting_ack = 0)
        upsertContactBlocking(completed)
        // Also a reply of ours to an older request: the peer has moved on with this one.
        db.pendingOutboundFrameDao().deleteKindBlocking(contact.id, PendingOutboundFrameEntity.FRAME_KIND_RESET)

        // §3.2 §6.4 atomic promotion: active(R-1) → previous, pending(R) → active
        // (binding the peer's freshly-announced stagedPrekeyPub).
        val raw = db.openHelper.writableDatabase
        raw.execSQL(
            "DELETE FROM prekey_epochs WHERE contact_id = ? AND status = 'previous'",
            arrayOf<Any>(contact.id)
        )
        raw.execSQL(
            "UPDATE prekey_epochs SET status = 'previous', expires_at = ? WHERE contact_id = ? AND status = 'active'",
            arrayOf<Any>(now + PREVIOUS_TTL_MS, contact.id)
        )
        raw.execSQL(
            "UPDATE prekey_epochs SET status = 'active', peer_pub = ? WHERE contact_id = ? AND status = 'pending' AND epoch = ?",
            arrayOf<Any>(plaintext.stagedPrekeyPub.copyOf(), contact.id, contact.reset_epoch)
        )
        greetIfPossible(completed, now)
        eventLog("reset.acknowledged contact=${contact.id} R=${contact.reset_epoch}")
        return Outcome.Acknowledged
    }

    /**
     * Whether the peer has used the session of the reset we accepted, so it has our reply. A
     * late copy of its request needs no answer then: the peer would ignore it, and never
     * confirm it either. The prekey from before the reset starts to expire at that moment,
     * see [RatchetDecryptAndPersist].
     */
    private fun isReplyConfirmed(contactId: String): Boolean =
        db.prekeyEpochDao().byStatusBlocking(contactId, PrekeyEpochEntity.STATUS_PREVIOUS)?.expires_at != null

    /** The peer repeats the request we accepted, so it does not have our reply yet. */
    private fun repeatReply(
        contact: ContactEntity,
        idShared: ByteArray,
        prekeySS: ByteArray,
        myRoleIsBob: Boolean,
        now: Long
    ): Outcome {
        val queued = db.pendingOutboundFrameDao()
            .makeResetDueBlocking(contact.id, PendingOutboundFrameEntity.RESET_ROLE_REPLY)
        if (queued == 0) {
            // A fresh nonce: the AEAD nonce is pinned, so sealing a second plaintext
            // under the K_reset of our first reply would be Poly1305 one-time-key reuse.
            // The receiver derives K_reset from the nonce in the frame header, and never
            // takes state from the nonce of a reply.
            enqueueResetOutbound(
                contact = contact,
                idShared = idShared,
                prekeySS = prekeySS,
                resetNonce = ResetCrypto.newResetNonce(),
                ack = ResetCrypto.ACK_ACKNOWLEDGER,
                myRoleIsBob = myRoleIsBob,
                stagedPrekeyPub = readOwnActivePrekeyPub(contact.id),
                now = now
            )
        }
        eventLog("reset.reacked contact=${contact.id} R=${contact.reset_epoch}")
        return Outcome.Reacked
    }

    /**
     * The peer can open nothing any more that was sealed for the old session. Messages
     * are encrypted again; receipts are not needed, because the peer sends its messages
     * again; an old greeting has no meaning.
     */
    private fun discardFramesOfOldSession(contactId: String) {
        val outbox = db.pendingOutboundFrameDao()
        outbox.deleteKindBlocking(contactId, PendingOutboundFrameEntity.FRAME_KIND_RECEIPT)
        outbox.deletePayloadKindBlocking(contactId, MessagePayload.KIND_HELLO.toInt())
        outbox.markDataForSealingBlocking(contactId)
    }

    /**
     * The first DATA frame of a session lets the higher fingerprint send, and tells the
     * peer that its reply arrived. Queued here so that neither waits for a user.
     */
    private fun greetIfPossible(contact: ContactEntity, now: Long) {
        if (RatchetSealer.canSend(contact)) {
            sealer.enqueueInsideTxn(contact.id, MessagePayload.encodeHello(), newUuid(), now)
        }
    }

    /** Reads our active prekey pub from the in-progress txn. Used when repeating a reply. */
    private fun readOwnActivePrekeyPub(contactId: String): ByteArray {
        val row = db.prekeyEpochDao().byStatusBlocking(contactId, PrekeyEpochEntity.STATUS_ACTIVE)
            ?: error("prekey_epochs.active row missing while repeating the reply to contact $contactId")
        return row.my_pub.copyOf()
    }

    private fun initInsideTxn(contactId: String, idShared: ByteArray, forceNewEpoch: Boolean): Outcome {
        val now = clock()
        val contact = loadContactBlocking(contactId)
        val outbox = db.pendingOutboundFrameDao()
        if (!forceNewEpoch && contact.expecting_ack != 0 &&
            outbox.makeResetDueBlocking(contactId, PendingOutboundFrameEntity.RESET_ROLE_INITIATION) > 0
        ) {
            eventLog("reset.init_repeated contact=$contactId R=${contact.reset_epoch}")
            return Outcome.InitiatedReset
        }
        if (contact.budget_exhausted_until > now) {
            eventLog("reset.init_refused budget_exhausted contact=$contactId until=${contact.budget_exhausted_until}")
            return Outcome.InitiationRefusedBudget
        }

        val newR = contact.reset_epoch + 1
        val resetNonce = ResetCrypto.newResetNonce()

        // §3.2 §6.2 — derive prekeySS from the active row (pre-promotion). The
        // outbound RESET keys under this prekeySS; the pending(newR) row's
        // peer_pub is filled when ack=1 arrives via applyReply.
        val prekeySS = loadActivePrekeySS(contactId).sharedSecret
        try {
            val rk0 = Bootstrap.deriveResetRootKey(idShared, prekeySS, newR, resetNonce)
            val rowId = contact.id.toByteArray(Charsets.UTF_8)
            val (rkW, rkH) = wrapMac.wrapAndMac(COL_RK, rowId, rk0)
            rk0.fill(0)

            // Role decided from on-disk peer identity, not the (absent) inbound header.
            val peerIdPub = android.util.Base64.decode(contact.publicKeyBase64, android.util.Base64.NO_WRAP)
            val peerFp = Bootstrap.fingerprintBytes(peerIdPub)
            val myRoleIsBob = compareUnsignedBytes(ownFingerprint32, peerFp) >= 0

            var wiped = contact.copy(
                dhs_priv_wrapped = null,
                dhs_priv_hmac = null,
                dhs_pub = null,
                dhr_pub = null,
                rk_wrapped = rkW,
                rk_hmac = rkH,
                cks_wrapped = null,
                cks_hmac = null,
                ckr_wrapped = null,
                ckr_hmac = null,
                ns = 0,
                nr = 0,
                pn = 0,
                reset_epoch = newR,
                reset_nonce = resetNonce.copyOf(),
                expecting_ack = 1,
                reset_started_at = now
            )
            wiped = ensureMyPostResetEph(wiped, myRoleIsBob)
            discardFramesOfOldSession(contact.id)
            // Only our own older requests. A reply that the peer has not confirmed stays:
            // it carries the prekey that the peer needs to open this request.
            outbox.deleteResetRoleBlocking(contact.id, PendingOutboundFrameEntity.RESET_ROLE_INITIATION)

            // §3.2 §6.6 — wipe stale previous + orphaned pending rows before staging the new
            // pending(newR). A previous prekey without expiry belongs to an unconfirmed reply.
            val raw = db.openHelper.writableDatabase
            raw.execSQL(
                "DELETE FROM prekey_epochs WHERE contact_id = ? AND " +
                    "(status = 'pending' OR (status = 'previous' AND expires_at IS NOT NULL))",
                arrayOf<Any>(contact.id)
            )

            // §6.2 stage pending(newR) with peer_pub=NULL — filled when ack=1 arrives.
            val newKp = Prekey.generate()
            val newPrekeyRowId = PrekeyEpochEntity.rowIdFor(contact.id, newR)
            val (privW, privH) = wrapMac.wrapAndMac(
                PrekeyEpochEntity.COL_MY_PRIV, newPrekeyRowId, newKp.priv
            )
            newKp.priv.fill(0)
            db.prekeyEpochDao().insertBlocking(
                PrekeyEpochEntity(
                    contact_id = contact.id,
                    epoch = newR,
                    status = PrekeyEpochEntity.STATUS_PENDING,
                    my_priv_wrapped = privW,
                    my_priv_hmac = privH,
                    my_pub = newKp.pub.copyOf(),
                    peer_pub = null,
                    expires_at = null
                )
            )

            upsertContactBlocking(wiped)

            enqueueResetOutbound(
                contact = wiped,
                idShared = idShared,
                prekeySS = prekeySS,
                resetNonce = resetNonce,
                ack = ResetCrypto.ACK_INITIATOR,
                myRoleIsBob = myRoleIsBob,
                stagedPrekeyPub = newKp.pub,
                now = now
            )

            eventLog("reset.init contact=$contactId R=$newR role=${if (myRoleIsBob) "bob" else "alice"}")
            return Outcome.InitiatedReset
        } finally {
            prekeySS.fill(0)
        }
    }

    // ----- helpers -----

    private fun ensureMyPostResetEph(contact: ContactEntity, myRoleIsBob: Boolean): ContactEntity {
        if (!myRoleIsBob) return contact
        if (contact.dhs_priv_wrapped != null) return contact
        val kp = newX25519()
        val rowId = contact.id.toByteArray(Charsets.UTF_8)
        val (privW, privH) = wrapMac.wrapAndMac(COL_DHS_PRIV, rowId, kp.priv)
        kp.priv.fill(0)
        return contact.copy(
            dhs_priv_wrapped = privW,
            dhs_priv_hmac = privH,
            dhs_pub = kp.pub.copyOf()
        )
    }

    private fun ensurePeerPostResetEph(
        contact: ContactEntity,
        peerIsBob: Boolean,
        postResetEphPub: ByteArray
    ): ContactEntity {
        if (!peerIsBob) return contact
        if (contact.dhr_pub != null) return contact
        return contact.copy(dhr_pub = postResetEphPub.copyOf())
    }

    /** Window roll per §6.3. Returns `(window_start, current_count_in_window)`. */
    private fun rollInboundWindow(contact: ContactEntity, now: Long): Pair<Long, Int> {
        val ws = contact.inbound_reset_window_start
        val active = ws > 0 && (now - ws) < INBOUND_WINDOW_MS
        return if (active) ws to contact.inbound_reset_count_24h else now to 0
    }

    /** Queues a RESET into `contact.reset_epoch`: our request, or our reply to the peer's. */
    private fun enqueueResetOutbound(
        contact: ContactEntity,
        idShared: ByteArray,
        prekeySS: ByteArray,
        resetNonce: ByteArray,
        ack: Byte,
        myRoleIsBob: Boolean,
        stagedPrekeyPub: ByteArray,
        now: Long
    ) {
        val peerFp = peerFingerprintOf(contact)
        val postResetEphPub = if (myRoleIsBob) {
            requireNotNull(contact.dhs_pub) { "Bob-role outbound RESET requires dhs_pub" }.copyOf()
        } else {
            ByteArray(ResetCrypto.POST_RESET_EPH_PUB_BYTES) // 32 zero bytes
        }
        val uuid = newUuid().also { require(it.size == FrameCodec.UUID_BYTES) }
        val kReset = ResetCrypto.deriveKReset(
            idShared, prekeySS, ownFingerprint32, peerFp, resetNonce, contact.reset_epoch
        )
        val wire = try {
            ResetCrypto.encode(
                senderFp = ownFingerprint32,
                recipFp = peerFp,
                resetNonce = resetNonce,
                R = contact.reset_epoch,
                uuid = uuid,
                timestampMs = now,
                plaintext = ResetCrypto.Plaintext(
                    ack = ack,
                    postResetEphPub = postResetEphPub,
                    stagedPrekeyPub = stagedPrekeyPub
                ),
                kReset = kReset
            )
        } finally {
            kReset.fill(0)
        }
        val (wrapped, hmac) = wrapMac.wrapAndMac(
            RatchetSealer.COL_WRAPPED_FRAME, uuid, wire
        )
        db.pendingOutboundFrameDao().insertBlocking(
            PendingOutboundFrameEntity(
                uuid = uuid,
                contact_id = contact.id,
                frame_kind = PendingOutboundFrameEntity.FRAME_KIND_RESET,
                wrapped_frame = wrapped,
                frame_hmac = hmac,
                created_at = now,
                attempts = 0,
                session_epoch = contact.reset_epoch,
                reset_role = if (ack == ResetCrypto.ACK_INITIATOR) PendingOutboundFrameEntity.RESET_ROLE_INITIATION
                else PendingOutboundFrameEntity.RESET_ROLE_REPLY
            )
        )
    }

    private fun peerFingerprintOf(contact: ContactEntity): ByteArray {
        val pub = android.util.Base64.decode(contact.publicKeyBase64, android.util.Base64.NO_WRAP)
        return Bootstrap.fingerprintBytes(pub)
    }

    /** `X25519(my_priv, peer_pub)` of one prekey row. The holder MUST wipe [sharedSecret] after use. */
    private class PrekeySecret(val epoch: Int, val sharedSecret: ByteArray)

    private fun loadActivePrekeySS(contactId: String): PrekeySecret {
        val row = db.prekeyEpochDao().byStatusBlocking(contactId, PrekeyEpochEntity.STATUS_ACTIVE)
            ?: error("prekey_epochs.active row missing for contact $contactId")
        val peer = row.peer_pub
            ?: error("prekey_epochs.active.peer_pub NULL for contact $contactId")
        return derivePrekeySecret(row, peer)
    }

    /** Null if there is none or it expired. No expiry date means that the peer may still need it. */
    private fun loadPreviousPrekeySS(contactId: String, now: Long): PrekeySecret? {
        val row = db.prekeyEpochDao().byStatusBlocking(contactId, PrekeyEpochEntity.STATUS_PREVIOUS)
            ?: return null
        if (row.expires_at != null && row.expires_at <= now) return null
        val peer = row.peer_pub ?: return null
        return derivePrekeySecret(row, peer)
    }

    private fun derivePrekeySecret(row: PrekeyEpochEntity, peerPub: ByteArray): PrekeySecret {
        val myPriv = wrapMac.unwrapAndVerify(
            PrekeyEpochEntity.COL_MY_PRIV, PrekeyEpochEntity.rowIdFor(row.contact_id, row.epoch),
            row.my_priv_wrapped, row.my_priv_hmac
        )
        return try {
            PrekeySecret(row.epoch, Prekey.sharedSecret(myPriv, peerPub))
        } finally {
            myPriv.fill(0)
        }
    }

    private fun loadContactBlocking(contactId: String): ContactEntity =
        db.openHelper.writableDatabase
            .query("SELECT * FROM contacts WHERE id = ?", arrayOf(contactId))
            .use { c ->
                if (!c.moveToFirst()) throw IllegalStateException("contact $contactId not found")
                loadContactFromCursor(c)
            }

    private fun upsertContactBlocking(c: ContactEntity) {
        val raw = db.openHelper.writableDatabase
        val vals = android.content.ContentValues().apply {
            put("id", c.id); put("name", c.name); put("publicKeyBase64", c.publicKeyBase64)
            put("addedAt", c.addedAt); put("autoDeleteAfterMs", c.autoDeleteAfterMs)
            put("pending_repair", c.pending_repair)
            put("dhs_priv_wrapped", c.dhs_priv_wrapped); put("dhs_priv_hmac", c.dhs_priv_hmac)
            put("dhs_pub", c.dhs_pub); put("dhr_pub", c.dhr_pub)
            put("rk_wrapped", c.rk_wrapped); put("rk_hmac", c.rk_hmac)
            put("cks_wrapped", c.cks_wrapped); put("cks_hmac", c.cks_hmac)
            put("ckr_wrapped", c.ckr_wrapped); put("ckr_hmac", c.ckr_hmac)
            put("ns", c.ns); put("nr", c.nr); put("pn", c.pn)
            put("reset_epoch", c.reset_epoch); put("reset_nonce", c.reset_nonce)
            put("expecting_ack", c.expecting_ack)
            put("reset_started_at", c.reset_started_at)
            put("auto_reset_window_start", c.auto_reset_window_start)
            put("auto_reset_count_24h", c.auto_reset_count_24h)
            put("last_auto_reset_at", c.last_auto_reset_at)
            put("inbound_reset_window_start", c.inbound_reset_window_start)
            put("inbound_reset_count_24h", c.inbound_reset_count_24h)
            put("budget_exhausted_until", c.budget_exhausted_until)
            put("consecutive_aead_failures", c.consecutive_aead_failures)
            put("consecutive_aead_failures_window_start", c.consecutive_aead_failures_window_start)
            put("soft_prompt_dismissed_until", c.soft_prompt_dismissed_until)
        }
        // UPDATE not INSERT-OR-REPLACE: SQLite's CONFLICT_REPLACE strategy is
        // DELETE-then-INSERT, which cascades through ForeignKey.CASCADE on
        // `pending_outbound_frames`, `messages`, and `skipped_message_keys`.
        // Reset paths that intentionally drop those child rows do their own
        // explicit DELETEs (e.g. discardFramesOfOldSession) — they
        // don't lean on cascade.
        val rows = raw.update(
            "contacts",
            android.database.sqlite.SQLiteDatabase.CONFLICT_ABORT,
            vals,
            "id = ?",
            arrayOf<Any>(c.id)
        )
        check(rows == 1) { "expected exactly one contact row updated, got $rows for id=${c.id}" }
    }

    companion object {
        const val JUMP_AHEAD_CAP = 16
        const val INBOUND_MAX_PER_24H = 4
        const val INBOUND_WINDOW_MS = 24L * 60 * 60 * 1000
        const val BUDGET_EXHAUSTED_MS = 7L * 24 * 60 * 60 * 1000

        /**
         * §3.2 §6.6 — TTL applied to the row demoted from `active` to `previous`. A
         * RESET in flight that was keyed under the pre-rotation prekey can still be
         * opened within this window via [loadPreviousPrekeySS]. The side that accepted
         * the reset starts the window when the peer first uses the new session.
         */
        const val PREVIOUS_TTL_MS = 10L * 60L * 1000L

        private const val COL_RK = "contacts.rk_wrapped"
        private const val COL_DHS_PRIV = "contacts.dhs_priv_wrapped"

        private fun defaultUuidBytes(): ByteArray {
            val u = UUID.randomUUID()
            return ByteBuffer.allocate(16)
                .putLong(u.mostSignificantBits)
                .putLong(u.leastSignificantBits)
                .array()
        }

        private fun generateX25519KeyPair(): X25519KeyPair {
            val priv = X25519.generatePrivateKey()
            val pub = X25519.publicFromPrivate(priv)
            return X25519KeyPair(priv = priv, pub = pub)
        }

        private fun isValidX25519Public(pub: ByteArray): Boolean {
            if (pub.size != FrameCodec.DH_PUB_BYTES) return false
            if (FrameCodec.isAllZero(pub)) return false
            if (FrameCodec.isLowOrderX25519(pub)) return false
            return true
        }

        private fun compareUnsignedBytes(a: ByteArray, b: ByteArray): Int {
            require(a.size == b.size) { "fingerprint size mismatch" }
            for (i in a.indices) {
                val av = a[i].toInt() and 0xff
                val bv = b[i].toInt() and 0xff
                if (av != bv) return av - bv
            }
            return 0
        }
    }

    /** Internal X25519 keypair holder. `priv` is zero-wiped by callers after use. */
    class X25519KeyPair(val priv: ByteArray, val pub: ByteArray)
}
