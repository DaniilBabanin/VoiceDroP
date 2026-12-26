package com.voicedrop.crypto

import android.content.Context
import androidx.room.Room
import androidx.test.core.app.ApplicationProvider
import com.google.crypto.tink.subtle.X25519
import com.voicedrop.network.FrameCodec
import com.voicedrop.storage.AppDatabase
import com.voicedrop.storage.ContactEntity
import com.voicedrop.storage.MessageEntity
import com.voicedrop.storage.PendingOutboundFrameEntity
import com.voicedrop.storage.PrekeyEpochEntity
import com.voicedrop.storage.TransportType
import com.voicedrop.util.MessageIds
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.Mac
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.security.MessageDigest
import java.security.SecureRandom

/**
 * DR7 + DR8 — `PersistenceInvariantsTest` (encrypt-path + decrypt-path).
 *
 * The mutex-regression test `concurrent_twoEncryptsOnSameContact_noKeyReuse` is
 * load-bearing — see [dr7-encrypt-path.md] §8.3 and [00-overview.md §4]. Do not
 * delete it. If it stops working, ratchet AEAD keys are being reused under the
 * zero ChaCha20-Poly1305 nonce — catastrophic.
 *
 * Tests run under Robolectric so we can use a real in-memory Room without
 * pulling in Android KeyStore. A small AES-GCM + HMAC-SHA256 [TestWrapMac]
 * stands in for [KeyManager], honouring the DR2 wrap/MAC contract.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [33])
class PersistenceInvariantsTest {

    // Two DBs — one per device — mirrors production (Alice and Bob are on
    // separate phones with separate Room files). A single shared Room would
    // cause Alice's outbound `messages.uuid` row to collide with Bob's
    // ledger of received frames, making Bob's
    // first receive of a fresh frame fall through `handleDuplicate` before
    // his ratchet has been advanced, throwing `AwaitingFirstReceive`.
    private lateinit var aliceDb: AppDatabase
    private lateinit var bobDb: AppDatabase
    private lateinit var wrapMac: TestWrapMac

    @Before
    fun setUp() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        aliceDb = Room.inMemoryDatabaseBuilder(context, AppDatabase::class.java)
            .allowMainThreadQueries()
            .build()
        bobDb = Room.inMemoryDatabaseBuilder(context, AppDatabase::class.java)
            .allowMainThreadQueries()
            .build()
        wrapMac = TestWrapMac()
        ContactMutexRegistry.clear()
    }

    @After
    fun tearDown() {
        aliceDb.close()
        bobDb.close()
        ContactMutexRegistry.clear()
    }

    // ---------- Tests ----------

    @Test
    fun encrypt_advancesChainAndPersistsOutbox() = runBlocking {
        val pair = bootstrapPair()
        seedAliceContact(pair)

        val transmitted = mutableListOf<ByteArray>()
        val sender = sender(pair, transmit = { _, bytes -> transmitted += bytes })

        val sent = sender.encryptAndSend(pair.aliceContactId, "hello".toByteArray()) { hex, _, now ->
            outboundMessage(hex, pair.aliceContactId, now)
        }

        assertEquals(0, sent.n)
        assertEquals(0, sent.pn)
        assertEquals(1, aliceDb.pendingOutboundFrameDao().countForContact(pair.aliceContactId))
        // Wire bytes ALSO went through transmit (post-commit).
        assertEquals(1, transmitted.size)
        assertArrayEquals(sent.wireBytes, transmitted.single())
        // Message row landed with delivery_state=PENDING.
        val msg = aliceDb.messageDao().getByUuid(sent.frameUuidHex)
        assertNotNull(msg); assertEquals(MessageEntity.DELIVERY_PENDING, msg!!.delivery_state)
        // Chain `n` consumed (next advance would be 1).
        val contactAfter = aliceDb.contactDao().getById(pair.aliceContactId)!!
        assertEquals(1, contactAfter.ns)
    }

    @Test
    fun encrypt_crashBeforeCommit_noStateChange() = runBlocking {
        val pair = bootstrapPair()
        seedAliceContact(pair)
        val beforeContact = aliceDb.contactDao().getById(pair.aliceContactId)!!

        // Force a crash inside the txn by making transmit a no-op but having buildMessage
        // throw. Room rolls back; ratchet state, outbox row, and message row must all be absent.
        val sender = sender(pair, transmit = { _, _ -> })
        try {
            sender.encryptAndSend(pair.aliceContactId, "boom".toByteArray()) { _, _, _ ->
                throw RuntimeException("simulated crash inside txn")
            }
            fail("expected crash")
        } catch (e: RuntimeException) {
            assertEquals("simulated crash inside txn", e.message)
        }

        val afterContact = aliceDb.contactDao().getById(pair.aliceContactId)!!
        assertEquals("ns must not advance on rollback", beforeContact.ns, afterContact.ns)
        assertArrayEquals(beforeContact.rk_wrapped, afterContact.rk_wrapped)
        // rk_hmac equality also confirms the wrap wasn't committed.
        assertArrayEquals(beforeContact.rk_hmac, afterContact.rk_hmac)
        assertEquals(0, aliceDb.pendingOutboundFrameDao().countForContact(pair.aliceContactId))
    }

    @Test
    fun encrypt_crashAfterCommit_outboxReplayable() = runBlocking {
        // Simulate post-commit crash: transmit throws AFTER the txn closes. The row
        // must stay in outbox and the chain `n` must have advanced ("consumed").
        val pair = bootstrapPair()
        seedAliceContact(pair)
        val sender = sender(pair, transmit = { _, _ -> error("network down") })

        val sent = sender.encryptAndSend(pair.aliceContactId, "queued".toByteArray()) { hex, _, now ->
            outboundMessage(hex, pair.aliceContactId, now)
        }

        // Row is persisted and recoverable: unwrap+verify the outbox blob and check
        // it matches the wire bytes the sender returned.
        val row = aliceDb.pendingOutboundFrameDao().getByUuid(sent.frameUuid)
        assertNotNull(row)
        val unwrapped = wrapMac.unwrapAndVerify(
            "pending_outbound_frames.wrapped_frame", row!!.uuid, row.wrapped_frame, row.frame_hmac
        )
        assertArrayEquals(sent.wireBytes, unwrapped)
        // Chain `n` consumed.
        assertEquals(1, aliceDb.contactDao().getById(pair.aliceContactId)!!.ns)
    }

    @Test
    fun expectingAck_throwsSessionResetInProgress() = runBlocking {
        val pair = bootstrapPair()
        seedAliceContact(pair, expectingAck = 1)
        val sender = sender(pair, transmit = { _, _ -> })
        try {
            sender.encryptAndSend(pair.aliceContactId, "blocked".toByteArray()) { hex, _, now ->
                outboundMessage(hex, pair.aliceContactId, now)
            }
            fail("expected SessionResetInProgress")
        } catch (_: SessionResetInProgress) { /* ok */ }
        assertEquals(0, aliceDb.pendingOutboundFrameDao().countForContact(pair.aliceContactId))
    }

    @Test
    fun bobRole_sendBeforeFirstReceive_throwsAwaitingFirstReceive() = runBlocking {
        val pair = bootstrapPair()
        seedBobContact(pair)
        val sender = sender(pair, db = bobDb, ownFp = pair.bobFingerprint, transmit = { _, _ -> })
        try {
            sender.encryptAndSend(pair.bobContactId, "too soon".toByteArray()) { hex, _, now ->
                outboundMessage(hex, pair.bobContactId, now)
            }
            fail("expected AwaitingFirstReceive")
        } catch (_: AwaitingFirstReceive) { /* ok */ }
        // Nothing leaked into outbox.
        assertEquals(0, bobDb.pendingOutboundFrameDao().countForContact(pair.bobContactId))
    }

    /**
     * §8.3 mutex regression guard. 50 parallel encrypts on the same contact must
     * produce 50 distinct chain positions and 50 distinct frames that the peer
     * can decrypt without any AEAD failure.
     *
     * Without the mutex, multiple coroutines would race to derive `mk` for the
     * same `n`, AEAD-seal under the same key+zero-nonce, and produce key reuse
     * under ChaCha20-Poly1305. Any duplicate `n` value below is that signal.
     */
    @Test
    fun concurrent_twoEncryptsOnSameContact_noKeyReuse() = runBlocking {
        val pair = bootstrapPair()
        seedAliceContact(pair)
        val transmitted = java.util.Collections.synchronizedList(mutableListOf<ByteArray>())
        val sender = sender(pair, transmit = { _, bytes -> transmitted += bytes })

        val N = 50
        val sents = (0 until N).map { i ->
            async(Dispatchers.IO) {
                sender.encryptAndSend(pair.aliceContactId, "msg-$i".toByteArray()) { hex, _, now ->
                    outboundMessage(hex, pair.aliceContactId, now)
                }
            }
        }.awaitAll()

        // All chain positions distinct, covering [0, N).
        val ns = sents.map { it.n }.toSortedSet()
        assertEquals((0 until N).toSet(), ns)
        // All under the same DHs.pub (no DH ratchet on the send side mid-batch).
        val dhPub0 = sents[0].dhPub
        for (s in sents) assertArrayEquals(dhPub0, s.dhPub)

        // Peer decrypts every frame; sort by `n` so Bob walks the chain in order and
        // we don't exercise the skipped-key path (that's a separate test).
        val bobState = pair.bobState
        val bobSkipped = SkippedKeyMap()
        val byN = sents.sortedBy { it.n }
        for (s in byN) {
            val decoded = (FrameCodec.decode(s.wireBytes) as FrameCodec.DecodeResult.Ok).frame
            val pt = Ratchet.decrypt(
                bobState, bobSkipped,
                decoded.dhPub, decoded.pn, decoded.n, decoded.ciphertext, decoded.aad
            )
            assertTrue(String(pt).startsWith("msg-"))
        }
        // And both sides agree the chain reached N.
        assertEquals(N, aliceDb.contactDao().getById(pair.aliceContactId)!!.ns)
        assertEquals(N, aliceDb.pendingOutboundFrameDao().countForContact(pair.aliceContactId))
    }

    // ---------- DR8: decrypt path ----------

    /**
     * Finding #2 / B1 — a duplicate DATA frame arriving while our RECEIPT is
     * STILL in the outbox is a pure no-op: the sending chain MUST NOT advance and
     * no second RECEIPT row may appear. (Replaces the pre-fix test that asserted
     * the now-fixed "ns advances per duplicate" behavior.)
     */
    @Test
    fun decrypt_duplicateWhileReceiptPending_isNoOp() = runBlocking {
        val pair = bootstrapPair()
        seedAliceContact(pair)
        seedBobContact(pair)

        val aliceTransmitted = mutableListOf<ByteArray>()
        val aliceSender = sender(pair, transmit = { _, b -> aliceTransmitted += b })
        aliceSender.encryptAndSend(pair.aliceContactId, "hello-bob".toByteArray()) { hex, _, now ->
            outboundMessage(hex, pair.aliceContactId, now)
        }
        val decoded = (FrameCodec.decode(aliceTransmitted.single()) as FrameCodec.DecodeResult.Ok).frame

        val receiver = receiver(pair)
        val first = receiver.receive(pair.bobContactId, decoded) { plaintext, hex, _, ts ->
            inboundMessage(hex, pair.bobContactId, plaintext, ts)
        }
        assertTrue(first is RatchetDecryptAndPersist.Result.Delivered)
        val afterFirst = bobDb.contactDao().getById(pair.bobContactId)!!
        assertEquals(1, afterFirst.nr)
        assertEquals(1, afterFirst.ns)
        assertEquals(1, bobDb.pendingOutboundFrameDao().countForContact(pair.bobContactId))

        // RECEIPT still pending (not drained). Replay the SAME frame twice.
        repeat(2) {
            val dup = receiver.receive(pair.bobContactId, decoded) { _, _, _, _ ->
                fail("buildInboundMessage must not be called on dedup path")
                throw IllegalStateException("unreachable")
            }
            assertTrue(dup is RatchetDecryptAndPersist.Result.DuplicateData)
        }

        val afterDup = bobDb.contactDao().getById(pair.bobContactId)!!
        assertEquals("nr unchanged", afterFirst.nr, afterDup.nr)
        assertEquals("ns MUST NOT advance while a RECEIPT is pending", 1, afterDup.ns)
        assertEquals("no second RECEIPT row", 1, bobDb.pendingOutboundFrameDao().countForContact(pair.bobContactId))
        assertEquals("still one message row", 1, bobDb.messageDao().getByContactList(pair.bobContactId).size)
    }

    /**
     * Finding #2 / recovery — once our RECEIPT has DRAINED from the outbox (peer
     * never got it), a re-delivered DATA legitimately re-enqueues exactly ONE
     * RECEIPT and advances Ns exactly once. Preserves "RECEIPT lost, peer retried".
     */
    @Test
    fun decrypt_duplicateAfterReceiptDrained_reEnqueuesOneReceipt_advancesNsOnce() = runBlocking {
        val pair = bootstrapPair()
        seedAliceContact(pair)
        seedBobContact(pair)

        val aliceTransmitted = mutableListOf<ByteArray>()
        val aliceSender = sender(pair, transmit = { _, b -> aliceTransmitted += b })
        aliceSender.encryptAndSend(pair.aliceContactId, "hello-bob".toByteArray()) { hex, _, now ->
            outboundMessage(hex, pair.aliceContactId, now)
        }
        val decoded = (FrameCodec.decode(aliceTransmitted.single()) as FrameCodec.DecodeResult.Ok).frame

        val receiver = receiver(pair)
        receiver.receive(pair.bobContactId, decoded) { plaintext, hex, _, ts ->
            inboundMessage(hex, pair.bobContactId, plaintext, ts)
        }
        // Simulate the replay worker transmitting + deleting the RECEIPT row.
        val pending = bobDb.pendingOutboundFrameDao().getByContact(pair.bobContactId).single()
        bobDb.pendingOutboundFrameDao().deleteByUuid(pending.uuid)
        assertEquals(0, bobDb.pendingOutboundFrameDao().countForContact(pair.bobContactId))

        val dup = receiver.receive(pair.bobContactId, decoded) { _, _, _, _ ->
            fail("buildInboundMessage must not be called on dedup path")
            throw IllegalStateException("unreachable")
        }
        assertTrue(dup is RatchetDecryptAndPersist.Result.DuplicateData)

        val after = bobDb.contactDao().getById(pair.bobContactId)!!
        assertEquals("ns advanced exactly once for the re-enqueued RECEIPT", 2, after.ns)
        assertEquals("exactly one fresh RECEIPT row", 1, bobDb.pendingOutboundFrameDao().countForContact(pair.bobContactId))
        // The re-enqueued RECEIPT acks the original DATA UUID.
        val row = bobDb.pendingOutboundFrameDao().getByContact(pair.bobContactId).single()
        assertArrayEquals(decoded.uuid, row.acked_uuid)
    }

    /**
     * Finding #2 / resend cap — after RECEIPT_RESEND_CAP genuine re-sends (each
     * following a drain), further re-deliveries are suppressed: no new RECEIPT,
     * Ns frozen. Bounds the patient-replay Ns drip.
     */
    @Test
    fun decrypt_resendCap_suppressesAfterK_andFreezesNs() = runBlocking {
        val pair = bootstrapPair()
        seedAliceContact(pair)
        seedBobContact(pair)

        val aliceTransmitted = mutableListOf<ByteArray>()
        val aliceSender = sender(pair, transmit = { _, b -> aliceTransmitted += b })
        aliceSender.encryptAndSend(pair.aliceContactId, "hello-bob".toByteArray()) { hex, _, now ->
            outboundMessage(hex, pair.aliceContactId, now)
        }
        val decoded = (FrameCodec.decode(aliceTransmitted.single()) as FrameCodec.DecodeResult.Ok).frame

        val receiver = receiver(pair)
        receiver.receive(pair.bobContactId, decoded) { plaintext, hex, _, ts ->
            inboundMessage(hex, pair.bobContactId, plaintext, ts)
        }

        // K genuine re-sends: drain then replay, each time.
        repeat(com.voicedrop.storage.OutboxMaintenance.RECEIPT_RESEND_CAP) {
            val row = bobDb.pendingOutboundFrameDao().getByContact(pair.bobContactId).single()
            bobDb.pendingOutboundFrameDao().deleteByUuid(row.uuid)
            receiver.receive(pair.bobContactId, decoded) { _, _, _, _ ->
                fail("dedup path must not build a message"); throw IllegalStateException()
            }
        }
        val nsAtCap = bobDb.contactDao().getById(pair.bobContactId)!!.ns
        assertEquals(com.voicedrop.storage.OutboxMaintenance.RECEIPT_RESEND_CAP,
            bobDb.receivedFrameDao().find(pair.bobContactId, decoded.uuid)!!.receipt_resends)

        // One more drained replay — now over the cap, must be suppressed.
        val row = bobDb.pendingOutboundFrameDao().getByContact(pair.bobContactId).single()
        bobDb.pendingOutboundFrameDao().deleteByUuid(row.uuid)
        val over = receiver.receive(pair.bobContactId, decoded) { _, _, _, _ ->
            fail("dedup path must not build a message"); throw IllegalStateException()
        }
        assertTrue(over is RatchetDecryptAndPersist.Result.DuplicateData)
        assertEquals("ns frozen at the cap", nsAtCap, bobDb.contactDao().getById(pair.bobContactId)!!.ns)
        assertEquals("no new RECEIPT enqueued past the cap", 0,
            bobDb.pendingOutboundFrameDao().countForContact(pair.bobContactId))
        assertEquals("resend count frozen at K", com.voicedrop.storage.OutboxMaintenance.RECEIPT_RESEND_CAP,
            bobDb.receivedFrameDao().find(pair.bobContactId, decoded.uuid)!!.receipt_resends)
    }

    /**
     * Finding #2 / B2 — when a contact is already at the RECEIPT cap, a fresh DATA
     * delivery still persists the message and advances the receive chain, but does
     * NOT enqueue a RECEIPT (no Ns burn). DATA rows are never touched.
     */
    @Test
    fun decrypt_freshDelivery_atReceiptCap_refusesReceipt_keepsMessage() = runBlocking {
        val pair = bootstrapPair()
        seedAliceContact(pair)
        seedBobContact(pair)

        // Saturate Bob's outbox with cap-many RECEIPT rows for this contact.
        val cap = com.voicedrop.storage.OutboxMaintenance.OUTBOX_RECEIPT_CAP_PER_CONTACT
        for (i in 0 until cap) {
            bobDb.pendingOutboundFrameDao().insertBlocking(
                com.voicedrop.storage.PendingOutboundFrameEntity(
                    uuid = ByteArray(16).also { it[0] = (i and 0xff).toByte(); it[1] = ((i shr 8) and 0xff).toByte() },
                    contact_id = pair.bobContactId,
                    frame_kind = com.voicedrop.storage.PendingOutboundFrameEntity.FRAME_KIND_RECEIPT,
                    wrapped_frame = ByteArray(8),
                    frame_hmac = ByteArray(8),
                    created_at = i.toLong(),
                    acked_uuid = ByteArray(16).also { it[0] = (i and 0xff).toByte(); it[1] = ((i shr 8) and 0xff).toByte() }
                )
            )
        }

        val aliceTransmitted = mutableListOf<ByteArray>()
        val aliceSender = sender(pair, transmit = { _, b -> aliceTransmitted += b })
        aliceSender.encryptAndSend(pair.aliceContactId, "over-cap".toByteArray()) { hex, _, now ->
            outboundMessage(hex, pair.aliceContactId, now)
        }
        val decoded = (FrameCodec.decode(aliceTransmitted.single()) as FrameCodec.DecodeResult.Ok).frame

        val nsBefore = bobDb.contactDao().getById(pair.bobContactId)!!.ns
        val receiver = receiver(pair)
        val res = receiver.receive(pair.bobContactId, decoded) { plaintext, hex, _, ts ->
            inboundMessage(hex, pair.bobContactId, plaintext, ts)
        }

        assertTrue("message still delivered", res is RatchetDecryptAndPersist.Result.Delivered)
        val after = bobDb.contactDao().getById(pair.bobContactId)!!
        assertEquals("receive chain advanced", 1, after.nr)
        assertEquals("no RECEIPT enqueued at cap → Ns not burned", nsBefore, after.ns)
        assertEquals("message row persisted", 1, bobDb.messageDao().getByContactList(pair.bobContactId).size)
        assertEquals("still exactly cap RECEIPT rows", cap,
            bobDb.pendingOutboundFrameDao().countPendingReceiptsForContactBlocking(pair.bobContactId))
    }

    /**
     * §4.4 clone-then-commit. A frame with valid header but tampered ciphertext
     * MUST leave the persisted state byte-for-byte identical. The DR14
     * consecutive-failure heuristic counter ticks up via an UPDATE OUTSIDE the
     * txn (§8.2) so AEAD-failure churn from an attacker can't lock the DB.
     */
    @Test
    fun aeadFailureLeavesStateUntouched() = runBlocking {
        val pair = bootstrapPair()
        seedAliceContact(pair)
        seedBobContact(pair)

        val transmitted = mutableListOf<ByteArray>()
        val aliceSender = sender(pair, transmit = { _, b -> transmitted += b })
        aliceSender.encryptAndSend(pair.aliceContactId, "valid".toByteArray()) { hex, _, now ->
            outboundMessage(hex, pair.aliceContactId, now)
        }
        val goodBytes = transmitted.single()

        // Flip a bit in the ciphertext body. FrameCodec.decode still succeeds
        // (header structure intact); AEAD verification fails.
        val badBytes = goodBytes.copyOf().also { bytes ->
            val ctStart = FrameCodec.AAD_LEN
            bytes[ctStart] = (bytes[ctStart].toInt() xor 0x01).toByte()
        }
        val tampered = (FrameCodec.decode(badBytes) as FrameCodec.DecodeResult.Ok).frame

        val bobBefore = bobDb.contactDao().getById(pair.bobContactId)!!
        val receiver = receiver(pair)
        try {
            receiver.receive(pair.bobContactId, tampered) { _, _, _, _ ->
                fail("buildInboundMessage must not be called on AEAD failure")
                throw IllegalStateException("unreachable")
            }
            fail("expected RatchetCryptoFailure")
        } catch (_: RatchetCryptoFailure) { /* ok */ }

        val bobAfter = bobDb.contactDao().getById(pair.bobContactId)!!
        // Persisted ratchet state byte-identical. Wrap IVs are random, so byte
        // equality on rk_wrapped is itself proof that saveRatchetState wasn't run.
        assertEquals(bobBefore.ns, bobAfter.ns)
        assertEquals(bobBefore.nr, bobAfter.nr)
        assertEquals(bobBefore.pn, bobAfter.pn)
        assertArrayEquals(bobBefore.dhs_pub, bobAfter.dhs_pub)
        assertArrayEquals(bobBefore.dhr_pub, bobAfter.dhr_pub)
        assertArrayEquals(bobBefore.rk_wrapped, bobAfter.rk_wrapped)
        assertArrayEquals(bobBefore.rk_hmac, bobAfter.rk_hmac)
        assertEquals(bobBefore.ckr_wrapped, bobAfter.ckr_wrapped)
        // No skipped-key rows leaked.
        assertEquals(0, bobDb.skippedMessageKeyDao().countForContact(pair.bobContactId))
        // No outbox row (no RECEIPT enqueued).
        assertEquals(0, bobDb.pendingOutboundFrameDao().countForContact(pair.bobContactId))
        // No message row.
        assertEquals(0, bobDb.messageDao().getByContactList(pair.bobContactId).size)
        // §8.2 counter ticked OUTSIDE the txn.
        assertEquals(1, bobAfter.consecutive_aead_failures)
    }

    /**
     * §8.3 mutex spans encrypt AND decrypt — DATA-receive (which enqueues a
     * RECEIPT, consuming a sending-chain step) racing against an outbound DATA
     * send must serialize. Assertion: post-batch Ns equals the count of ops
     * that consumed a sending-chain step, and every outbox row has a distinct
     * `n`. A duplicate `n` would mean key-reuse under the zero AEAD nonce.
     */
    @Test
    fun concurrent_encryptAndReceiptEnqueue_serializedByMutex() = runBlocking {
        val pair = bootstrapPair()
        seedAliceContact(pair)
        seedBobContact(pair)

        // Pre-generate Alice -> Bob frames so we can replay them on Bob in any order.
        val aliceTransmitted = java.util.Collections.synchronizedList(mutableListOf<ByteArray>())
        val aliceSender = sender(pair, transmit = { _, b -> aliceTransmitted += b })
        val nInbound = 4
        for (i in 0 until nInbound) {
            aliceSender.encryptAndSend(pair.aliceContactId, "alice-$i".toByteArray()) { hex, _, now ->
                outboundMessage(hex, pair.aliceContactId, now)
            }
        }
        val decoded = aliceTransmitted.map { (FrameCodec.decode(it) as FrameCodec.DecodeResult.Ok).frame }

        // Bob must decrypt at least the first frame BEFORE he can send (the role
        // wakes up his state.dhrPub + state.cks). Process frame[0] serially.
        val bobReceiver = receiver(pair)
        bobReceiver.receive(pair.bobContactId, decoded[0]) { plaintext, hex, _, ts ->
            inboundMessage(hex, pair.bobContactId, plaintext, ts)
        }

        // From here: 3 more inbound decrypts AND 3 Bob-originated sends racing.
        val bobOutboundTransmitted = java.util.Collections.synchronizedList(mutableListOf<ByteArray>())
        val bobSender = sender(pair, db = bobDb, ownFp = pair.bobFingerprint) { _, bytes -> bobOutboundTransmitted += bytes }
        val nOutbound = 3
        val nInboundParallel = 3  // frames[1..3]
        val totalOps = nInboundParallel + nOutbound

        val jobs = buildList<kotlinx.coroutines.Deferred<Any>> {
            for (i in 1..nInboundParallel) add(
                async(Dispatchers.IO) {
                    bobReceiver.receive(pair.bobContactId, decoded[i]) { plaintext, hex, _, ts ->
                        inboundMessage(hex, pair.bobContactId, plaintext, ts)
                    }
                }
            )
            for (i in 0 until nOutbound) add(
                async(Dispatchers.IO) {
                    bobSender.encryptAndSend(pair.bobContactId, "bob-$i".toByteArray()) { hex, _, now ->
                        outboundMessage(hex, pair.bobContactId, now)
                    }
                }
            )
        }
        jobs.awaitAll()

        // Bob's first frame[0] consumed one ns step (for its RECEIPT). Each of
        // the parallel inbound frames consumes one more (RECEIPT). Each of the
        // parallel sends consumes one more (DATA). Total ns = 1 + totalOps.
        val bobAfter = bobDb.contactDao().getById(pair.bobContactId)!!
        val expectedNs = 1 + totalOps
        assertEquals("ns advanced exactly once per send-chain consumer", expectedNs, bobAfter.ns)
        assertEquals("nr advanced once per inbound DATA", nInbound, bobAfter.nr)

        // Inspect Bob's outbox: 1 RECEIPT (frame[0]) + 3 RECEIPTs (parallel) + 3 DATAs (parallel) = 7 rows.
        val outbox = bobDb.pendingOutboundFrameDao().getByContact(pair.bobContactId)
        assertEquals(expectedNs, outbox.size)

        // No (dhPub, n) collision. All Bob-outbox frames share Bob's DHs.pub
        // since neither send nor inbound-receipt rotates his DHs without an
        // intervening dhRatchetReceive on a fresh peer DH — and Alice didn't
        // rotate in this batch. So they must form a distinct set on `n` alone.
        val outboxFrames = outbox.map { row ->
            val wire = wrapMac.unwrapAndVerify(
                "pending_outbound_frames.wrapped_frame", row.uuid, row.wrapped_frame, row.frame_hmac
            )
            (FrameCodec.decode(wire) as FrameCodec.DecodeResult.Ok).frame
        }
        val dhPub0 = outboxFrames[0].dhPub
        for (f in outboxFrames) assertArrayEquals(
            "all Bob's outbox frames must share his DHs.pub (no mid-batch rotation)", dhPub0, f.dhPub
        )
        val ns = outboxFrames.map { it.n }.toSortedSet()
        assertEquals(
            "distinct chain positions, no key reuse",
            (0 until expectedNs).toSet(),
            ns
        )
    }

    /**
     * DR16 §10.1 — `reset_divergentResetNonces_surfaceAsAeadFailure`.
     *
     * Force Alice and Bob to bootstrap with different `resetNonce` at the same
     * `R`. The DR5 nonce-mixing rule says `RK_0` then differs between the two
     * sides, and the property the test guards is that the divergence surfaces
     * as an AEAD failure on the FIRST post-reset DATA frame — never as a
     * silent corruption.
     *
     * Setup is synthetic (overwrite `rk` directly via [overwriteRk]) — we do
     * not drive [ResetReceive] through both sides because:
     *  - The convergence protocol (ACK exchange, `expecting_ack` clearance)
     *    is owned by [ResetReceiveTest].
     *  - The KDF correctness (`deriveResetRootKey` → distinct `RK_0` per
     *    nonce) is locked by `BootstrapTest.bootstrap_RK0_goldenVector_reset`.
     * This test owns ONLY the cryptographic property "divergent `RK_0` at
     * same `R` → AEAD failure".
     *
     * Also asserts the DR14 consecutive-failure heuristic counter advances —
     * if it didn't, the soft prompt would never trigger and the user couldn't
     * recover via manual reset.
     */
    @Test
    fun reset_divergentResetNonces_surfaceAsAeadFailure() = runBlocking {
        val pair = bootstrapPair()
        seedAliceContact(pair)
        seedBobContact(pair)

        // Synthetic idShared — both sides agree (it's peer-identity material
        // that survives resets). Value is irrelevant to the property under
        // test as long as the same bytes feed both KDF calls.
        val idShared = ByteArray(32) { (0xC0 + it).toByte() }
        val nonceA = ByteArray(16) { (0x10 + it).toByte() }
        val nonceB = ByteArray(16) { (0x80 + it).toByte() }
        val R = 1

        // Synthetic prekeySS — value doesn't matter for this nonce-divergence test,
        // only that both sides agree (mirrors how idShared is treated above).
        val prekeySS = ByteArray(32) { (0x55 + it).toByte() }
        val rkA = Bootstrap.deriveResetRootKey(idShared, prekeySS, R, nonceA)
        val rkB = Bootstrap.deriveResetRootKey(idShared, prekeySS, R, nonceB)
        assertFalse(
            "deriveResetRootKey must surface nonce differences in RK_0",
            rkA.contentEquals(rkB)
        )

        overwriteRk(pair.aliceContactId, aliceDb, rkA, pair.aliceInitial)
        overwriteRk(pair.bobContactId, bobDb, rkB, pair.bobInitial)

        val transmitted = mutableListOf<ByteArray>()
        val sender = sender(pair, transmit = { _, b -> transmitted += b })
        sender.encryptAndSend(pair.aliceContactId, "post-reset".toByteArray()) { hex, _, now ->
            outboundMessage(hex, pair.aliceContactId, now)
        }

        val frame = (FrameCodec.decode(transmitted.single()) as FrameCodec.DecodeResult.Ok).frame
        val receiver = receiver(pair)
        try {
            receiver.receive(pair.bobContactId, frame) { _, hex, _, ts ->
                inboundMessage(hex, pair.bobContactId, ByteArray(0), ts)
            }
            fail("expected RatchetCryptoFailure on divergent post-reset RK")
        } catch (_: RatchetCryptoFailure) {
            // expected — AEAD fired
        }

        val bob = bobDb.contactDao().getById(pair.bobContactId)!!
        assertEquals("DR14 counter must advance on AEAD failure", 1, bob.consecutive_aead_failures)
    }

    /**
     * DR16 §10.1 — `reset_lostThenAutoReset_convergesAtSameR`.
     *
     * Scenario test: Alice triggers a manual reset; her RESET frame is dropped
     * on the wire (so Bob never sees Alice's `resetNonce`). Bob's auto-reset
     * path independently fires at the SAME `R` with HIS own `resetNonce`.
     * Both sides agree on `R` but disagree on `RK_0` → first DATA AEAD-fails.
     *
     * The scenario is what [reset_divergentResetNonces_surfaceAsAeadFailure]
     * is REGRESSION-GUARDING. Kept as a separate named test because the DR16
     * catalog enumerates the scenario explicitly: if a future refactor breaks
     * the nonce-mixing property, both names will fail and the diagnostic is
     * unambiguous.
     */
    @Test
    fun reset_lostThenAutoReset_convergesAtSameR() = runBlocking {
        val pair = bootstrapPair()
        seedAliceContact(pair)
        seedBobContact(pair)

        val idShared = ByteArray(32) { (0xD0 + it).toByte() }
        val R = 1
        val aliceManualNonce = ByteArray(16) { (0x20 + it).toByte() }
        val bobAutoNonce = ByteArray(16) { (0x90 + it).toByte() }

        val prekeySS = ByteArray(32) { (0x55 + it).toByte() }
        val rkA = Bootstrap.deriveResetRootKey(idShared, prekeySS, R, aliceManualNonce)
        val rkB = Bootstrap.deriveResetRootKey(idShared, prekeySS, R, bobAutoNonce)
        assertFalse(rkA.contentEquals(rkB))

        // Both sides synthetically bootstrap to the same R via different
        // nonces — mirrors the lost-wire / independent-auto-reset scenario.
        overwriteRk(pair.aliceContactId, aliceDb, rkA, pair.aliceInitial)
        overwriteRk(pair.bobContactId, bobDb, rkB, pair.bobInitial)

        val transmitted = mutableListOf<ByteArray>()
        val sender = sender(pair, transmit = { _, b -> transmitted += b })
        sender.encryptAndSend(pair.aliceContactId, "lost-then-auto".toByteArray()) { hex, _, now ->
            outboundMessage(hex, pair.aliceContactId, now)
        }

        val frame = (FrameCodec.decode(transmitted.single()) as FrameCodec.DecodeResult.Ok).frame
        val receiver = receiver(pair)
        try {
            receiver.receive(pair.bobContactId, frame) { _, hex, _, ts ->
                inboundMessage(hex, pair.bobContactId, ByteArray(0), ts)
            }
            fail("expected AEAD failure on diverged auto-reset")
        } catch (_: RatchetCryptoFailure) {
            // expected
        }

        val bob = bobDb.contactDao().getById(pair.bobContactId)!!
        assertEquals(1, bob.consecutive_aead_failures)
    }

    /** Handing a frame over can take minutes. Receiving from that contact must go on meanwhile. */
    @Test
    fun send_releasesTheContactBeforeTransmitting() = runBlocking {
        val pair = bootstrapPair()
        seedAliceContact(pair)
        var wasLocked: Boolean? = null
        sender(pair, transmit = { contactId, _ -> wasLocked = ContactMutexRegistry.forContact(contactId).isLocked })
            .encryptAndSend(pair.aliceContactId, "x".toByteArray()) { _, _, _ -> null }
        assertEquals(false, wasLocked)
    }

    /** Otherwise the caller goes on after its service was stopped. */
    @Test
    fun send_cancelledWhileTransmitting_isNotSwallowed() = runBlocking {
        val pair = bootstrapPair()
        seedAliceContact(pair)
        val sender = sender(pair, transmit = { _, _ -> throw CancellationException("stopped") })
        try {
            sender.encryptAndSend(pair.aliceContactId, "x".toByteArray()) { _, _, _ -> null }
            fail("cancellation was swallowed")
        } catch (_: CancellationException) {
        }
        assertEquals("the frame is still queued", 1, aliceDb.pendingOutboundFrameDao().getByContact(pair.aliceContactId).size)
    }

    /**
     * Both users reset before either request arrives. Until 2026-12-25 each side kept its
     * own nonce and this test asserted that their keys differ, so no message could be read
     * afterwards. Now the request of the lower fingerprint wins and the session works.
     */
    @Test
    fun reset_concurrentBothSides_endInOneWorkingSession() = runBlocking {
        val pair = bootstrapPair()
        seedAliceContact(pair)
        seedBobContact(pair)
        val idShared = ByteArray(32) { (0xA0 + it).toByte() }
        fun resetReceive(db: AppDatabase, ownFingerprint: ByteArray) = ResetReceive(
            db = db,
            wrapMac = wrapMac,
            ownFingerprint32 = ownFingerprint,
            idSharedSecretFor = { idShared.copyOf() },
            clock = { 1_000_000L }
        )
        val alice = resetReceive(aliceDb, pair.aliceFingerprint)
        val bob = resetReceive(bobDb, pair.bobFingerprint)
        alice.manualResetInitiate(pair.aliceContactId)
        bob.manualResetInitiate(pair.bobContactId)
        val aliceRequest = queuedReset(aliceDb, pair.aliceContactId)
        val bobRequest = queuedReset(bobDb, pair.bobContactId)

        assertSame(ResetReceive.Outcome.KeptOwnReset, alice.onResetFrame(pair.aliceContactId, bobRequest))
        assertSame(ResetReceive.Outcome.FreshReset, bob.onResetFrame(pair.bobContactId, aliceRequest))
        val bobReply = queuedReset(bobDb, pair.bobContactId)
        assertSame(ResetReceive.Outcome.Acknowledged, alice.onResetFrame(pair.aliceContactId, bobReply))

        val transmitted = mutableListOf<ByteArray>()
        sender(pair, transmit = { _, b -> transmitted += b })
            .encryptAndSend(pair.aliceContactId, "after both resets".toByteArray()) { hex, _, now ->
                outboundMessage(hex, pair.aliceContactId, now)
            }
        val frame = (FrameCodec.decode(transmitted.single()) as FrameCodec.DecodeResult.Ok).frame
        val received = receiver(pair).receive(pair.bobContactId, frame) { _, _, _, _ -> null }
        assertEquals("after both resets", String((received as RatchetDecryptAndPersist.Result.Delivered).plaintext))
    }

    private suspend fun queuedReset(db: AppDatabase, contactId: String): FrameCodec.DecodedFrame {
        val row = db.pendingOutboundFrameDao().getByContact(contactId)
            .single { it.frame_kind == PendingOutboundFrameEntity.FRAME_KIND_RESET }
        val wire = wrapMac.unwrapAndVerify(
            "pending_outbound_frames.wrapped_frame", row.uuid, row.wrapped_frame, row.frame_hmac
        )
        return (FrameCodec.decode(wire) as FrameCodec.DecodeResult.Ok).frame
    }

    /**
     * Overwrite a contact's persisted ratchet `rk` while keeping the original
     * bootstrap DH state. Used by reset-divergence tests to install a synthetic
     * post-reset RK_0 without driving the [ResetReceive] state machine.
     */
    private fun overwriteRk(
        contactId: String,
        db: AppDatabase,
        newRk: ByteArray,
        fromBootstrap: Bootstrap.InitialState
    ) = runBlocking {
        val state = RatchetState.fromBootstrap(fromBootstrap).also { it.rk = newRk.copyOf() }
        val current = db.contactDao().getById(contactId)!!
        val updated = RatchetStatePersistence.saveRatchetState(current, state, wrapMac)
        db.contactDao().upsert(updated)
    }

    // ---------- Test fixtures ----------

    private class Pair(
        val aliceContactId: String,    // local row id == "Bob from Alice's POV" (hex of Bob's idPub)
        val bobContactId: String,      // local row id == "Alice from Bob's POV" (hex of Alice's idPub)
        val aliceFingerprint: ByteArray,
        val bobFingerprint: ByteArray,
        val aliceIdPub: ByteArray,
        val bobIdPub: ByteArray,
        val aliceInitial: Bootstrap.InitialState,
        val bobInitial: Bootstrap.InitialState,
        val bobState: RatchetState,
        // §3.2 — per-side active prekey keypair
        val alicePrekey: Prekey.KeyPair,
        val bobPrekey: Prekey.KeyPair
    )

    /** Roll a pair until the local side rolls into the ALICE role (sends first). */
    private fun bootstrapPair(): Pair {
        var aPriv: ByteArray; var aPub: ByteArray
        var bPriv: ByteArray; var bPub: ByteArray
        while (true) {
            aPriv = X25519.generatePrivateKey()
            aPub = X25519.publicFromPrivate(aPriv)
            bPriv = X25519.generatePrivateKey()
            bPub = X25519.publicFromPrivate(bPriv)
            if (Bootstrap.decideRole(aPub, bPub) == Bootstrap.Role.ALICE) break
        }
        val aEphPriv = X25519.generatePrivateKey()
        val aEphPub = X25519.publicFromPrivate(aEphPriv)
        val bEphPriv = X25519.generatePrivateKey()
        val bEphPub = X25519.publicFromPrivate(bEphPriv)

        val aBoot = Bootstrap.computeInitialBootstrap(aPriv, aPub, bPub, aEphPriv, aEphPub, bEphPub)
        val bBoot = Bootstrap.computeInitialBootstrap(bPriv, bPub, aPub, bEphPriv, bEphPub, aEphPub)

        val alicePrekey = Prekey.generate()
        val bobPrekey = Prekey.generate()
        return Pair(
            aliceContactId = bPub.joinToString("") { "%02x".format(it) },
            bobContactId = aPub.joinToString("") { "%02x".format(it) },
            aliceFingerprint = Bootstrap.fingerprintBytes(aPub),
            bobFingerprint = Bootstrap.fingerprintBytes(bPub),
            aliceIdPub = aPub,
            bobIdPub = bPub,
            aliceInitial = aBoot,
            bobInitial = bBoot,
            bobState = RatchetState.fromBootstrap(bBoot),
            alicePrekey = alicePrekey,
            bobPrekey = bobPrekey
        )
    }

    private fun seedAliceContact(pair: Pair, expectingAck: Int = 0) {
        val initial = ContactEntity(
            id = pair.aliceContactId,
            name = "Bob",
            publicKeyBase64 = android.util.Base64.encodeToString(pair.bobIdPub, android.util.Base64.NO_WRAP),
            addedAt = 0L
        )
        val state = RatchetState.fromBootstrap(pair.aliceInitial)
        val withState = RatchetStatePersistence.saveRatchetState(initial, state, wrapMac)
            .copy(expecting_ack = expectingAck)
        runBlocking { aliceDb.contactDao().upsert(withState) }
        // §3.2 — Alice's active prekey: her own priv, peer = Bob's prekey pub.
        insertActivePrekey0(aliceDb, pair.aliceContactId, pair.alicePrekey, pair.bobPrekey.pub)
    }

    private fun seedBobContact(pair: Pair) {
        val initial = ContactEntity(
            id = pair.bobContactId,
            name = "Alice",
            publicKeyBase64 = android.util.Base64.encodeToString(pair.aliceIdPub, android.util.Base64.NO_WRAP),
            addedAt = 0L
        )
        val state = RatchetState.fromBootstrap(pair.bobInitial)
        val withState = RatchetStatePersistence.saveRatchetState(initial, state, wrapMac)
        runBlocking { bobDb.contactDao().upsert(withState) }
        // §3.2 — Bob's active prekey mirrors Alice's: prekeySS is symmetric.
        insertActivePrekey0(bobDb, pair.bobContactId, pair.bobPrekey, pair.alicePrekey.pub)
    }

    private fun insertActivePrekey0(
        db: AppDatabase,
        contactId: String,
        kp: Prekey.KeyPair,
        peerPrekeyPub: ByteArray
    ) = runBlocking {
        val rowId = PrekeyEpochEntity.rowIdFor(contactId, 0)
        val (privW, privH) = wrapMac.wrapAndMac(PrekeyEpochEntity.COL_MY_PRIV, rowId, kp.priv)
        db.prekeyEpochDao().insert(
            PrekeyEpochEntity(
                contact_id = contactId,
                epoch = 0,
                status = PrekeyEpochEntity.STATUS_ACTIVE,
                my_priv_wrapped = privW,
                my_priv_hmac = privH,
                my_pub = kp.pub,
                peer_pub = peerPrekeyPub,
                expires_at = null
            )
        )
    }

    /**
     * Sender bound to a specific device's DB. Defaults to Alice; pass [db] +
     * [ownFp] explicitly when the test exercises Bob's send path.
     */
    private fun sender(
        pair: Pair,
        db: AppDatabase = aliceDb,
        ownFp: ByteArray = pair.aliceFingerprint,
        transmit: suspend (String, ByteArray) -> Unit
    ): RatchetEncryptAndSend =
        RatchetEncryptAndSend(db, wrapMac, ownFp, transmit)

    /** Receiver bound to a specific device's DB. Defaults to Bob's side. */
    private fun receiver(
        pair: Pair,
        db: AppDatabase = bobDb,
        ownFp: ByteArray = pair.bobFingerprint
    ): RatchetDecryptAndPersist =
        RatchetDecryptAndPersist(db, wrapMac, ownFp)

    private fun outboundMessage(uuidHex: String, contactId: String, now: Long): MessageEntity =
        MessageEntity(
            uuid = uuidHex,
            contactId = contactId,
            direction = MessageEntity.DIRECTION_OUTBOUND,
            state = MessageEntity.STATE_OUTBOX,
            transport = TransportType.UNKNOWN,
            encryptedFilePath = null,
            durationMs = 0,
            deleteAfterMs = 0L,
            scheduledDeleteAt = 0L,
            transcription = null,
            createdAt = now,
            sentAt = 0L,
            deliveredAt = 0L
        )

    private fun inboundMessage(
        uuidHex: String,
        contactId: String,
        plaintext: ByteArray,
        wireTimestampMs: Long
    ): MessageEntity =
        MessageEntity(
            // Production stores inbound ids with dashes; a hex id here hid finding C.
            uuid = MessageIds.inbound(MessageIds.toFrameUuid(uuidHex)!!),
            contactId = contactId,
            direction = MessageEntity.DIRECTION_INBOUND,
            state = MessageEntity.STATE_DELIVERED,
            transport = TransportType.UNKNOWN,
            encryptedFilePath = null,
            durationMs = plaintext.size,
            deleteAfterMs = 0L,
            scheduledDeleteAt = 0L,
            transcription = null,
            createdAt = wireTimestampMs,
            sentAt = 0L,
            deliveredAt = wireTimestampMs
        )

    /**
     * Honest-to-DR2 fake: AES-GCM wrap (random key, in-process), HMAC-SHA256 binding,
     * exact same `column || 0x00 || rowId || 0x00 || wrapped` layout. Sufficient to
     * exercise the encrypt path without AndroidKeyStore.
     */
    private class TestWrapMac : WrapMac {
        private val wrapKey: SecretKey = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
        private val macKey: SecretKey = SecretKeySpec(ByteArray(32).also { SecureRandom().nextBytes(it) }, "HmacSHA256")

        override fun wrapAndMac(columnName: String, rowId: ByteArray, plain: ByteArray): kotlin.Pair<ByteArray, ByteArray> {
            val iv = ByteArray(12).also { SecureRandom().nextBytes(it) }
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.ENCRYPT_MODE, wrapKey, GCMParameterSpec(128, iv))
            val ctAndTag = cipher.doFinal(plain)
            val wrapped = iv + ctAndTag
            val hmac = bindingHmac(columnName, rowId, wrapped)
            return wrapped to hmac
        }

        override fun unwrapAndVerify(columnName: String, rowId: ByteArray, wrapped: ByteArray, hmac: ByteArray): ByteArray {
            val expected = bindingHmac(columnName, rowId, wrapped)
            if (!MessageDigest.isEqual(expected, hmac)) throw WrapHmacMismatch()
            val iv = wrapped.copyOfRange(0, 12)
            val ctAndTag = wrapped.copyOfRange(12, wrapped.size)
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, wrapKey, GCMParameterSpec(128, iv))
            return cipher.doFinal(ctAndTag)
        }

        private fun bindingHmac(column: String, rowId: ByteArray, wrapped: ByteArray): ByteArray =
            Mac.getInstance("HmacSHA256").run {
                init(macKey)
                update(column.toByteArray(Charsets.UTF_8))
                update(0x00.toByte())
                update(rowId)
                update(0x00.toByte())
                update(wrapped)
                doFinal()
            }
    }
}
