package com.voicedrop.testing

import android.content.Context
import android.util.Base64
import androidx.room.Room
import androidx.test.core.app.ApplicationProvider
import com.google.crypto.tink.subtle.X25519
import com.voicedrop.crypto.AutoResetTrigger
import com.voicedrop.crypto.Bootstrap
import com.voicedrop.crypto.MessagePayload
import com.voicedrop.crypto.RatchetDecryptAndPersist
import com.voicedrop.crypto.RatchetEncryptAndSend
import com.voicedrop.crypto.RatchetSealer
import com.voicedrop.crypto.RatchetState
import com.voicedrop.crypto.RatchetStatePersistence
import com.voicedrop.crypto.ResetReceive
import com.voicedrop.network.FrameOutcome
import com.voicedrop.network.Handover
import com.voicedrop.network.InboundFrameProcessor
import com.voicedrop.network.IngestRateLimiter
import com.voicedrop.network.PendingOutboxReplay
import com.voicedrop.notification.IncomingNotifier
import com.voicedrop.storage.AppDatabase
import com.voicedrop.storage.ContactEntity
import com.voicedrop.storage.MessageEntity
import com.voicedrop.storage.PendingOutboundFrameEntity
import com.voicedrop.storage.PrekeyEpochEntity
import com.voicedrop.storage.TransportType
import com.voicedrop.util.bytesToHex
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import java.io.Closeable
import java.io.File
import java.nio.file.Files

/** Time shared by the phones of one test. */
open class TestClock(open var now: Long = 1_800_000_000_000L)

/**
 * One phone: its own database, wrap keys, identity and files, running the production
 * send, receive and reset code. Nothing is transmitted. A test takes the frames from
 * [outbox] and hands them to the other phone's [receive], in any order or not at all.
 */
class TestPhone(private val clock: TestClock) : Closeable {
    private val identityPriv = X25519.generatePrivateKey()
    private val identityPub = X25519.publicFromPrivate(identityPriv)
    private val bootstrapPriv = X25519.generatePrivateKey()
    private val prekeyPriv = X25519.generatePrivateKey()
    private val fingerprint32 = Bootstrap.fingerprintBytes(identityPub)

    /** The id under which the other phone stores this one. */
    val fingerprint: String = bytesToHex(fingerprint32)
    lateinit var peerId: String
        private set
    private lateinit var peerIdentityPub: ByteArray

    val db: AppDatabase = Room.inMemoryDatabaseBuilder(
        ApplicationProvider.getApplicationContext<Context>(), AppDatabase::class.java
    ).allowMainThreadQueries().build()
    val wrapMac = FakeWrapMac()
    val messagesDir: File = Files.createTempDirectory("phone").toFile()
    val notifiedMessageIds = mutableListOf<String>()

    /** Called when something may have been queued: after [send], [receive] and a reset by the app. */
    var onQueued: () -> Unit = {}

    private val sender = RatchetEncryptAndSend(db, wrapMac, fingerprint32, { _, _ -> onQueued() }, { clock.now })
    private val receiver = RatchetDecryptAndPersist(db, wrapMac, fingerprint32, { clock.now })
    val resetReceive = ResetReceive(
        db, wrapMac, fingerprint32,
        idSharedSecretFor = { X25519.computeSharedSecret(identityPriv, peerIdentityPub) },
        clock = { clock.now }
    )
    val processor = InboundFrameProcessor(
        db = db,
        messagesDir = messagesDir,
        ownFingerprint = fingerprint,
        ratchetReceiver = receiver,
        resetReceive = resetReceive,
        autoResetTrigger = AutoResetTrigger(db, resetReceive, { clock.now }),
        ingestRateLimiter = IngestRateLimiter(clockMs = { clock.now }),
        notifier = object : IncomingNotifier {
            override fun notifyIncoming(contact: ContactEntity, uuid: String, durationMs: Int) {
                notifiedMessageIds += uuid
            }
            override fun cancelNotification(notifId: Int) = Unit
        },
        isKnownStranger = { false },
        onProcessed = { onQueued() },
        clock = { clock.now }
    )

    /** Stores [peer] the way `QrPairActivity.confirmPairing` does. */
    suspend fun pairWith(peer: TestPhone) {
        peerId = peer.fingerprint
        peerIdentityPub = peer.identityPub
        val initial = Bootstrap.computeInitialBootstrap(
            identityPriv, identityPub, peer.identityPub,
            bootstrapPriv, X25519.publicFromPrivate(bootstrapPriv), X25519.publicFromPrivate(peer.bootstrapPriv)
        )
        val contact = ContactEntity(
            id = peerId,
            name = "Peer",
            publicKeyBase64 = Base64.encodeToString(peer.identityPub, Base64.NO_WRAP),
            addedAt = clock.now
        )
        val state = RatchetState(
            dhsPriv = initial.dhsPriv, dhsPub = initial.dhsPub, dhrPub = initial.dhrPub, rk = initial.rootKey
        )
        db.contactDao().upsert(RatchetStatePersistence.saveRatchetState(contact, state, wrapMac))
        val (wrappedPriv, privHmac) = wrapMac.wrapAndMac(
            PrekeyEpochEntity.COL_MY_PRIV, PrekeyEpochEntity.rowIdFor(peerId, 0), prekeyPriv
        )
        db.prekeyEpochDao().insert(
            PrekeyEpochEntity(
                contact_id = peerId,
                epoch = 0,
                status = PrekeyEpochEntity.STATUS_ACTIVE,
                my_priv_wrapped = wrappedPriv,
                my_priv_hmac = privHmac,
                my_pub = X25519.publicFromPrivate(prekeyPriv),
                peer_pub = X25519.publicFromPrivate(peer.prekeyPriv),
                expires_at = null
            )
        )
    }

    /** Seals [payload] and returns its wire bytes. A voice payload also gets its message row. */
    suspend fun send(payload: ByteArray): ByteArray = sender.encryptAndSend(peerId, payload) { id, _, now ->
        (MessagePayload.parse(payload) as? MessagePayload.Parsed.Voice)?.let { voice ->
            MessageEntity(
                uuid = id,
                contactId = peerId,
                direction = MessageEntity.DIRECTION_OUTBOUND,
                state = MessageEntity.STATE_SENT,
                transport = TransportType.UNKNOWN,
                encryptedFilePath = File(messagesDir, "$id.opus").apply { writeBytes(voice.opusBytes) }.absolutePath,
                durationMs = voice.durationMs,
                deleteAfterMs = voice.deleteAfterMs,
                scheduledDeleteAt = 0L,
                transcription = null,
                createdAt = now,
                sentAt = now,
                deliveredAt = 0L
            )
        }
    }.wireBytes

    suspend fun receive(frame: ByteArray, lastTry: Boolean = true): FrameOutcome =
        processor.process(frame, TransportType.RELAY, lastTry)

    suspend fun outboxRows(kind: Int? = null): List<PendingOutboundFrameEntity> =
        db.pendingOutboundFrameDao().getByContact(peerId).filter { kind == null || it.frame_kind == kind }

    fun wireBytes(row: PendingOutboundFrameEntity): ByteArray = wrapMac.unwrapAndVerify(
        "pending_outbound_frames.wrapped_frame", row.uuid, row.wrapped_frame, row.frame_hmac
    )

    /** Wire bytes of all queued frames of [kind], which are removed as if the relay took them. */
    suspend fun takeOutbox(kind: Int): List<ByteArray> = outboxRows(kind).map { row ->
        db.pendingOutboundFrameDao().deleteByUuid(row.uuid)
        wireBytes(row)
    }

    /** The production outbox of this phone. [link] is the way to the peer. */
    fun outbox(dispatcher: CoroutineDispatcher = Dispatchers.IO, link: suspend (ByteArray) -> Handover) =
        PendingOutboxReplay(
            db, wrapMac, RatchetSealer(db, wrapMac, fingerprint32), { _, frame -> link(frame) }, { clock.now }, {}, dispatcher
        )

    /** Sends what is due, once. [link] returns false when the peer cannot be reached. */
    suspend fun flush(link: suspend (ByteArray) -> Boolean): PendingOutboxReplay.Pass =
        outbox { if (link(it)) Handover.DIRECT else Handover.NONE }.sendDue(peerId, RETRY_DELAY_MS)

    suspend fun contact(): ContactEntity = db.contactDao().getById(peerId)!!

    suspend fun messages(): List<MessageEntity> = db.messageDao().getByContactList(peerId)

    /** What the user can listen to, in the order it was sent. */
    suspend fun inboundTexts(): List<String> = messages()
        .filter { it.direction == MessageEntity.DIRECTION_INBOUND }
        .sortedBy { it.createdAt }
        .map { File(it.encryptedFilePath!!).readText() }

    override fun close() {
        db.close()
        messagesDir.deleteRecursively()
    }

    companion object {
        const val RETRY_DELAY_MS = 5_000L

        /** A paired couple: first the lower fingerprint ("Alice", who can send at once), then the higher. */
        suspend fun pair(clock: TestClock): Pair<TestPhone, TestPhone> {
            val (alice, bob) = listOf(TestPhone(clock), TestPhone(clock)).sortedBy { it.fingerprint }
            alice.pairWith(bob)
            bob.pairWith(alice)
            return alice to bob
        }

        /** Lets both phones exchange everything they have queued, until nothing changes any more. */
        suspend fun sync(one: TestPhone, other: TestPhone) = repeat(6) {
            one.flush { other.receive(it); true }
            other.flush { one.receive(it); true }
        }

        fun voice(text: String = "audio", deleteAfterMs: Long = 0L): ByteArray =
            MessagePayload.encodeVoice(1_000, deleteAfterMs, text.toByteArray())
    }
}
