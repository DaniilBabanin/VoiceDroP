package com.voicedrop.network

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.os.SystemClock
import android.util.Log
import com.voicedrop.crypto.AutoResetTrigger
import com.voicedrop.crypto.KeyManager
import com.voicedrop.crypto.RatchetDecryptAndPersist
import com.voicedrop.crypto.ResetReceive
import com.voicedrop.crypto.ResetRetransmitJob
import com.voicedrop.notification.NotificationHelper
import com.voicedrop.storage.AppDatabase
import com.voicedrop.storage.MessageRepository
import com.voicedrop.storage.TransportType
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.cancel
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withTimeoutOrNull
import okhttp3.OkHttpClient
import java.io.File
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.TimeUnit

/**
 * DR17.5 transport hub.
 *
 * Inbound: every transport hands its bytes to [InboundFrameProcessor]. Relay frames
 * come through a [RelayMailbox] per contact, which acknowledges and retries them.
 *
 * Outbound: [transmit] is crypto-free — the wire bytes are already sealed by
 * [com.voicedrop.crypto.RatchetEncryptAndSend]. Just picks a path (existing
 * connection, LAN, STUN/P2P, relay). On all-paths-fail it starts an
 * active-backoff retry loop that drives [PendingOutboxReplay.replayAll] until
 * the contact's outbox empties or the per-kind give-up cap fires.
 *
 * Replay triggers:
 *   - [NetworkCallback.onAvailable] → [PendingOutboxReplay.replayAll] +
 *     [ResetRetransmitJob.onConnectivityAvailable].
 *   - LAN discovery / signaling presence: peer appearance → `replayAll()`.
 *   - [onAppForeground] → `replayAll()`.
 *   - Active backoff: per tick → `replayAll()`, exit when the contact's outbox
 *     is empty.
 */
class ConnectionManager(
    private val context: Context,
    private val repository: MessageRepository,
    private val keyManager: KeyManager,
    private val workerUrl: String,
    private val db: AppDatabase,
    ratchetReceiver: RatchetDecryptAndPersist,
    resetReceive: ResetReceive,
    autoResetTrigger: AutoResetTrigger,
    ingestRateLimiter: IngestRateLimiter,
    private val pendingOutboxReplay: PendingOutboxReplay,
    private val resetRetransmitJob: ResetRetransmitJob,
    private val relayFallbackEnabled: Boolean = true
) {
    private val ownFingerprint = keyManager.getFingerprint()

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val httpClient = OkHttpClient.Builder()
        .connectTimeout(10, TimeUnit.SECONDS)
        .readTimeout(10, TimeUnit.SECONDS)
        .build()
    // ConcurrentHashMap: these maps are touched from transmit callers, backoff
    // coroutines, LAN discovery, signaling collectors and stop() concurrently;
    // computeIfAbsent makes per-contact mutex creation atomic.
    private val connections = ConcurrentHashMap<String, PeerConnection>()
    private val connectionTransports = ConcurrentHashMap<String, TransportType>()
    private val transmitMutexes = ConcurrentHashMap<String, Mutex>()
    private val backoffJobs = ConcurrentHashMap<String, Job>()
    private val connector = PeerConnector()
    private val stunClient = StunClient()

    // Bounds concurrent unsolicited inbound sockets (anyone can reach the port).
    private val inboundSemaphore = Semaphore(MAX_INBOUND_CONNECTIONS)

    // In-memory mirror of contact ids (= sender fingerprints, lowercase hex).
    // Lets the inbound processor drop unknown-sender frames before any rate-limit bucket
    // allocation or per-packet DB lookup — senderFp is attacker-controlled.
    private val knownContactIds = ConcurrentHashMap.newKeySet<String>()
    @Volatile private var knownContactsLoaded = false

    private val inbound = InboundFrameProcessor(
        db = db,
        messagesDir = File(context.filesDir, "messages"),
        ownFingerprint = ownFingerprint,
        ratchetReceiver = ratchetReceiver,
        resetReceive = resetReceive,
        autoResetTrigger = autoResetTrigger,
        ingestRateLimiter = ingestRateLimiter,
        notifier = NotificationHelper(context),
        isKnownStranger = { knownContactsLoaded && it !in knownContactIds }
    )
    private val relayClient = RelayClient(httpClient, workerUrl, ownFingerprint)

    // LAN peers seen via NSD — keyed by fingerprint
    private val lanPeers = ConcurrentHashMap<String, LanPeer>()

    // Persistent signaling connections for presence (one per contact)
    private val signalingClients = ConcurrentHashMap<String, SignalingClient>()

    private var lanDiscovery: LanDiscovery? = null
    private var listenPort: Int = 0
    private var listenServerSocket: ServerSocket? = null

    private val connectivityManager =
        context.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager

    private val networkCallback = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) {
            Log.i(TAG, "Network available — replaying outbox + reset retransmits")
            scope.launch {
                pendingOutboxReplay.replayAll()
                resetRetransmitJob.onConnectivityAvailable()
            }
        }
    }

    fun start() {
        Log.i(TAG, "start: ownFp=${ownFingerprint.take(8)} workerUrl=${workerUrl.ifBlank { "<blank>" }}")
        connectivityManager.registerNetworkCallback(
            NetworkRequest.Builder()
                .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                .build(),
            networkCallback
        )

        scope.launch {
            repository.getAllContacts().collect { contacts ->
                knownContactIds.retainAll(contacts.map { it.id }.toSet())
                knownContactIds.addAll(contacts.map { it.id })
                knownContactsLoaded = true
            }
        }

        listenPort = (10000..60000).random()
        Log.i(TAG, "Listening on port $listenPort")
        scope.launch { startListening() }
        scope.launch { startLanDiscovery() }
        if (workerUrl.isNotBlank()) scope.launch { startSignalingPresence() }
    }

    fun stop() {
        Log.i(TAG, "stop")
        runCatching { connectivityManager.unregisterNetworkCallback(networkCallback) }
        lanDiscovery?.stop()
        signalingClients.values.forEach { it.disconnect() }
        signalingClients.clear()
        listenServerSocket?.close()
        connections.values.forEach { it.close() }
        scope.cancel()
    }

    fun onAppForeground() {
        Log.i(TAG, "App foregrounded — replaying outbox")
        scope.launch { pendingOutboxReplay.replayAll() }
    }

    /**
     * Transmit pre-sealed wire bytes to [contactId]. Tries existing connection
     * → LAN → STUN/P2P → relay in order. On all-paths-fail kicks off an
     * active-backoff replay loop and returns [TransportType.UNKNOWN].
     *
     * Crypto-free: the bytes come from [com.voicedrop.crypto.RatchetEncryptAndSend]
     * (or [com.voicedrop.crypto.ResetReceive]) which has already inserted a row
     * into `pending_outbound_frames` — this method does NOT enqueue v1 outbox
     * actions or attempt retries beyond starting the backoff job. Per-kind
     * give-up caps live in [PendingOutboxReplay].
     */
    suspend fun transmit(contactId: String, frame: ByteArray): TransportType {
        val fp = contactId.take(8)
        Log.i(TAG, "transmit fp=$fp frameBytes=${frame.size}")
        val mutex = transmitMutexes.computeIfAbsent(contactId) { Mutex() }
        return mutex.withLock {
            val transport = when {
                tryExistingConnection(contactId, frame) ->
                    connectionTransports[contactId] ?: TransportType.UNKNOWN
                tryLanConnect(contactId, frame) -> TransportType.LAN
                tryStunConnect(contactId, frame) -> TransportType.P2P
                relayFallbackEnabled && tryRelayUpload(contactId, frame) -> TransportType.RELAY
                else -> {
                    Log.w(TAG, "transmit fp=$fp: all paths failed — starting backoff replay")
                    startActiveBackoff(contactId)
                    TransportType.UNKNOWN
                }
            }
            if (transport != TransportType.UNKNOWN) {
                Log.i(TAG, "transmit fp=$fp: delivered via transport=$transport")
            }
            transport
        }
    }

    private suspend fun tryExistingConnection(contactId: String, frame: ByteArray): Boolean {
        val fp = contactId.take(8)
        val conn = connections[contactId]
        if (conn == null) {
            if (VERBOSE) Log.d(TAG, "path1 fp=$fp: no existing connection")
            return false
        }
        return if (conn.isAlive) {
            try {
                conn.send(frame)
                Log.i(TAG, "path1 fp=$fp: sent via existing connection (transport=${connectionTransports[contactId]})")
                true
            } catch (e: Exception) {
                Log.w(TAG, "path1 fp=$fp: existing connection dead — ${e.message}")
                connections.remove(contactId)
                connectionTransports.remove(contactId)
                false
            }
        } else {
            if (VERBOSE) Log.d(TAG, "path1 fp=$fp: existing connection not alive")
            connections.remove(contactId)
            connectionTransports.remove(contactId)
            false
        }
    }

    private suspend fun tryLanConnect(contactId: String, frame: ByteArray): Boolean {
        val fp = contactId.take(8)
        val peer = lanPeers[contactId]
        if (peer == null) {
            if (VERBOSE) Log.d(TAG, "path2 fp=$fp: no LAN peer cached")
            return false
        }
        Log.i(TAG, "path2 fp=$fp: LAN peer at ${peer.host}:${peer.port}")
        return connectAndSend(contactId, peer.host, peer.port, frame, TransportType.LAN)
    }

    private suspend fun tryStunConnect(contactId: String, frame: ByteArray): Boolean {
        val fp = contactId.take(8)
        if (workerUrl.isBlank()) {
            Log.d(TAG, "path3 fp=$fp: skipped (no signaling URL)")
            return false
        }

        Log.d(TAG, "path3 fp=$fp: getting STUN address")
        val stunResult = stunClient.getPublicAddress()
        val ourIp = stunResult?.address?.hostAddress ?: run {
            Log.w(TAG, "path3 fp=$fp: STUN failed — no public address")
            return false
        }

        val ourStunStr = "$ourIp:$listenPort"
        val roomKey = deriveRoomKey(ownFingerprint, contactId)
        Log.i(TAG, "path3 fp=$fp: STUN=$ourStunStr room=${roomKey.take(16)}…")

        val peerHello: Signal.PeerHello? = try {
            coroutineScope {
                val sendClient = SignalingClient(workerUrl, ownFingerprint, keyManager)
                val collector = async {
                    withTimeoutOrNull(15_000L) {
                        var found: Signal.PeerHello? = null
                        sendClient.signals.collect { signal ->
                            when (signal) {
                                is Signal.PeerHello -> if (signal.fingerprint == contactId) {
                                    found = signal
                                    sendClient.disconnect()
                                }
                                is Signal.OutboxPing -> Log.d(TAG, "path3 fp=$fp: outbox_ping — skipped (presence handles relay)")
                                is Signal.RelayFrame -> Log.d(TAG, "path3 fp=$fp: relay_frame — skipped (presence handles relay)")
                                else -> {}
                            }
                        }
                        found
                    }
                }
                val connected = sendClient.connect(roomKey, ourStunStr)
                val hello = if (connected) collector.await() else null
                sendClient.disconnect()
                hello
            }
        } catch (e: Exception) {
            Log.w(TAG, "path3 fp=$fp: signaling error — ${e.message}")
            return false
        }

        if (peerHello == null) {
            Log.w(TAG, "path3 fp=$fp: peer not in signaling room within 15s")
            return false
        }

        Log.i(TAG, "path3 fp=$fp: peer at ${peerHello.stunAddr} — connecting")
        val parts = peerHello.stunAddr.split(":")
        if (parts.size != 2) {
            Log.w(TAG, "path3 fp=$fp: malformed stunAddr=${peerHello.stunAddr}")
            return false
        }
        val peerHost = parts[0]
        val peerPort = parts[1].toIntOrNull() ?: run {
            Log.w(TAG, "path3 fp=$fp: invalid port in stunAddr")
            return false
        }

        val socket = connector.connectDirect(peerHost, peerPort)
            ?: connector.holePunch(listenPort, InetSocketAddress(peerHost, peerPort))

        if (socket == null) {
            Log.w(TAG, "path3 fp=$fp: direct and hole-punch both failed to $peerHost:$peerPort")
            return false
        }

        val conn = PeerConnection(socket)
        registerConnection(contactId, conn, TransportType.P2P)
        conn.send(frame)
        Log.i(TAG, "path3 fp=$fp: sent ${frame.size} bytes via signaling/WAN path")
        return true
    }

    private suspend fun connectAndSend(
        contactId: String,
        host: String,
        port: Int,
        frame: ByteArray,
        transport: TransportType
    ): Boolean {
        val fp = contactId.take(8)
        return try {
            Log.d(TAG, "connectAndSend fp=$fp: connecting to $host:$port transport=$transport")
            val socket = connector.connectDirect(host, port)
            if (socket == null) {
                Log.w(TAG, "connectAndSend fp=$fp: timed out")
                return false
            }
            val conn = PeerConnection(socket)
            registerConnection(contactId, conn, transport)
            conn.send(frame)
            Log.i(TAG, "connectAndSend fp=$fp: sent ${frame.size} bytes")
            true
        } catch (e: Exception) {
            Log.w(TAG, "connectAndSend fp=$fp: failed — ${e.message}")
            false
        }
    }

    /**
     * Active backoff: walk a fixed delay schedule, replay the outbox on each
     * tick, exit early when this contact's outbox is empty. The persisted
     * per-kind give-up cap in [PendingOutboxReplay] is the real upper bound
     * here — this loop only adds urgency on top of the [DEFAULT_BACKOFF_MS]
     * schedule.
     */
    private fun startActiveBackoff(contactId: String) {
        val fp = contactId.take(8)
        // The backoff tick re-enters transmit via replayAll; on failure transmit
        // calls back in here. Cancelling+relaunching would kill the running loop
        // and reset attempt to 0, defeating BACKOFF_MAX_ATTEMPTS — keep an active
        // loop instead. compute() makes check-then-launch atomic.
        backoffJobs.compute(contactId) { _, existing ->
            if (existing?.isActive == true) return@compute existing
            scope.launch {
                val delays = DEFAULT_BACKOFF_MS
                var attempt = 0
                while (attempt < BACKOFF_MAX_ATTEMPTS) {
                    val delayMs = delays.getOrElse(attempt) { delays.last() }
                    if (VERBOSE) Log.d(TAG, "backoff fp=$fp: attempt $attempt — waiting ${delayMs / 1000}s")
                    delay(delayMs)
                    if (VERBOSE) Log.d(TAG, "backoff fp=$fp: attempt $attempt — retrying")
                    pendingOutboxReplay.replayAll()
                    val remaining = db.pendingOutboundFrameDao().countForContact(contactId)
                    if (remaining == 0) {
                        Log.i(TAG, "backoff fp=$fp: outbox empty after attempt $attempt")
                        break
                    }
                    attempt++
                }
                if (attempt >= BACKOFF_MAX_ATTEMPTS) {
                    Log.w(TAG, "backoff fp=$fp: max attempts reached (give-up caps still apply per row)")
                }
            }
        }
    }

    /**
     * Register a freshly-established connection: store it, tag its transport,
     * and start its receive loop. Shared by the P2P/hole-punch and
     * direct-connect paths.
     */
    private fun registerConnection(contactId: String, conn: PeerConnection, transport: TransportType) {
        connections[contactId] = conn
        connectionTransports[contactId] = transport
        scope.launch { receiveLoop(contactId, conn) }
    }

    private suspend fun receiveLoop(contactId: String, conn: PeerConnection) {
        Log.d(TAG, "receiveLoop fp=${contactId.take(8)}: started")
        try {
            conn.receiveFlow().collect { frame ->
                val transport = connectionTransports[contactId] ?: TransportType.UNKNOWN
                Log.i(TAG, "receiveLoop fp=${contactId.take(8)}: received ${frame.size} bytes transport=$transport")
                inbound.process(frame, transport)
            }
        } finally {
            // Flow end (EOF/error) leaves the socket open otherwise — close so the
            // FD is reclaimed; tryExistingConnection prunes the map entry later.
            conn.close()
        }
        Log.d(TAG, "receiveLoop fp=${contactId.take(8)}: ended")
    }

    private suspend fun startListening() {
        Log.i(TAG, "startListening: binding to port $listenPort")
        val server = try {
            ServerSocket(listenPort)
        } catch (e: Exception) {
            Log.e(TAG, "startListening: failed to bind port $listenPort — ${e.message}")
            return
        }
        listenServerSocket = server
        Log.i(TAG, "startListening: accepting on port $listenPort")
        while (true) {
            try {
                val socket = server.accept()
                Log.i(TAG, "startListening: incoming from ${socket.inetAddress.hostAddress}")
                scope.launch { handleIncoming(socket) }
            } catch (e: Exception) {
                Log.d(TAG, "startListening: server socket closed — ${e.message}")
                break
            }
        }
    }

    private fun handleIncoming(socket: Socket) {
        val addr = socket.inetAddress.hostAddress
        // Unsolicited inbound: cap concurrency and reap half-open sockets, or any
        // host reaching the port can exhaust FDs/memory (10 MB frame buffer each).
        if (!inboundSemaphore.tryAcquire()) {
            Log.w(TAG, "handleIncoming: inbound cap reached — rejecting $addr")
            runCatching { socket.close() }
            return
        }
        val transport = if (socket.inetAddress.isSiteLocalAddress ||
            socket.inetAddress.isLinkLocalAddress ||
            socket.inetAddress.isLoopbackAddress
        ) TransportType.LAN else TransportType.P2P
        Log.i(TAG, "handleIncoming: from $addr transport=$transport")
        runCatching { socket.soTimeout = INBOUND_READ_IDLE_TIMEOUT_MS }
        val conn = PeerConnection(socket)
        scope.launch {
            try {
                conn.receiveFlow().collect { frame ->
                    Log.i(TAG, "handleIncoming: received ${frame.size} bytes from $addr")
                    inbound.process(frame, transport)
                }
            } finally {
                conn.close()
                inboundSemaphore.release()
            }
            Log.d(TAG, "handleIncoming: flow ended for $addr")
        }
    }

    private suspend fun startLanDiscovery() {
        Log.i(TAG, "startLanDiscovery: registering _voicedrop._tcp on port $listenPort")
        lanDiscovery = LanDiscovery(context, ownFingerprint, knownFingerprints = { knownContactIds })
        lanDiscovery?.start(listenPort)
        lanDiscovery?.discoveredPeers?.collect { peer ->
            Log.i(TAG, "LAN: fp=${peer.fingerprint.take(8)} at ${peer.host}:${peer.port}")
            lanPeers[peer.fingerprint] = peer

            if (lanDiscovery!!.shouldInitiate(peer.fingerprint)) {
                Log.d(TAG, "LAN: we initiate to fp=${peer.fingerprint.take(8)} — replaying outbox")
                pendingOutboxReplay.replayAll()
            } else {
                Log.d(TAG, "LAN: peer fp=${peer.fingerprint.take(8)} initiates — we listen")
            }
        }
    }

    private suspend fun startSignalingPresence() {
        Log.i(TAG, "presence: starting (workerUrl=${workerUrl.take(40)})")

        val presenceJobs = mutableMapOf<String, Job>()
        try {
            repository.getAllContacts().collect { contacts ->
                val currentIds = contacts.map { it.id }.toSet()

                presenceJobs.keys.toList().forEach { id ->
                    if (id !in currentIds) {
                        presenceJobs.remove(id)?.cancel()
                        signalingClients.remove(id)?.disconnect()
                    }
                }

                if (contacts.isEmpty()) {
                    Log.d(TAG, "presence: no contacts")
                    return@collect
                }

                for (contact in contacts) {
                    if (contact.id in presenceJobs) continue
                    val roomKey = deriveRoomKey(ownFingerprint, contact.id)
                    Log.i(TAG, "presence: maintaining ${presenceJobs.size + 1} room(s)")
                    presenceJobs[contact.id] = scope.launch {
                        val mailbox = relayMailbox(contact.id)
                        if (relayFallbackEnabled) launch { mailbox.run() }
                        var backoffMs = 3_000L
                        while (true) {
                            val stunResult = stunClient.getPublicAddress()
                            val addr = "${stunResult?.address?.hostAddress ?: "0.0.0.0"}:$listenPort"
                            Log.i(TAG, "presence: connecting fp=${contact.id.take(8)} addr=$addr")

                            val client = SignalingClient(workerUrl, ownFingerprint, keyManager)
                            signalingClients[contact.id] = client
                            client.connect(roomKey, addr)

                            try {
                                client.signals.collect { signal ->
                                    when (signal) {
                                        is Signal.PeerHello -> {
                                            Log.i(TAG, "presence: fp=${contact.id.take(8)} appeared at ${signal.stunAddr} — replaying outbox")
                                            backoffMs = 3_000L
                                            pendingOutboxReplay.replayAll()
                                        }
                                        is Signal.Presence -> Log.d(TAG, "presence: peer fp=${contact.id.take(8)} online=${signal.online}")
                                        is Signal.OutboxPing -> {
                                            if (!relayFallbackEnabled) {
                                                Log.d(TAG, "presence: outbox_ping fp=${contact.id.take(8)} ignored (relay fallback disabled)")
                                            } else {
                                                Log.i(TAG, "presence: outbox_ping fp=${contact.id.take(8)} count=${signal.count}")
                                                mailbox.wake()
                                            }
                                        }
                                        is Signal.RelayFrame -> {
                                            if (!relayFallbackEnabled) {
                                                Log.d(TAG, "presence: relay_frame fp=${contact.id.take(8)} ignored (relay fallback disabled)")
                                            } else {
                                                try {
                                                    val bytes = android.util.Base64.decode(signal.data, android.util.Base64.NO_WRAP)
                                                    Log.i(TAG, "presence: relay_frame fp=${contact.id.take(8)} size=${bytes.size}")
                                                    inbound.process(bytes, TransportType.RELAY)
                                                } catch (e: CancellationException) {
                                                    throw e
                                                } catch (e: Exception) {
                                                    Log.w(TAG, "presence: relay_frame error fp=${contact.id.take(8)} — ${e.message}")
                                                }
                                            }
                                        }
                                        else -> {}
                                    }
                                }
                            } catch (e: Exception) {
                                Log.w(TAG, "presence: collect error fp=${contact.id.take(8)}: ${e.message}")
                            }

                            if (VERBOSE) Log.d(TAG, "presence: disconnected fp=${contact.id.take(8)}, reconnecting in ${backoffMs}ms")
                            client.disconnect()
                            delay(backoffMs)
                            backoffMs = minOf(backoffMs * 2, 60_000L)
                        }
                    }
                }
            }
        } catch (e: Exception) {
            Log.w(TAG, "presence: contacts flow error — ${e.message}")
        }
    }

    private suspend fun tryRelayUpload(contactId: String, frame: ByteArray): Boolean {
        val fp = contactId.take(8)
        if (workerUrl.isBlank()) return false
        Log.d(TAG, "relay fp=$fp: uploading ${frame.size} bytes")
        return relayClient.upload(contactId, frame, relayTokens(contactId))
    }

    /**
     * The presence client for this contact ran the DH handshake on the room's DO, and its
     * token is what the relay requires. Looked up per call: it is replaced on reconnect.
     */
    private fun relayTokens(contactId: String) = object : TokenSource {
        override suspend fun token(): String? =
            signalingClients[contactId]?.let { it.authToken ?: it.ensureFreshToken() }

        override suspend fun tokenAfterRejection(rejected: String): String? =
            signalingClients[contactId]?.ensureFreshToken()
    }

    private fun relayMailbox(contactId: String) = RelayMailbox(
        pull = { cursor -> relayClient.pull(contactId, cursor, relayTokens(contactId)) },
        acknowledge = { ids -> relayClient.acknowledge(contactId, ids, relayTokens(contactId)) },
        process = { frame, lastTry -> inbound.process(frame, TransportType.RELAY, lastTry) },
        elapsedRealtime = SystemClock::elapsedRealtime
    )

    private fun deriveRoomKey(fp1: String, fp2: String): String {
        val sorted = listOf(fp1, fp2).sorted()
        return sorted[0] + sorted[1]
    }

    companion object {
        private const val TAG = "VoiceDrop/Net"
        private const val VERBOSE = true
        private const val BACKOFF_MAX_ATTEMPTS = 20
        private val DEFAULT_BACKOFF_MS = listOf(5_000L, 10_000L, 20_000L, 40_000L, 60_000L)
        private const val MAX_INBOUND_CONNECTIONS = 32
        private const val INBOUND_READ_IDLE_TIMEOUT_MS = 60_000
    }
}
