package com.voicedrop.network

import android.util.Base64
import android.util.Log
import com.voicedrop.crypto.IdentityKeys
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.receiveAsFlow
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonPrimitive
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.Response
import okhttp3.WebSocket
import okhttp3.WebSocketListener
import java.util.concurrent.TimeUnit

sealed class Signal {
    @Serializable
    data class Hello(val type: String = "hello", val fingerprint: String, val stunAddr: String) : Signal()

    @Serializable
    data class PeerHello(val type: String = "peer_hello", val fingerprint: String, val stunAddr: String) : Signal()

    @Serializable
    data class Presence(val type: String = "presence", val online: Boolean) : Signal()

    @Serializable
    data class OutboxPing(val type: String = "outbox_ping", val count: Int) : Signal()

    @Serializable
    data class OutboxReady(val type: String = "outbox_ready") : Signal()

    @Serializable
    data class RelayFrame(val type: String = "relay_frame", val data: String) : Signal()

    @Serializable
    data class AuthRequest(val type: String = "auth_request", val identityPub: String) : Signal()

    @Serializable
    data class AuthChallenge(val type: String = "auth_challenge", val serverPub: String, val nonce: String) : Signal()

    @Serializable
    data class AuthResponse(val type: String = "auth_response", val mac: String) : Signal()

    @Serializable
    data class AuthToken(val type: String = "auth_token", val token: String, val expiresAt: Long) : Signal()
}

class SignalingClient(
    private val workerUrl: String,
    private val ownFingerprint: String,
    private val keyManager: IdentityKeys,
    /** Injectable for tests; production always uses the real clock. */
    private val clock: () -> Long = System::currentTimeMillis,
) {

    @Volatile private var rawAuthToken: String? = null
    @Volatile private var tokenExpiresAt: Long = 0L
    // Guards tokenWaiter: both ensureFreshToken (any thread that calls it) and
    // onMessage (the OkHttp WebSocket thread) read and clear it, and a concurrent
    // caller must see the same in-flight waiter rather than each starting its own
    // auth_request. The critical sections here never suspend, so a plain lock is fine.
    private val tokenRefreshLock = Any()
    @Volatile private var tokenWaiter: CompletableDeferred<String?>? = null

    /** The token the relay last issued, or null if there was never one or it is at or
     *  past expiry (with a safety margin) — callers fall back to [ensureFreshToken]. */
    val authToken: String?
        get() = rawAuthToken?.takeIf { clock() < tokenExpiresAt - TOKEN_EXPIRY_MARGIN_MS }

    private val client = OkHttpClient.Builder()
        .connectTimeout(10, TimeUnit.SECONDS)
        .readTimeout(0, TimeUnit.MILLISECONDS)
        // Send periodic pings so OkHttp detects a zombie connection (server-side DO terminated
        // without a clean WS close frame) and fires onFailure → collect() ends → reconnect.
        // Detection = up to 2 × interval after server dies.
        .pingInterval(20, TimeUnit.SECONDS)
        .build()

    // Bounded: an UNLIMITED channel fed by the WS thread while the consumer does
    // slow ratchet decryption lets a hostile/compromised relay OOM the app by
    // pushing relay_frames faster than they drain. Overflow drops (trySend fails)
    // — dropped relay frames are recovered by the sender's outbox retransmit.
    private val signalChannel = Channel<Signal>(capacity = SIGNAL_BUFFER)
    private var webSocket: WebSocket? = null
    // hello (public IP + presence) is held back until the DH proof completes —
    // pre-auth, anyone who can derive the room key could harvest stunAddr.
    @Volatile private var pendingHello: Signal.Hello? = null
    // encodeDefaults so `type` (which has a default value on each Signal subclass) is included
    // on the wire — without it, send() emits typeless JSON that receivers can't dispatch on.
    private val json = Json {
        ignoreUnknownKeys = true
        encodeDefaults = true
    }

    val signals: Flow<Signal> = signalChannel.receiveAsFlow()

    val isConfigured: Boolean get() = workerUrl.isNotBlank()

    fun connect(roomKey: String, stunAddr: String): Boolean {
        if (workerUrl.isBlank()) return false

        // workerUrl is the full signal endpoint, e.g. wss://host/signal
        val url = "${workerUrl.trimEnd('/')}/$roomKey"
        Log.d(TAG, "connect: $url (stunAddr=$stunAddr)")

        val request = Request.Builder().url(url).build()

        pendingHello = Signal.Hello(fingerprint = ownFingerprint, stunAddr = stunAddr)
        webSocket = client.newWebSocket(request, object : WebSocketListener() {
            override fun onOpen(ws: WebSocket, response: Response) {
                Log.i(TAG, "onOpen: room=$roomKey — authenticating (hello deferred)")
                val identityPub = keyManager.getPublicKeyBase64()
                ws.send(json.encodeToString<Signal.AuthRequest>(Signal.AuthRequest(identityPub = identityPub)))
            }

            override fun onMessage(ws: WebSocket, text: String) {
                val sig = parseSignal(text) ?: return
                Log.d(TAG, "onMessage: ${sig.javaClass.simpleName}")
                when (sig) {
                    is Signal.AuthChallenge -> handleAuthChallenge(sig)
                    is Signal.AuthToken -> {
                        rawAuthToken = sig.token
                        tokenExpiresAt = sig.expiresAt
                        synchronized(tokenRefreshLock) {
                            tokenWaiter?.complete(sig.token)
                            tokenWaiter = null
                        }
                        pendingHello?.let { hello ->
                            pendingHello = null
                            Log.i(TAG, "auth complete — sending hello")
                            send(hello)
                        }
                    }
                    else -> {
                        if (signalChannel.trySend(sig).isFailure) {
                            Log.w(TAG, "signal channel full — dropped ${sig.javaClass.simpleName}")
                        }
                    }
                }
            }

            override fun onClosing(ws: WebSocket, code: Int, reason: String) {
                Log.d(TAG, "onClosing: code=$code reason=$reason")
            }

            override fun onClosed(ws: WebSocket, code: Int, reason: String) {
                Log.i(TAG, "onClosed: code=$code")
                signalChannel.close()
            }

            override fun onFailure(ws: WebSocket, t: Throwable, response: Response?) {
                Log.w(TAG, "onFailure: ${t.javaClass.simpleName}: ${t.message}")
                signalChannel.close()
            }
        })
        return true
    }

    fun send(signal: Signal) {
        val text = when (signal) {
            is Signal.Hello -> json.encodeToString<Signal.Hello>(signal)
            is Signal.PeerHello -> json.encodeToString<Signal.PeerHello>(signal)
            is Signal.Presence -> json.encodeToString<Signal.Presence>(signal)
            is Signal.OutboxPing -> json.encodeToString<Signal.OutboxPing>(signal)
            is Signal.OutboxReady -> json.encodeToString<Signal.OutboxReady>(signal)
            is Signal.RelayFrame -> json.encodeToString<Signal.RelayFrame>(signal)
            is Signal.AuthRequest -> json.encodeToString<Signal.AuthRequest>(signal)
            is Signal.AuthChallenge -> json.encodeToString<Signal.AuthChallenge>(signal)
            is Signal.AuthResponse -> json.encodeToString<Signal.AuthResponse>(signal)
            is Signal.AuthToken -> json.encodeToString<Signal.AuthToken>(signal)
        }
        val sent = webSocket?.send(text)
        Log.d(TAG, "send: ${signal.javaClass.simpleName} sent=$sent")
    }

    fun disconnect() {
        Log.d(TAG, "disconnect")
        webSocket?.close(1000, "Done")
        webSocket = null
        signalChannel.close()  // terminate collect immediately; onClosed may arrive late
    }

    private fun handleAuthChallenge(sig: Signal.AuthChallenge) {
        try {
            val serverPub = Base64.decode(sig.serverPub, Base64.NO_WRAP)
            val nonce = Base64.decode(sig.nonce, Base64.NO_WRAP)
            val priv = keyManager.getPrivateKeyBytes()
            val fp = PullAuth.fingerprintBytes(keyManager.getPublicKeyBytes())
            val mac = PullAuth.computeProofMac(priv, serverPub, nonce, fp)
            send(Signal.AuthResponse(mac = Base64.encodeToString(mac, Base64.NO_WRAP)))
        } catch (e: Exception) {
            Log.w(TAG, "auth challenge handling failed: ${e.message}")
        }
    }

    /**
     * Force a fresh token: re-run the handshake and await the next auth_token (or null
     * on timeout). Concurrent callers share one in-flight refresh rather than each
     * replacing the other's wait and firing its own auth_request.
     */
    suspend fun ensureFreshToken(timeoutMs: Long = 5_000): String? {
        val waiter = synchronized(tokenRefreshLock) {
            tokenWaiter ?: CompletableDeferred<String?>().also {
                tokenWaiter = it
                send(Signal.AuthRequest(identityPub = keyManager.getPublicKeyBase64()))
            }
        }
        val result = kotlinx.coroutines.withTimeoutOrNull(timeoutMs) { waiter.await() }
        if (result == null) {
            // Only the caller whose wait this still is clears it — a later caller must
            // still be able to start a new refresh, but one that is also sharing this
            // same wait (a longer timeout, say) is left to resolve or time out on its own.
            synchronized(tokenRefreshLock) { if (tokenWaiter === waiter) tokenWaiter = null }
        }
        return result
    }

    private fun parseSignal(text: String): Signal? {
        return try {
            val obj = json.parseToJsonElement(text) as? JsonObject ?: return null
            when (obj["type"]?.jsonPrimitive?.content) {
                "peer_hello" -> json.decodeFromString<Signal.PeerHello>(text)
                "presence"   -> json.decodeFromString<Signal.Presence>(text)
                "outbox_ping" -> json.decodeFromString<Signal.OutboxPing>(text)
                "outbox_ready" -> json.decodeFromString<Signal.OutboxReady>(text)
                "relay_frame"  -> json.decodeFromString<Signal.RelayFrame>(text)
                "auth_challenge" -> json.decodeFromString<Signal.AuthChallenge>(text)
                "auth_token"   -> json.decodeFromString<Signal.AuthToken>(text)
                else -> null
            }
        } catch (e: Exception) {
            Log.w(TAG, "parseSignal failed: ${e.message}")
            null
        }
    }

    companion object {
        private const val TAG = "VoiceDrop/Signaling"
        private const val SIGNAL_BUFFER = 256

        /** The Worker mints tokens good for 24h (auth.ts TOKEN_TTL_MS). Treat one as
         *  missing this long before it actually expires, so a caller never starts a
         *  call with a token the relay is about to refuse. Reasoned, not measured,
         *  2026-12-25: generous next to a 24h lifetime, small next to how often a
         *  contact is actually reached. */
        const val TOKEN_EXPIRY_MARGIN_MS = 60_000L
    }
}
