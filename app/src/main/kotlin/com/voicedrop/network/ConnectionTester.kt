package com.voicedrop.network

import java.io.IOException
import okhttp3.HttpUrl
import okhttp3.HttpUrl.Companion.toHttpUrlOrNull
import okhttp3.OkHttpClient
import okhttp3.Request

/**
 * Checks whether a configured signaling URL actually reaches a VoiceDrop
 * Worker, without opening a WebSocket.
 *
 * Every deployed Worker answers a plain HTTP GET at `/signal/{128 hex}` with
 * 426 ("Expected WebSocket") — see `cloudflare-worker/src/index.ts`: the path
 * matches the signaling route, is handed to the room's Durable Object, and
 * the DO only upgrades, it never serves that path over plain HTTP. No health
 * endpoint is needed; this works against every Worker version already
 * deployed. The probe uses a fixed room key, never the caller's real
 * fingerprint — this is a reachability check, not a real session.
 */
class ConnectionTester(private val httpClient: OkHttpClient) {

    sealed class Result {
        /** The configured URL answered 426 — this is a VoiceDrop Worker. */
        object Reachable : Result()

        /** No route matches this path — the Worker's `/signal/` route needs the 128-hex room key suffix. */
        data class WrongPath(val httpCode: Int) : Result()

        /** A server answered, but not the way a VoiceDrop Worker would. */
        data class UnexpectedServer(val httpCode: Int) : Result()

        /** The request never got an HTTP response (DNS, TLS, timeout, refused). */
        data class Unreachable(val detail: String) : Result()

        /** The configured URL isn't a URL at all. */
        object InvalidUrl : Result()
    }

    fun test(configuredUrl: String): Result {
        val probeUrl = toHttpProbeUrl(configuredUrl) ?: return Result.InvalidUrl
        val request = Request.Builder().url(probeUrl).get().build()
        return try {
            httpClient.newCall(request).execute().use { response ->
                when (response.code) {
                    426 -> Result.Reachable
                    404 -> Result.WrongPath(response.code)
                    else -> Result.UnexpectedServer(response.code)
                }
            }
        } catch (e: IOException) {
            Result.Unreachable(e.message ?: e.javaClass.simpleName)
        }
    }

    private fun toHttpProbeUrl(configuredUrl: String): HttpUrl? {
        val httpUrl = configuredUrl
            .trim()
            .replace("wss://", "https://")
            .replace("ws://", "http://")
            .trimEnd('/')
        return "$httpUrl/$PROBE_ROOM_KEY".toHttpUrlOrNull()
    }

    companion object {
        // 128 lowercase hex chars, matching the Worker's /signal/{roomKey} shape
        // (two sorted 64-hex fingerprints concatenated) — fixed, not a real
        // fingerprint, since this call never identifies the caller.
        private val PROBE_ROOM_KEY = "ab".repeat(64)
    }
}
