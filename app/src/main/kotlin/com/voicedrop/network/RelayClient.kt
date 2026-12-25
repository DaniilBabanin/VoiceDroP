package com.voicedrop.network

import android.util.Base64
import android.util.Log
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import okhttp3.HttpUrl
import okhttp3.HttpUrl.Companion.toHttpUrl
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import okhttp3.Response

/** Supplies the token that the relay's room issued to us. */
interface TokenSource {
    suspend fun token(): String?

    /** A token other than [rejected], which the relay refused. Null when none can be had. */
    suspend fun tokenAfterRejection(rejected: String): String?
}

/**
 * HTTP side of the relay. Every call is authorized and repeated once with a new token
 * when the relay answers 401. Any error counts as a failed call, never as an exception.
 */
class RelayClient(
    private val httpClient: OkHttpClient,
    private val workerUrl: String,
    private val ownFingerprint: String
) {
    suspend fun upload(peerFingerprint: String, frame: ByteArray, tokens: TokenSource): Handover {
        val body = frame.toRequestBody("application/octet-stream".toMediaType())
        val url = url("relay", ownFingerprint, peerFingerprint)
        return call("upload", url, tokens, { post(body) }, ifTooLarge = Handover.TOO_LARGE) { Handover.RELAY }
            ?: Handover.NONE
    }

    /** Null when the pull failed. */
    suspend fun pull(peerFingerprint: String, cursor: String?, tokens: TokenSource): RelayPage? {
        val url = url("pull", roomKey(peerFingerprint), ownFingerprint).newBuilder()
            .apply { if (cursor != null) addQueryParameter("cursor", cursor) }
            .build()
        return call("pull", url, tokens, { get() }) { response -> parsePage(response.body.string()) }
    }

    suspend fun acknowledge(peerFingerprint: String, ids: List<String>, tokens: TokenSource): Boolean {
        val json = buildJsonObject { put("ids", JsonArray(ids.map(::JsonPrimitive))) }.toString()
        val body = json.toRequestBody("application/json".toMediaType())
        val url = url("ack", roomKey(peerFingerprint), ownFingerprint)
        return call("ack", url, tokens, { post(body) }) { true } ?: false
    }

    private fun parsePage(json: String): RelayPage {
        val page = Json.parseToJsonElement(json).jsonObject
        val frames = page.getValue("frames").jsonArray
        val ids = page["ids"]?.jsonArray
        val items = frames.mapIndexed { index, frame ->
            // An undecodable entry becomes an empty frame, which is dropped as malformed.
            val bytes = try {
                Base64.decode(frame.jsonPrimitive.content, Base64.NO_WRAP)
            } catch (_: IllegalArgumentException) {
                ByteArray(0)
            }
            RelayItem(ids?.getOrNull(index)?.jsonPrimitive?.content, bytes)
        }
        return RelayPage(items, page["next"]?.jsonPrimitive?.contentOrNull)
    }

    private suspend fun <T : Any> call(
        name: String,
        url: HttpUrl,
        tokens: TokenSource,
        method: Request.Builder.() -> Request.Builder,
        ifTooLarge: T? = null,
        onSuccess: (Response) -> T
    ): T? {
        suspend fun attempt(token: String): Pair<Int, T?> = withContext(Dispatchers.IO) {
            val request = Request.Builder().url(url).addHeader("Authorization", "Bearer $token").method().build()
            httpClient.newCall(request).execute().use { response ->
                response.code to when {
                    response.isSuccessful -> onSuccess(response)
                    response.code == 413 -> ifTooLarge
                    else -> null
                }
            }
        }
        return try {
            val token = tokens.token() ?: return null.also { Log.w(TAG, "$name: no auth token") }
            var (code, result) = attempt(token)
            if (code == 401) {
                val newToken = tokens.tokenAfterRejection(token) ?: return null
                attempt(newToken).let { code = it.first; result = it.second }
            }
            if (result == null) Log.w(TAG, "$name failed: $code")
            result
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) { // no connection, or an answer that is not a relay page
            Log.w(TAG, "$name error: ${e.message}")
            null
        }
    }

    private fun url(vararg path: String): HttpUrl {
        val scheme = if (workerUrl.startsWith("wss://")) "https" else "http"
        val host = workerUrl.removePrefix("wss://").removePrefix("ws://").substringBefore("/")
        return "$scheme://$host/${path.joinToString("/")}".toHttpUrl()
    }

    private fun roomKey(peerFingerprint: String): String =
        listOf(ownFingerprint, peerFingerprint).sorted().joinToString("")

    private companion object {
        const val TAG = "VoiceDrop/Relay"
    }
}
