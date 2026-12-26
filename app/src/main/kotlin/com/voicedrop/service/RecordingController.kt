package com.voicedrop.service

import com.voicedrop.audio.VoiceRecorder
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.Job
import kotlinx.coroutines.async
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

/**
 * Owns the one active recording. A stop tap, a cancel and the length limit can
 * arrive together; whichever ends the recording first takes it, so it is sent or
 * discarded exactly once. After any failure a new recording can start.
 *
 * [serialDispatcher] must run one task at a time: transitions begin in call order,
 * and the mutex keeps each one whole across its suspension points.
 */
class RecordingController(
    private val recorder: VoiceRecorder,
    private val listener: Listener,
    private val scope: CoroutineScope,
    private val serialDispatcher: CoroutineDispatcher,
    private val elapsedRealtime: () -> Long
) {
    interface Listener {
        /** Called before the microphone opens. */
        suspend fun onStarting(contactIds: List<String>, startedAtElapsed: Long)
        suspend fun onStopping(contactIds: List<String>, limitReached: Boolean)
        /** The finished recording. It must not be discarded silently. */
        suspend fun onRecorded(contactIds: List<String>, result: VoiceRecorder.RecordResult, durationMs: Int)
        fun onFailed(error: Exception)
        /** Called last, however the recording ended. */
        fun onIdle()
    }

    private class Recording(
        val contactIds: List<String>,
        val startedAtElapsed: Long,
        val result: Deferred<VoiceRecorder.RecordResult>
    )

    private val mutex = Mutex()
    private var active: Recording? = null
    private var ignoreStartUntil = Long.MIN_VALUE

    fun start(contactIds: List<String>): Job {
        // Taken now: the transition may have to wait for a slow send first.
        val requestedAt = elapsedRealtime()
        return transition {
            if (contactIds.isNotEmpty() && active == null && requestedAt >= ignoreStartUntil) begin(contactIds)
        }
    }

    private suspend fun begin(contactIds: List<String>) {
        val startedAt = elapsedRealtime()
        try {
            listener.onStarting(contactIds, startedAt)
            recorder.start()
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            listener.onFailed(e)
            listener.onIdle()
            return
        }
        val recording = Recording(contactIds, startedAt, scope.async { recorder.recordLoop() })
        active = recording
        scope.launch {
            recording.result.join()
            finishIfStillActive(recording)
        }
    }

    fun stop(): Job = transition { active?.let { finish(it) } }

    fun cancel(): Job = transition {
        val recording = active ?: return@transition
        active = null
        recorder.stopRecording()
        recording.result.join()
        listener.onIdle()
    }

    /** The recorder ended by itself: the limit was reached, or recording failed. */
    private fun finishIfStillActive(recording: Recording): Job = transition {
        if (active !== recording) return@transition
        // A stop tap made just now would otherwise find nothing to stop, and tiles
        // and widgets would turn it into a new recording.
        ignoreStartUntil = elapsedRealtime() + LATE_STOP_TAP_MS
        finish(recording)
    }

    private suspend fun finish(recording: Recording) {
        active = null
        try {
            recorder.stopRecording()
            val result = recording.result.await()
            val durationMs = (elapsedRealtime() - recording.startedAtElapsed).toInt()
            listener.onStopping(recording.contactIds, result.limitReached)
            listener.onRecorded(recording.contactIds, result, durationMs)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            listener.onFailed(e)
        } finally {
            listener.onIdle()
        }
    }

    private fun transition(action: suspend () -> Unit): Job =
        scope.launch(serialDispatcher) { mutex.withLock { action() } }

    companion object {
        const val LATE_STOP_TAP_MS = 2_000L
    }
}
