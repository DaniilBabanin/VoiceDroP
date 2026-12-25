package com.voicedrop.network

import android.util.Log
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.withTimeoutOrNull

/** One stored frame. [id] is null only with old Workers that delete frames on pull. */
class RelayItem(val id: String?, val frame: ByteArray)

/** [next] is the cursor of the following page, or null on the last one. */
class RelayPage(val items: List<RelayItem>, val next: String?)

/**
 * Collects the frames the relay holds from one contact. The relay deletes a frame only
 * when we acknowledge it, so each one is acknowledged once it is dealt with, and a frame
 * that is kept is tried again on our own timer: the relay only pings for new frames.
 *
 * [run] is one coroutine, so a contact's frames are never processed twice at once.
 */
class RelayMailbox(
    private val pull: suspend (cursor: String?) -> RelayPage?,
    private val acknowledge: suspend (ids: List<String>) -> Boolean,
    private val process: suspend (frame: ByteArray, lastTry: Boolean) -> FrameOutcome,
    private val elapsedRealtime: () -> Long,
    private val eventLog: (String) -> Unit = { Log.i("VoiceDrop/Mailbox", it) }
) {
    private class KeptFrame(var tries: Int, var unreadableTries: Int, var nextTryAt: Long)

    private val keptFrames = HashMap<String, KeptFrame>()
    private val wakeUps = Channel<Unit>(Channel.CONFLATED)
    private var failedPasses = 0

    /** The relay reports waiting frames. Cheap; repeated calls merge into one pass. */
    fun wake() {
        wakeUps.trySend(Unit)
    }

    suspend fun run() {
        var waitMs: Long? = null
        while (true) {
            val currentWait = waitMs
            if (currentWait == null) wakeUps.receive()
            else withTimeoutOrNull(currentWait) { wakeUps.receive() }
            waitMs = collect()
        }
    }

    /** One pass over all pages. Returns the time until the next pass, or null when the mailbox is empty. */
    private suspend fun collect(): Long? {
        val seenIds = HashSet<String>()
        var resetHandled = false
        var cursor: String? = null
        do {
            val page = pull(cursor) ?: return waitAfterFailedPass()
            val finishedIds = mutableListOf<String>()
            // The relay returns frames by id. Oldest first, so that a reset comes before
            // the messages that need it.
            for (item in page.items.sortedWith(oldestFirst)) {
                val id = item.id
                if (id != null) seenIds += id
                if (!handle(item)) continue
                if (id != null) finishedIds += id
                if (FrameCodec.peekKind(item.frame) == FrameCodec.FRAME_KIND_RESET) resetHandled = true
            }
            if (finishedIds.isNotEmpty() && !acknowledge(finishedIds)) return waitAfterFailedPass()
            cursor = page.next
        } while (cursor != null)

        failedPasses = 0
        keptFrames.keys.retainAll(seenIds)
        val now = elapsedRealtime()
        if (resetHandled) {
            // The new session may open what we could not read a moment ago.
            keptFrames.values.filter { it.unreadableTries > 0 }.forEach {
                it.unreadableTries--
                it.nextTryAt = now
            }
        }
        return keptFrames.values.minOfOrNull { it.nextTryAt }?.let { (it - now).coerceAtLeast(0) }
    }

    /** Returns true when the relay may delete the frame. */
    private suspend fun handle(item: RelayItem): Boolean {
        val id = item.id ?: run { process(item.frame, true); return true }
        val kept = keptFrames[id]
        if (kept != null && elapsedRealtime() < kept.nextTryAt) return false

        val lastTry = (kept?.unreadableTries ?: 0) >= MAX_UNREADABLE_TRIES - 1
        val outcome = process(item.frame, lastTry)
        if (outcome == FrameOutcome.UNREADABLE && lastTry) {
            eventLog("relay.unreadable_dropped id=${id.take(8)}")
        } else if (outcome != FrameOutcome.DONE) {
            val state = kept ?: KeptFrame(0, 0, 0).also { keptFrames[id] = it }
            if (outcome == FrameOutcome.UNREADABLE) state.unreadableTries++
            state.nextTryAt = elapsedRealtime() + backoff(state.tries++)
            return false
        }
        keptFrames.remove(id)
        return true
    }

    private fun waitAfterFailedPass(): Long = backoff(failedPasses++)

    private fun backoff(previousTries: Int): Long = BACKOFF_MS[previousTries.coerceAtMost(BACKOFF_MS.lastIndex)]

    companion object {
        /**
         * Tries spread over 80 seconds. The sender still has the message and sends it
         * again, so giving up on this copy loses nothing.
         */
        const val MAX_UNREADABLE_TRIES = 4

        internal val BACKOFF_MS = longArrayOf(5_000, 15_000, 60_000, 5 * 60_000, 15 * 60_000)

        private val oldestFirst = compareBy<RelayItem>(
            { FrameCodec.peekTimestampMs(it.frame) },
            { FrameCodec.peekKind(it.frame) != FrameCodec.FRAME_KIND_RESET }
        )
    }
}
