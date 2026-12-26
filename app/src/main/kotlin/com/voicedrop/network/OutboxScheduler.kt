package com.voicedrop.network

import android.util.Log
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeoutOrNull
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Decides when the outbox of each contact is sent. Every contact has its own coroutine,
 * so a phone that cannot be reached never delays the others.
 *
 * The coroutine sleeps until the next row is due, or until something happens:
 *   - [wake]: a frame was queued, or the session changed.
 *   - [peerReachable], [networkAvailable]: what failed or got lost before may work now, so
 *     rows that were due soon are tried at once. Rows that wait for the relay to deliver
 *     them wait on. Many such events in a row are merged into one pass.
 */
class OutboxScheduler(
    private val outbox: PendingOutboxReplay,
    private val scope: CoroutineScope,
    /** Runs a pass while keeping the phone awake. */
    private val keepAwake: suspend (pass: suspend () -> Unit) -> Unit = { it() },
    private val clock: () -> Long = { System.currentTimeMillis() },
    private val eventLog: (String) -> Unit = { Log.w(TAG, it) }
) {
    private class Worker {
        val signals = Channel<Unit>(Channel.CONFLATED)
        val bringForward = AtomicBoolean(false)
    }

    private val workers = ConcurrentHashMap<String, Worker>()

    fun wake(contactId: String) = signal(contactId, bringForward = false)

    /** For a caller that does not say which contact it queued something for. */
    fun wakeAll() = signalAll(bringForward = false)

    fun peerReachable(contactId: String) = signal(contactId, bringForward = true)

    /** Also called at start, to go on with what an earlier process left. */
    fun networkAvailable() = signalAll(bringForward = true)

    private fun signalAll(bringForward: Boolean) {
        scope.launch {
            try {
                outbox.contactsWithRows().forEach { signal(it, bringForward) }
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                eventLog("cannot read the outbox: $e")
            }
        }
    }

    private fun signal(contactId: String, bringForward: Boolean) {
        val worker = workers.computeIfAbsent(contactId) {
            Worker().also { newWorker -> scope.launch { run(contactId, newWorker) } }
        }
        if (bringForward) worker.bringForward.set(true)
        worker.signals.trySend(Unit)
    }

    private suspend fun run(contactId: String, worker: Worker) {
        var failures = 0
        worker.signals.receive()
        while (true) {
            var nextAttemptAt: Long? = null
            keepAwake {
                try {
                    if (worker.bringForward.getAndSet(false)) {
                        failures = 0
                        outbox.bringForward(contactId, BRING_FORWARD_MS)
                    }
                    val pass = outbox.sendDue(contactId, retryDelay(failures))
                    when (pass.reached) {
                        true -> failures = 0
                        false -> failures++
                        null -> Unit
                    }
                    nextAttemptAt = pass.nextAttemptAt
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Exception) { // the database, not the connection
                    eventLog("outbox pass for ${contactId.take(8)} failed: $e")
                    nextAttemptAt = clock() + retryDelay(failures)
                    failures++
                }
            }
            val wakeAt = nextAttemptAt
            if (wakeAt == null) {
                worker.signals.receive()
            } else {
                val waitMs = (wakeAt - clock()).coerceIn(MIN_WAIT_MS, MAX_WAIT_MS)
                withTimeoutOrNull(waitMs) { worker.signals.receive() }
            }
        }
    }

    private fun retryDelay(failures: Int): Long = FAILURE_INTERVALS_MS[failures.coerceAtMost(FAILURE_INTERVALS_MS.lastIndex)]

    companion object {
        /**
         * Waits after the contact could not be reached. Reasoned, not measured (2026-12-25):
         * the first five are those of the earlier retry loop, and an event that promises a
         * connection starts them over.
         */
        val FAILURE_INTERVALS_MS = longArrayOf(
            5_000, 10_000, 20_000, 40_000, 60_000, 2 * 60_000, 5 * 60_000, 15 * 60_000
        )

        /** Covers all failure waits and the early repeats of a direct send, but no relay wait. */
        private const val BRING_FORWARD_MS = 15 * 60_000L

        /** Against a busy loop, whatever the rows say. */
        private const val MIN_WAIT_MS = 1_000L

        /**
         * A timer does not run while the phone sleeps, and the clock can be changed. So look
         * at the real time at least this often while awake.
         */
        private const val MAX_WAIT_MS = 15 * 60_000L

        private const val TAG = "VoiceDrop/Outbox"
    }
}
