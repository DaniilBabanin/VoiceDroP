package com.voicedrop.service

import com.voicedrop.audio.VoiceRecorder
import com.voicedrop.audio.VoiceRecorder.RecordResult
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.advanceUntilIdle
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

@OptIn(ExperimentalCoroutinesApi::class)
class RecordingControllerTest {

    /** A microphone the test controls. [reachLimit] and [fail] end the loop without a stop. */
    private class FakeRecorder : VoiceRecorder {
        var startError: Exception? = null
        var openMicrophones = 0
        private var ended = CompletableDeferred<RecordResult>()

        override suspend fun start() {
            startError?.let { throw it }
            openMicrophones++
            ended = CompletableDeferred()
        }

        override suspend fun recordLoop(): RecordResult = try { ended.await() } finally { openMicrophones-- }

        override fun stopRecording() { ended.complete(result(limitReached = false)) }
        fun reachLimit() { ended.complete(result(limitReached = true)) }
        fun fail() { ended.completeExceptionally(IllegalStateException("encoder")) }

        private fun result(limitReached: Boolean) = RecordResult(byteArrayOf(1), byteArrayOf(2), limitReached)
    }

    private class RecordingListener : RecordingController.Listener {
        val sent = mutableListOf<List<String>>()
        val stoppedByLimit = mutableListOf<Boolean>()
        var failures = 0
        var starts = 0
        var idles = 0
        var sendGate: CompletableDeferred<Unit>? = null
        var sendError: Exception? = null

        override suspend fun onStarting(contactIds: List<String>, startedAtElapsed: Long) { starts++ }
        override suspend fun onStopping(contactIds: List<String>, limitReached: Boolean) { stoppedByLimit += limitReached }
        override suspend fun onRecorded(contactIds: List<String>, result: RecordResult, durationMs: Int) {
            sendGate?.await()
            sendError?.let { throw it }
            sent += contactIds
        }
        override fun onFailed(error: Exception) { failures++ }
        override fun onIdle() { idles++ }
    }

    private val recorder = FakeRecorder()
    private val listener = RecordingListener()
    private var now = 0L

    // Like the service's scope: a failed recording must not cancel it. Not
    // backgroundScope, because advanceUntilIdle skips what runs there.
    private fun TestScope.controller(): RecordingController {
        val dispatcher = StandardTestDispatcher(testScheduler)
        return RecordingController(recorder, listener, CoroutineScope(SupervisorJob() + dispatcher), dispatcher) { now }
    }

    private val contact = listOf("a")

    @Test
    fun limit_sendsOnce_andSaysWhy() = runTest {
        val controller = controller()
        controller.start(contact); advanceUntilIdle()
        recorder.reachLimit(); advanceUntilIdle()
        assertEquals(listOf(contact), listener.sent)
        assertEquals(listOf(true), listener.stoppedByLimit)
        assertEquals(1, listener.idles)
        assertEquals(0, recorder.openMicrophones)
    }

    @Test
    fun stopTapAtTheLimit_sendsOnce() = runTest {
        val controller = controller()
        controller.start(contact); advanceUntilIdle()
        recorder.reachLimit()
        controller.stop()
        controller.stop()
        advanceUntilIdle()
        assertEquals(listOf(contact), listener.sent)
        assertEquals(1, listener.idles)
    }

    @Test
    fun cancelAtTheLimit_whenCancelIsFirst_sendsNothing() = runTest {
        val controller = controller()
        controller.start(contact); advanceUntilIdle()
        recorder.reachLimit()
        controller.cancel()
        advanceUntilIdle()
        assertTrue(listener.sent.isEmpty())
        assertEquals(1, listener.idles)
    }

    @Test
    fun startTapRightAfterTheLimit_isALateStop_evenWhileStillSending() = runTest {
        val controller = controller()
        controller.start(contact); advanceUntilIdle()
        listener.sendGate = CompletableDeferred()
        recorder.reachLimit(); advanceUntilIdle()
        now += 500
        controller.start(contact); advanceUntilIdle()
        now += 60_000 // the send is slow
        listener.sendGate!!.complete(Unit); advanceUntilIdle()
        assertEquals("no second recording", 1, listener.starts)

        controller.start(contact); advanceUntilIdle()
        assertEquals("a later tap records again", 2, listener.starts)
    }

    @Test
    fun oldLimit_doesNotStopTheNextRecording() = runTest {
        val controller = controller()
        controller.start(contact); advanceUntilIdle()
        controller.stop(); advanceUntilIdle()
        controller.start(listOf("b")); advanceUntilIdle()
        assertEquals(listOf(contact), listener.sent)
        assertEquals(1, recorder.openMicrophones)
        controller.stop(); advanceUntilIdle()
        assertEquals(listOf(contact, listOf("b")), listener.sent)
    }

    @Test
    fun cancel_sendsNothing_andNextRecordingWorks() = runTest {
        val controller = controller()
        controller.start(contact); advanceUntilIdle()
        controller.cancel(); advanceUntilIdle()
        assertTrue(listener.sent.isEmpty())
        assertRecordsAgain(controller)
    }

    @Test
    fun microphoneFailsToOpen_nextRecordingWorks() = runTest {
        val controller = controller()
        recorder.startError = IllegalStateException("mic busy")
        controller.start(contact); advanceUntilIdle()
        assertEquals(1, listener.failures)
        assertEquals(1, listener.idles)
        recorder.startError = null
        assertRecordsAgain(controller)
    }

    @Test
    fun encoderFailsWhileRecording_endsAtOnce_andNextRecordingWorks() = runTest {
        val controller = controller()
        controller.start(contact); advanceUntilIdle()
        recorder.fail(); advanceUntilIdle()
        assertEquals(1, listener.failures)
        assertEquals(1, listener.idles)
        assertRecordsAgain(controller)
    }

    @Test
    fun sendFails_nextRecordingWorks() = runTest {
        val controller = controller()
        controller.start(contact); advanceUntilIdle()
        listener.sendError = IllegalStateException("disk full")
        controller.stop(); advanceUntilIdle()
        assertEquals(1, listener.failures)
        listener.sendError = null
        assertRecordsAgain(controller)
    }

    @Test
    fun secondStartWhileRecording_isIgnored() = runTest {
        val controller = controller()
        controller.start(contact); controller.start(listOf("b")); advanceUntilIdle()
        assertEquals(1, listener.starts)
        assertEquals(1, recorder.openMicrophones)
    }

    private fun TestScope.assertRecordsAgain(controller: RecordingController) {
        now += RecordingController.LATE_STOP_TAP_MS
        val sentBefore = listener.sent.size
        controller.start(listOf("next")); advanceUntilIdle()
        assertEquals(1, recorder.openMicrophones)
        controller.stop(); advanceUntilIdle()
        assertEquals(sentBefore + 1, listener.sent.size)
        assertEquals(0, recorder.openMicrophones)
    }
}
