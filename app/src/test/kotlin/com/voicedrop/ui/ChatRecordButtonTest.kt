package com.voicedrop.ui

import android.Manifest
import android.app.Application
import android.content.Context
import android.content.Intent
import android.os.SystemClock
import android.view.MotionEvent
import android.view.View
import androidx.test.core.app.ApplicationProvider
import com.voicedrop.R
import com.voicedrop.service.ServiceState
import com.voicedrop.service.VoiceDropService
import com.voicedrop.storage.AppDatabase
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import java.time.Duration

/** What the record button of a chat asks the service to do. */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [33])
class ChatRecordButtonTest {
    private val app: Application = ApplicationProvider.getApplicationContext()
    private val contactId = "a".repeat(64)
    private lateinit var button: View

    @Before
    fun setUp() {
        shadowOf(app).grantPermissions(Manifest.permission.RECORD_AUDIO)
        idle()
        val intent = Intent(app, MessageHistoryActivity::class.java)
            .putExtra(MessageHistoryActivity.EXTRA_CONTACT_ID, contactId)
        button = Robolectric.buildActivity(MessageHistoryActivity::class.java, intent).setup().get()
            .findViewById(R.id.fab_record_in_chat)
        requestedActions()
    }

    @After
    fun tearDown() = idle()

    private fun idle() = ServiceState.updateState(ServiceState.State.IDLE, emptyList())

    private fun recordFor(contact: String) = ServiceState.updateState(ServiceState.State.RECORDING, listOf(contact))

    private fun touch(action: Int) {
        val now = SystemClock.uptimeMillis()
        button.dispatchTouchEvent(MotionEvent.obtain(now, now, action, 0f, 0f, 0))
    }

    private fun hold() {
        touch(MotionEvent.ACTION_DOWN)
        shadowOf(android.os.Looper.getMainLooper()).idleFor(Duration.ofMillis(300))
        touch(MotionEvent.ACTION_MOVE)
    }

    private fun requestedActions(): List<String?> =
        generateSequence { shadowOf(app).nextStartedService }.map { it.action }.toList()

    @Test
    fun `a release after the length limit does not start another recording`() {
        hold()
        recordFor(contactId)
        assertEquals(listOf(VoiceDropService.ACTION_RECORD_START), requestedActions())

        idle() // stopped and sent at the limit
        touch(MotionEvent.ACTION_UP)

        assertEquals(listOf(VoiceDropService.ACTION_RECORD_STOP), requestedActions())
    }

    @Test
    fun `a release before the service reports the recording stops it`() {
        hold()
        touch(MotionEvent.ACTION_UP)
        assertEquals(
            listOf(VoiceDropService.ACTION_RECORD_START, VoiceDropService.ACTION_RECORD_STOP), requestedActions()
        )
    }

    @Test
    fun `a release does not stop a recording for someone else`() {
        recordFor("b".repeat(64))
        hold()
        requestedActions()
        touch(MotionEvent.ACTION_UP)
        assertEquals(emptyList<String>(), requestedActions())
    }
}
