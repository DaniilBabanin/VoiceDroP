package com.voicedrop.notification

import android.app.Notification
import androidx.test.core.app.ApplicationProvider
import com.voicedrop.service.VoiceDropService
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [33])
class NotificationHelperTest {
    private val helper = NotificationHelper(ApplicationProvider.getApplicationContext())

    private fun actionTitled(notification: Notification, title: String): Notification.Action =
        notification.actions.first { it.title == title }

    @Test
    fun `the recording notification offers Stop and send, wired to recordStopIntent`() {
        val notification = helper.buildRecordingNotification("Alice", startTimeMillis = 0L)

        val action = actionTitled(notification, "Stop and send")
        val shadowPendingIntent = shadowOf(action.actionIntent)
        val savedIntent = shadowPendingIntent.savedIntent

        assertTrue(shadowPendingIntent.isForegroundServiceIntent)
        assertEquals(VoiceDropService.ACTION_RECORD_STOP, savedIntent.action)
        assertEquals(VoiceDropService::class.java.name, savedIntent.component?.className)
    }

    @Test
    fun `the recording notification offers Cancel, wired to recordCancelIntent`() {
        val notification = helper.buildRecordingNotification("Alice", startTimeMillis = 0L)

        val action = actionTitled(notification, "Cancel")
        val shadowPendingIntent = shadowOf(action.actionIntent)
        val savedIntent = shadowPendingIntent.savedIntent

        assertTrue(shadowPendingIntent.isForegroundServiceIntent)
        assertEquals(VoiceDropService.ACTION_RECORD_CANCEL, savedIntent.action)
        assertEquals(VoiceDropService::class.java.name, savedIntent.component?.className)
    }

    @Test
    fun `the title no longer promises an action tapping the body can't do`() {
        val notification = helper.buildRecordingNotification("Alice", startTimeMillis = 0L)

        val title = notification.extras.getCharSequence(Notification.EXTRA_TITLE).toString()
        assertTrue("title still says 'tap to stop': $title", !title.contains("tap to stop"))
    }

    @Test
    fun `two Stop-and-send taps still produce only one valid stop PendingIntent`() {
        // FLAG_UPDATE_CURRENT means a second notification build reuses/updates the
        // same PendingIntent rather than stacking a second one under the same
        // request code — repeated taps (or repeated chronometer updates building
        // a fresh Notification) must not multiply pending stops.
        val first = actionTitled(helper.buildRecordingNotification("Alice", 0L), "Stop and send")
        val second = actionTitled(helper.buildRecordingNotification("Alice", 0L), "Stop and send")

        assertEquals(first.actionIntent, second.actionIntent)
    }
}
