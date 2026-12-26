package com.voicedrop.notification

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.widget.Toast
import com.voicedrop.R
import com.voicedrop.audio.VoiceMessageShare
import com.voicedrop.network.MessageDeletion
import com.voicedrop.service.VoiceDropService
import com.voicedrop.storage.AppDatabase
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

class NotificationActionReceiver : BroadcastReceiver() {

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    override fun onReceive(context: Context, intent: Intent) {
        val uuid = intent.getStringExtra("uuid")
        val db = AppDatabase.getInstance(context)
        val notificationHelper = NotificationHelper(context)

        when (intent.action) {
            ACTION_PLAY -> {
                if (uuid == null) return
                val serviceIntent = VoiceDropService.playIntent(context, uuid)
                context.startForegroundService(serviceIntent)
            }

            ACTION_DELETE -> {
                if (uuid == null) return
                // goAsync keeps the process alive until the coroutine finishes —
                // without it the local delete + remote DELETE enqueue can be lost
                // to process death after onReceive returns (mirrors SHARE below).
                val pendingResult = goAsync()
                scope.launch {
                    try {
                        // Unconditional: a stale tap on an already-gone message (e.g. it
                        // raced AutoDeleteWorker's sweep) should still clear the notification.
                        notificationHelper.cancelNotification(uuid.hashCode())
                        if (MessageDeletion.deleteOnBothPhones(db, uuid)) {
                            context.startForegroundService(VoiceDropService.flushOutboxIntent(context))
                        }
                    } finally {
                        pendingResult.finish()
                    }
                }
            }

            ACTION_STOP_PLAY -> {
                val serviceIntent = Intent(context, VoiceDropService::class.java).apply {
                    action = VoiceDropService.ACTION_STOP_PLAY
                }
                context.startService(serviceIntent)
                if (uuid != null) notificationHelper.cancelNotification(uuid.hashCode())
            }

            ACTION_SHARE -> {
                if (uuid == null) return
                val pendingResult = goAsync()
                scope.launch {
                    try {
                        val file = VoiceMessageShare.prepare(context, uuid)
                        if (file == null) {
                            withContext(Dispatchers.Main) {
                                Toast.makeText(context, R.string.share_unavailable, Toast.LENGTH_SHORT).show()
                            }
                        } else {
                            VoiceMessageShare.share(context, file)
                        }
                    } finally {
                        pendingResult.finish()
                    }
                }
            }
        }
    }

    companion object {
        const val ACTION_PLAY = "com.voicedrop.notification.PLAY"
        const val ACTION_DELETE = "com.voicedrop.notification.DELETE"
        const val ACTION_STOP_PLAY = "com.voicedrop.notification.STOP_PLAY"
        const val ACTION_SHARE = "com.voicedrop.notification.SHARE"
    }
}
