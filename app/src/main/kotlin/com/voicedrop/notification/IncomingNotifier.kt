package com.voicedrop.notification

import com.voicedrop.storage.ContactEntity

/** The notifications that receiving a message needs. */
interface IncomingNotifier {
    fun notifyIncoming(contact: ContactEntity, uuid: String, durationMs: Int)
    fun cancelNotification(notifId: Int)
}
