package com.voicedrop.ui

import android.view.View
import android.widget.Button
import com.voicedrop.R
import com.voicedrop.crypto.shouldOfferRePairing
import com.voicedrop.storage.PendingOutboundFrameDao
import com.voicedrop.storage.MessageRepository
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * Message-history counterpart of the contact-list AEAD banner: offers re-pairing when
 * [com.voicedrop.storage.ContactEntity.shouldOfferRePairing] says this contact's reset is
 * stuck. That rule depends on `now`, not on a row changing, so no Room observer covers
 * it — this polls instead, at the same cadence as [ContactListActivity]'s AEAD banner
 * (reasoned, not measured, 2026-12-25: fast enough the banner tracks reality, cheap
 * enough to run while the screen is visible).
 */
class ResetRecoveryBanner(
    rootView: View,
    private val repository: MessageRepository,
    private val outboxDao: PendingOutboundFrameDao,
    private val contactId: String,
    private val scope: CoroutineScope,
    private val onRepair: () -> Unit,
    private val clock: () -> Long = { System.currentTimeMillis() },
) {
    private val root: View = rootView
    private val repairButton: Button = rootView.findViewById(R.id.banner_reset_recovery_repair)

    init {
        repairButton.setOnClickListener { onRepair() }
    }

    private var polling: Job? = null

    /** Call when the screen becomes visible, and [stop] when it is hidden. */
    fun start() {
        polling?.cancel()
        polling = scope.launch {
            while (true) {
                val show = shouldShowResetRecoveryBanner(repository, outboxDao, contactId, clock())
                root.visibility = if (show) View.VISIBLE else View.GONE
                delay(POLL_INTERVAL_MS)
            }
        }
    }

    fun stop() {
        polling?.cancel()
    }

    companion object {
        private const val POLL_INTERVAL_MS = 5_000L
    }
}

/**
 * Whether [ResetRecoveryBanner] should be visible for [contactId] at [now]. A top-level
 * function, separate from the View-holding class, so the policy is testable against a
 * real database without inflating any layout.
 */
suspend fun shouldShowResetRecoveryBanner(
    repository: MessageRepository,
    outboxDao: PendingOutboundFrameDao,
    contactId: String,
    now: Long,
): Boolean = withContext(Dispatchers.IO) {
    val contact = repository.getContact(contactId) ?: return@withContext false
    contact.shouldOfferRePairing(outboxDao.hasQueuedResetRequest(contactId), now)
}
