package com.voicedrop.ui

import android.content.Context
import androidx.room.Room
import androidx.test.core.app.ApplicationProvider
import com.voicedrop.crypto.RESET_RECOVERY_AFTER_MS
import com.voicedrop.storage.AppDatabase
import com.voicedrop.storage.ContactEntity
import com.voicedrop.storage.MessageRepository
import com.voicedrop.storage.PendingOutboundFrameEntity
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/**
 * [shouldShowResetRecoveryBanner] against a real database — the policy
 * [ResetRecoveryBanner] polls, without inflating any layout.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [33])
class ResetRecoveryBannerPolicyTest {
    private lateinit var db: AppDatabase
    private lateinit var repository: MessageRepository
    private val contactId = "a".repeat(64)
    private val start = 1_800_000_000_000L

    @Before
    fun setUp() {
        db = Room.inMemoryDatabaseBuilder(
            ApplicationProvider.getApplicationContext<Context>(), AppDatabase::class.java
        ).allowMainThreadQueries().build()
        repository = MessageRepository(db.contactDao(), db.messageDao(), db.pendingActionDao())
    }

    @After
    fun tearDown() {
        db.close()
    }

    private suspend fun show(now: Long) =
        shouldShowResetRecoveryBanner(repository, db.pendingOutboundFrameDao(), contactId, now)

    @Test
    fun `no contact means no banner`() = runBlocking {
        assertFalse(show(start))
    }

    @Test
    fun `a healthy contact gets no banner, however old`() = runBlocking {
        db.contactDao().upsert(ContactEntity(contactId, "Peer", "AA==", addedAt = 0L, dhr_pub = ByteArray(32)))
        assertFalse(show(start + 100 * RESET_RECOVERY_AFTER_MS))
    }

    @Test
    fun `a reply with nothing queued to finish it shows the banner at once`() = runBlocking {
        db.contactDao().upsert(
            ContactEntity(
                contactId, "Peer", "AA==", addedAt = 0L,
                reset_epoch = 1, expecting_ack = 1, dhr_pub = null, reset_started_at = start,
            )
        )
        assertTrue("no queued reset row at all", show(start))
    }

    @Test
    fun `a queued reply postpones the banner until the day passes`() = runBlocking {
        db.contactDao().upsert(
            ContactEntity(
                contactId, "Peer", "AA==", addedAt = 0L,
                reset_epoch = 1, expecting_ack = 1, dhr_pub = null, reset_started_at = start,
            )
        )
        db.pendingOutboundFrameDao().insert(
            PendingOutboundFrameEntity(
                uuid = ByteArray(16) { 1 }, contact_id = contactId,
                frame_kind = PendingOutboundFrameEntity.FRAME_KIND_RESET,
                wrapped_frame = ByteArray(0), frame_hmac = ByteArray(0), created_at = start,
                reset_role = PendingOutboundFrameEntity.RESET_ROLE_INITIATION,
            )
        )
        assertFalse("the queued request might still finish it", show(start))
        assertTrue(show(start + RESET_RECOVERY_AFTER_MS))
    }
}
