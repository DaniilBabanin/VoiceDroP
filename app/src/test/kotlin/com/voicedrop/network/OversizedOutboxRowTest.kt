package com.voicedrop.network

import android.content.Context
import androidx.room.Room
import androidx.test.core.app.ApplicationProvider
import com.voicedrop.crypto.RatchetSealer
import com.voicedrop.storage.AppDatabase
import com.voicedrop.storage.ContactEntity
import com.voicedrop.storage.PendingOutboundFrameEntity
import com.voicedrop.testing.FakeWrapMac
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/**
 * A frame larger than Android's 2 MB cursor window (about 11 minutes of audio)
 * must be sent, and must not keep other rows from being sent.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [33])
class OversizedOutboxRowTest {

    private lateinit var db: AppDatabase
    private val wrapMac = FakeWrapMac()
    private val contactId = "a".repeat(64)

    @Before
    fun setUp() {
        db = Room.inMemoryDatabaseBuilder(
            ApplicationProvider.getApplicationContext<Context>(), AppDatabase::class.java
        ).allowMainThreadQueries().build()
    }

    @After
    fun tearDown() = db.close()

    @Test
    fun frameAboveCursorWindow_isSent_andDoesNotBlockOtherRows() = runBlocking {
        db.contactDao().upsert(ContactEntity(contactId, "Peer", "AA==", addedAt = 0L))
        val largeFrame = ByteArray(5 * 1024 * 1024) { (it % 251).toByte() }
        val smallFrame = "small".toByteArray()
        insertRow(uuidByte = 1, frame = largeFrame, createdAt = 1L)
        insertRow(uuidByte = 2, frame = smallFrame, createdAt = 2L)

        val sent = mutableListOf<ByteArray>()
        PendingOutboxReplay(
            db, wrapMac, RatchetSealer(db, wrapMac, ByteArray(32)),
            transmit = { _, bytes -> sent += bytes; Handover.DIRECT },
            clock = { 1_000L },
            eventLog = {}
        ).sendDue(contactId, retryDelayMs = 1_000L)

        assertEquals(2, sent.size)
        assertArrayEquals(largeFrame, sent[0])
        assertArrayEquals(smallFrame, sent[1])
    }

    private fun insertRow(uuidByte: Byte, frame: ByteArray, createdAt: Long) {
        val uuid = ByteArray(16) { uuidByte }
        val (wrapped, hmac) = wrapMac.wrapAndMac("pending_outbound_frames.wrapped_frame", uuid, frame)
        db.pendingOutboundFrameDao().insertBlocking(
            PendingOutboundFrameEntity(
                uuid = uuid,
                contact_id = contactId,
                frame_kind = PendingOutboundFrameEntity.FRAME_KIND_DATA,
                wrapped_frame = wrapped,
                frame_hmac = hmac,
                created_at = createdAt,
                session_epoch = 0
            )
        )
    }
}
