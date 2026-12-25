package com.voicedrop.crypto

import android.content.Context
import androidx.room.Room
import androidx.test.core.app.ApplicationProvider
import com.voicedrop.storage.AppDatabase
import com.voicedrop.storage.ContactEntity
import com.voicedrop.testing.FakeWrapMac
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/** A frame the relay can never store is refused before it is queued. */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [33])
class FrameSizeLimitTest {

    private lateinit var db: AppDatabase
    private val wrapMac = FakeWrapMac()
    private val contactId = "a".repeat(64)
    private val publicKey = java.util.Base64.getEncoder().encodeToString(ByteArray(32) { 9 })
    private lateinit var sender: RatchetEncryptAndSend

    @Before
    fun setUp() = runBlocking {
        ContactMutexRegistry.clear()
        db = Room.inMemoryDatabaseBuilder(
            ApplicationProvider.getApplicationContext<Context>(), AppDatabase::class.java
        ).allowMainThreadQueries().build()
        val state = RatchetState(
            dhsPriv = ByteArray(32) { 1 }, dhsPub = ByteArray(32) { 2 }, dhrPub = ByteArray(32) { 3 },
            rk = ByteArray(32) { 4 }, cks = ByteArray(32) { 5 }
        )
        val contact = ContactEntity(contactId, "Peer", publicKey, addedAt = 0L)
        db.contactDao().upsert(RatchetStatePersistence.saveRatchetState(contact, state, wrapMac))
        sender = RatchetEncryptAndSend(db, wrapMac, ByteArray(32), transmit = { _, _ -> })
    }

    @After
    fun tearDown() {
        db.close()
        ContactMutexRegistry.clear()
    }

    @Test
    fun largestFrame_isQueued_andOneByteMore_changesNothing() = runBlocking {
        val overhead = send(ByteArray(0)).wireBytes.size
        val largestPayload = RatchetEncryptAndSend.MAX_FRAME_BYTES - overhead

        assertEquals(RatchetEncryptAndSend.MAX_FRAME_BYTES, send(ByteArray(largestPayload)).wireBytes.size)
        assertEquals(2, db.pendingOutboundFrameDao().getHeadersBlocking(contactId).size)
        assertEquals(2, db.contactDao().getById(contactId)!!.ns)

        assertThrows(FrameTooLarge::class.java) { runBlocking { send(ByteArray(largestPayload + 1)) } }
        assertEquals(2, db.pendingOutboundFrameDao().getHeadersBlocking(contactId).size)
        assertEquals("the send chain did not advance", 2, db.contactDao().getById(contactId)!!.ns)
    }

    @Test
    fun aFullRecording_fitsInOneFrame() = runBlocking {
        val payload = MessagePayload.encodeVoice(20 * 60 * 1000, 0L, ByteArray(com.voicedrop.audio.OpusStreamBuffer.MAX_BYTES))
        send(payload)
        assertEquals(1, db.pendingOutboundFrameDao().getHeadersBlocking(contactId).size)
    }

    private suspend fun send(payload: ByteArray) = sender.encryptAndSend(contactId, payload) { _, _, _ -> null }
}
