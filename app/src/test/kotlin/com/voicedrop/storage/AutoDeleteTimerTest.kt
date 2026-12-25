package com.voicedrop.storage

import android.content.Context
import androidx.room.Room
import androidx.test.core.app.ApplicationProvider
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/** Changing the auto-delete timer must touch nothing else on the contact. */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [33])
class AutoDeleteTimerTest {

    private lateinit var db: AppDatabase
    private lateinit var repository: MessageRepository
    private val contactId = "a".repeat(64)

    @Before
    fun setUp() {
        db = Room.inMemoryDatabaseBuilder(
            ApplicationProvider.getApplicationContext<Context>(), AppDatabase::class.java
        ).allowMainThreadQueries().build()
        repository = MessageRepository(db.contactDao(), db.messageDao(), db.pendingActionDao())
    }

    @After
    fun tearDown() = db.close()

    @Test
    fun savingTimer_keepsSessionStateThatChangedWhileThePickerWasOpen() = runBlocking {
        val whenPickerOpened = ContactEntity(contactId, "Peer", "AA==", addedAt = 1L)
        repository.upsertContact(whenPickerOpened)
        // A message arrives, a reset starts and the contact is verified meanwhile.
        repository.upsertContact(
            whenPickerOpened.copy(
                ns = 4, nr = 7, pn = 2, rk_wrapped = byteArrayOf(1, 2), reset_epoch = 3,
                expecting_ack = 1, verified_at = 99L, verified_fp_pair_hash = byteArrayOf(5)
            )
        )

        assertEquals(1, repository.updateAutoDelete(contactId, 3_600_000L))

        val saved = repository.getContact(contactId)!!
        assertEquals(3_600_000L, saved.autoDeleteAfterMs)
        assertEquals(listOf(4, 7, 2, 3, 1), listOf(saved.ns, saved.nr, saved.pn, saved.reset_epoch, saved.expecting_ack))
        assertArrayEquals(byteArrayOf(1, 2), saved.rk_wrapped)
        assertEquals(99L, saved.verified_at)
        assertArrayEquals(byteArrayOf(5), saved.verified_fp_pair_hash)
    }

    @Test
    fun savingTimer_doesNotBringBackADeletedContact() = runBlocking {
        val contact = ContactEntity(contactId, "Peer", "AA==", addedAt = 1L)
        repository.upsertContact(contact)
        repository.deleteContact(contact)

        assertEquals(0, repository.updateAutoDelete(contactId, 3_600_000L))
        assertNull(repository.getContact(contactId))
    }

    @Test
    fun rePairing_keepsTheTimer_andNothingElse() {
        val previous = ContactEntity(
            contactId, "Old name", "AA==", addedAt = 1L, autoDeleteAfterMs = 86_400_000L, ns = 9, pending_repair = 1
        )
        val paired = ContactEntity(contactId, "New name", "AA==", addedAt = 2L)

        val merged = paired.keepingUserSettingsOf(previous)

        assertEquals(86_400_000L, merged.autoDeleteAfterMs)
        assertEquals("New name", merged.name)
        assertEquals(0, merged.ns)
        assertEquals(0, merged.pending_repair)
        assertEquals(0L, paired.keepingUserSettingsOf(null).autoDeleteAfterMs)
    }
}
