package com.voicedrop.service

import android.content.Context
import androidx.room.Room
import androidx.test.core.app.ApplicationProvider
import com.voicedrop.crypto.AwaitingFirstReceive
import com.voicedrop.crypto.SentFrame
import com.voicedrop.network.MessageDeletion
import com.voicedrop.storage.AppDatabase
import com.voicedrop.storage.ContactEntity
import com.voicedrop.storage.MessageEntity
import com.voicedrop.storage.MessageRepository
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.io.File
import java.util.UUID

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [33])
class MultiRecipientSenderTest {

    private lateinit var tmpDir: File
    private lateinit var db: AppDatabase

    @Before
    fun setUp() = runBlocking {
        tmpDir = File(System.getProperty("java.io.tmpdir"), "multi-send-${UUID.randomUUID()}").apply { mkdirs() }
        db = Room.inMemoryDatabaseBuilder(
            ApplicationProvider.getApplicationContext<Context>(), AppDatabase::class.java
        ).allowMainThreadQueries().build()
        for (id in listOf("c1", "c2", "c3")) {
            db.contactDao().upsert(ContactEntity(id = id, name = id, publicKeyBase64 = "", addedAt = 0L))
        }
    }

    @After
    fun tearDown() {
        db.close()
        tmpDir.deleteRecursively()
    }

    private suspend fun message(contactId: String): MessageEntity = db.messageDao().getByContactList(contactId).single()

    /** Saves the row like the real `encryptAndSend`, records calls and returns a deterministic SentFrame. */
    private inner class FakeRatchetSend(private val afterSaving: suspend (contactId: String) -> Unit = {}) {
        inner class Call(val contactId: String, val plaintext: ByteArray, val savedRow: MessageEntity?)

        val calls = mutableListOf<Call>()
        var throwForContactId: String? = null

        suspend fun invoke(
            contactId: String,
            plaintext: ByteArray,
            buildMessage: (frameUuidHex: String, frameUuidBytes: ByteArray, now: Long) -> MessageEntity?
        ): SentFrame {
            if (contactId == throwForContactId) throw AwaitingFirstReceive()
            val frameUuid = ByteArray(16).also { it[0] = (calls.size + 1).toByte() }
            val now = 1_000L + calls.size
            val row = buildMessage(frameUuid.joinToString("") { "%02x".format(it) }, frameUuid, now)
            row?.let { db.messageDao().insert(it) }
            calls.add(Call(contactId, plaintext, row))
            afterSaving(contactId)
            return SentFrame(
                frameUuid = frameUuid,
                frameUuidHex = frameUuid.joinToString("") { "%02x".format(it) },
                wireBytes = ByteArray(0),
                dhPub = ByteArray(32),
                pn = 0,
                n = 0
            )
        }
    }

    @Test
    fun fanOutToThreeRecipientsWritesOneFileAndBuildsThreeRowsSharingPath() = runBlocking {
        val fake = FakeRatchetSend()
        val sender = MultiRecipientSender(
            messagesDir = tmpDir,
            messageDao = db.messageDao(),
            encryptAndSend = fake::invoke,
        )

        val opus = byteArrayOf(0x4f, 0x70, 0x75, 0x73)
        val result = sender.sendVoice(
            recipientIds = listOf("c1", "c2", "c3"),
            opusBytes = opus,
            durationMs = 1500,
            deleteAfterMsByContact = mapOf("c1" to 10_000L, "c2" to 20_000L, "c3" to 30_000L),
            waveformPeaks = ByteArray(80),
        )

        assertEquals(3, fake.calls.size)
        assertEquals(setOf("c1", "c2", "c3"), fake.calls.map { it.contactId }.toSet())
        // The opus bytes (the largest component of each plaintext) come from the same
        // source; the deleteAfterMs header field is per-contact, so plaintexts only
        // differ in that one field. Smoke-check that the opus tail is identical:
        val opusTailLen = opus.size
        for (c in fake.calls) {
            val tail = c.plaintext.copyOfRange(c.plaintext.size - opusTailLen, c.plaintext.size)
            assertTrue(tail.contentEquals(opus))
        }
        // All three MessageEntity rows share the same encryptedFilePath.
        val paths = fake.calls.mapNotNull { it.savedRow?.encryptedFilePath }
        assertEquals(3, paths.size)
        assertEquals(1, paths.toSet().size)
        // The shared file exists and contains the opus bytes.
        val sharedPath = paths.first()
        assertTrue(File(sharedPath).exists())
        assertTrue(File(sharedPath).readBytes().contentEquals(opus))
        // Per-contact deleteAfterMs is plumbed through.
        val byContact = fake.calls.associate { it.contactId to it.savedRow!!.deleteAfterMs }
        assertEquals(10_000L, byContact["c1"])
        assertEquals(20_000L, byContact["c2"])
        assertEquals(30_000L, byContact["c3"])
        // The result reports 3 successful sends.
        assertEquals(3, result.successfulRecipientIds.size)
        assertTrue(result.failedRecipientIds.isEmpty())
    }

    @Test
    fun perRecipientFailureSkipsThatRecipientAndContinues() = runBlocking {
        val fake = FakeRatchetSend()
        fake.throwForContactId = "c2"
        val sender = MultiRecipientSender(
            messagesDir = tmpDir,
            messageDao = db.messageDao(),
            encryptAndSend = fake::invoke,
        )

        val result = sender.sendVoice(
            recipientIds = listOf("c1", "c2", "c3"),
            opusBytes = byteArrayOf(1, 2, 3),
            durationMs = 500,
            deleteAfterMsByContact = mapOf("c1" to 0L, "c2" to 0L, "c3" to 0L),
            waveformPeaks = ByteArray(80),
        )

        // c2 was attempted but threw — we still attempt c3.
        assertEquals(listOf("c1", "c3"), result.successfulRecipientIds)
        assertEquals(listOf("c2"), result.failedRecipientIds)
        // The shared file remains because c1 and c3 succeeded.
        val sharedPath = fake.calls.first { it.contactId == "c1" }.savedRow!!.encryptedFilePath
        assertTrue(File(sharedPath!!).exists())
    }

    @Test
    fun allRecipientsFailingKeepsTheOpusFileForRetry() = runBlocking {
        // Force every contact id to throw.
        val sender = MultiRecipientSender(
            messagesDir = tmpDir,
            messageDao = db.messageDao(),
            encryptAndSend = { _, _, _ -> throw AwaitingFirstReceive() },
        )

        val result = sender.sendVoice(
            recipientIds = listOf("c1", "c2"),
            opusBytes = byteArrayOf(9, 9, 9),
            durationMs = 100,
            deleteAfterMsByContact = mapOf("c1" to 0L, "c2" to 0L),
            waveformPeaks = ByteArray(80),
        )

        assertTrue(result.successfulRecipientIds.isEmpty())
        assertEquals(listOf("c1", "c2"), result.failedRecipientIds)
        // The file must survive so a manual retry can resend it from history.
        for (contactId in listOf("c1", "c2")) {
            val failed = message(contactId)
            assertEquals(MessageEntity.STATE_UNDELIVERABLE, failed.state)
            assertTrue(File(failed.encryptedFilePath!!).readBytes().contentEquals(byteArrayOf(9, 9, 9)))
        }
    }

    @Test
    fun emptyRecipientListReturnsEmptyResultAndWritesNoFile() = runBlocking {
        val fake = FakeRatchetSend()
        val sender = MultiRecipientSender(
            messagesDir = tmpDir,
            messageDao = db.messageDao(),
            encryptAndSend = fake::invoke,
        )

        val result = sender.sendVoice(
            recipientIds = emptyList(),
            opusBytes = byteArrayOf(1),
            durationMs = 1,
            deleteAfterMsByContact = emptyMap(),
            waveformPeaks = ByteArray(80),
        )

        assertTrue(result.successfulRecipientIds.isEmpty())
        assertTrue(result.failedRecipientIds.isEmpty())
        assertEquals(0, fake.calls.size)
        assertFalse("no opus file should be written for an empty fan-out", tmpDir.listFiles()!!.any { it.extension == "opus" })
    }

    // ---------- a message is deleted while others are still being saved ----------

    private val audio = byteArrayOf(4, 5, 6)

    private suspend fun send(fake: FakeRatchetSend, vararg recipientIds: String) =
        MultiRecipientSender(tmpDir, db.messageDao(), fake::invoke)
            .sendVoice(recipientIds.toList(), audio, 100, emptyMap(), ByteArray(80))

    private suspend fun assertHasAudio(contactId: String) =
        assertTrue(contactId, File(message(contactId).encryptedFilePath!!).readBytes().contentEquals(audio))

    private fun audioFiles() = tmpDir.list()!!.toList()

    @Test
    fun deletingTheFirstMessageDuringTheSend_keepsTheAudioForTheOthers() = runBlocking {
        val repository = MessageRepository(db.contactDao(), db.messageDao(), db.pendingActionDao())
        val waysToDelete = listOf<suspend (MessageEntity) -> Unit>(
            { MessageDeletion.deleteOnBothPhones(db, it.uuid) },
            { repository.deleteMessageWithBlobCleanup(it) },
        )
        for (delete in waysToDelete) {
            send(FakeRatchetSend(afterSaving = { if (it == "c1") delete(message("c1")) }), "c1", "c2")

            assertHasAudio("c2")
            delete(message("c2"))
            assertEquals("erased with the last message", emptyList<String>(), audioFiles())
        }
    }

    @Test
    fun deletingTheOnlySentMessageDuringTheSend_keepsTheAudioForAFailedRecipient() = runBlocking {
        val fake = FakeRatchetSend(afterSaving = { MessageDeletion.deleteOnBothPhones(db, message(it).uuid) })
        fake.throwForContactId = "c2"

        send(fake, "c1", "c2")

        assertHasAudio("c2")
    }

    @Test
    fun deletingEveryMessageDuringTheSend_erasesTheAudioAtTheEnd() = runBlocking {
        send(FakeRatchetSend(afterSaving = { MessageDeletion.deleteOnBothPhones(db, message(it).uuid) }), "c1", "c2")

        assertEquals(emptyList<String>(), audioFiles())
    }
}
