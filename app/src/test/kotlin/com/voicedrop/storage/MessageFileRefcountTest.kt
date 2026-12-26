package com.voicedrop.storage

import androidx.room.Room
import androidx.test.core.app.ApplicationProvider
import com.voicedrop.crypto.MessagePayload
import com.voicedrop.util.MessageIds
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.launch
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

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [33])
class MessageFileRefcountTest {

    private lateinit var db: AppDatabase
    private lateinit var repo: MessageRepository
    private lateinit var tmpDir: File

    @Before
    fun setUp() {
        val ctx = ApplicationProvider.getApplicationContext<android.content.Context>()
        db = Room.inMemoryDatabaseBuilder(ctx, AppDatabase::class.java)
            .allowMainThreadQueries()
            .build()
        repo = MessageRepository(db.contactDao(), db.messageDao(), db.pendingActionDao())
        tmpDir = File(ctx.cacheDir, "refcount-test").apply { mkdirs() }
        runBlocking {
            db.contactDao().upsert(
                ContactEntity(id = "c1", name = "C1", publicKeyBase64 = "pk", addedAt = 1L)
            )
            db.contactDao().upsert(
                ContactEntity(id = "c2", name = "C2", publicKeyBase64 = "pk", addedAt = 2L)
            )
            db.contactDao().upsert(
                ContactEntity(id = "c3", name = "C3", publicKeyBase64 = "pk", addedAt = 3L)
            )
        }
    }

    @After
    fun tearDown() {
        db.close()
        tmpDir.deleteRecursively()
    }

    private fun makeRow(uuid: String, contactId: String, path: String) = MessageEntity(
        uuid = uuid,
        contactId = contactId,
        direction = MessageEntity.DIRECTION_OUTBOUND,
        state = MessageEntity.STATE_SENT,
        transport = TransportType.UNKNOWN,
        encryptedFilePath = path,
        durationMs = 100,
        deleteAfterMs = 0L,
        scheduledDeleteAt = 0L,
        transcription = null,
        createdAt = 1L,
        sentAt = 1L,
        deliveredAt = 0L
    )

    @Test
    fun countByEncryptedFilePathReturnsRowCount() = runBlocking {
        val path = File(tmpDir, "shared.opus").apply { writeText("opus") }.absolutePath
        repo.insertMessage(makeRow("u1", "c1", path))
        repo.insertMessage(makeRow("u2", "c2", path))
        repo.insertMessage(makeRow("u3", "c3", path))

        assertEquals(3, db.messageDao().countByEncryptedFilePath(path))
    }

    @Test
    fun deleteMessageWithBlobCleanupKeepsFileWhenOthersReference() = runBlocking {
        val file = File(tmpDir, "shared.opus").apply { writeText("opus") }
        val path = file.absolutePath
        repo.insertMessage(makeRow("u1", "c1", path))
        repo.insertMessage(makeRow("u2", "c2", path))
        repo.insertMessage(makeRow("u3", "c3", path))

        repo.deleteMessageWithBlobCleanup(db.messageDao().getByUuid("u1")!!)
        repo.deleteMessageWithBlobCleanup(db.messageDao().getByUuid("u2")!!)

        assertTrue("file should still exist while u3 references it", file.exists())
        assertEquals(1, db.messageDao().countByEncryptedFilePath(path))
    }

    @Test
    fun deleteMessageWithBlobCleanupDeletesFileOnLastReference() = runBlocking {
        val file = File(tmpDir, "shared.opus").apply { writeText("opus") }
        val path = file.absolutePath
        repo.insertMessage(makeRow("u1", "c1", path))
        repo.insertMessage(makeRow("u2", "c2", path))

        repo.deleteMessageWithBlobCleanup(db.messageDao().getByUuid("u1")!!)
        repo.deleteMessageWithBlobCleanup(db.messageDao().getByUuid("u2")!!)

        assertFalse("file should be removed after last reference", file.exists())
        assertEquals(0, db.messageDao().countByEncryptedFilePath(path))
    }

    @Test
    fun deleteMessageWithBlobCleanupTolerantOfMissingFile() = runBlocking {
        val path = File(tmpDir, "never-existed.opus").absolutePath
        repo.insertMessage(makeRow("u1", "c1", path))

        // Should not throw even though the file is absent.
        repo.deleteMessageWithBlobCleanup(db.messageDao().getByUuid("u1")!!)

        assertEquals(0, db.messageDao().countByEncryptedFilePath(path))
    }

    @Test
    fun deleteAndCountRemaining_secondCallOnAnAlreadyDeletedRowIsANoOp() = runBlocking {
        val path = File(tmpDir, "solo.opus").apply { writeText("opus") }.absolutePath
        repo.insertMessage(makeRow("u1", "c1", path))

        assertEquals("first call: nothing else references it", 0, db.messageDao().deleteAndCountRemaining("u1", path))
        assertEquals(
            "second call: the row is already gone — must not recompute remaining as 0",
            -1, db.messageDao().deleteAndCountRemaining("u1", path)
        )
    }

    @Test
    fun deleteMessageWithBlobCleanup_concurrentDeletesOfTheSameRowNeverThrowAndFileEndsGone() = runBlocking {
        repeat(20) { i ->
            val file = File(tmpDir, "same-$i.opus").apply { writeText("opus") }
            val snapshot = makeRow("same-$i", "c1", file.absolutePath)
            repo.insertMessage(snapshot)

            // Two callers racing on the exact same row — e.g. AutoDeleteWorker's sweep
            // and a notification delete tap landing at once.
            coroutineScope {
                launch(Dispatchers.Default) { repo.deleteMessageWithBlobCleanup(snapshot) }
                launch(Dispatchers.Default) { repo.deleteMessageWithBlobCleanup(snapshot) }
            }

            assertFalse("iteration $i: file must be gone", file.exists())
            assertEquals(0, db.messageDao().countByEncryptedFilePath(file.absolutePath))
        }
    }

    @Test
    fun deleteMessageWithBlobCleanup_concurrentDeletesOfTwoRowsSharingAFileLeaveItGoneExactlyOnce() = runBlocking {
        repeat(20) { i ->
            val file = File(tmpDir, "shared-$i.opus").apply { writeText("opus") }
            val path = file.absolutePath
            repo.insertMessage(makeRow("ra-$i", "c1", path))
            repo.insertMessage(makeRow("rb-$i", "c2", path))
            val rowA = db.messageDao().getByUuid("ra-$i")!!
            val rowB = db.messageDao().getByUuid("rb-$i")!!

            coroutineScope {
                launch(Dispatchers.Default) { repo.deleteMessageWithBlobCleanup(rowA) }
                launch(Dispatchers.Default) { repo.deleteMessageWithBlobCleanup(rowB) }
            }

            assertFalse("iteration $i: file must be gone once both rows are", file.exists())
            assertEquals(0, db.messageDao().countByEncryptedFilePath(path))
        }
    }

    @Test
    fun deletingOneContactLeavesAnotherContactsStillQueuedRowAbleToReadTheSharedAudio() = runBlocking {
        // A fan-out send (MultiRecipientSender): one opus file, one MessageEntity row
        // per recipient, all sharing the same encryptedFilePath. c2's row is still
        // queued in pending_outbound_frames (no session yet) — PendingOutboxReplay
        // would later re-encrypt it straight from that file (only ever for an
        // OUTBOUND row; this path never touches a received message).
        val file = File(tmpDir, "fanout.opus").apply { writeBytes(byteArrayOf(1, 2, 3, 4)) }
        val path = file.absolutePath
        val c2FrameUuid = ByteArray(16) { it.toByte() }
        val c2MessageUuid = MessageIds.outbound(c2FrameUuid)
        repo.insertMessage(makeRow("u1-c1", "c1", path))
        repo.insertMessage(makeRow(c2MessageUuid, "c2", path))
        db.pendingOutboundFrameDao().insert(
            PendingOutboundFrameEntity(
                uuid = c2FrameUuid,
                contact_id = "c2",
                frame_kind = PendingOutboundFrameEntity.FRAME_KIND_DATA,
                wrapped_frame = ByteArray(0),
                frame_hmac = ByteArray(0),
                created_at = 1L,
                session_epoch = PendingOutboundFrameEntity.SESSION_UNKNOWN,
                payload_kind = MessagePayload.KIND_VOICE.toInt(),
            )
        )

        repo.deleteAllMessagesForContactWithBlobCleanup("c1")

        assertTrue("c2 still references it, so the shared file must survive", file.exists())
        assertEquals(byteArrayOf(1, 2, 3, 4).toList(), file.readBytes().toList())
        val c2Message = db.messageDao().getByUuid(c2MessageUuid)
        assertEquals("c2's row is untouched by deleting c1", path, c2Message?.encryptedFilePath)
        assertEquals(
            "c2's queued outbox row is untouched — c1's deletion never joins on it",
            c2FrameUuid.toList(),
            db.pendingOutboundFrameDao().getByUuid(c2FrameUuid)?.uuid?.toList()
        )
    }

    @Test
    fun deleteAllMessagesForContactWithBlobCleanupCascadesPaths() = runBlocking {
        val sharedFile = File(tmpDir, "shared.opus").apply { writeText("opus") }
        val soloFile = File(tmpDir, "solo.opus").apply { writeText("opus") }
        // c1 owns both a shared row and a solo row.
        repo.insertMessage(makeRow("u1-shared", "c1", sharedFile.absolutePath))
        repo.insertMessage(makeRow("u1-solo", "c1", soloFile.absolutePath))
        // c2 holds the other share on sharedFile.
        repo.insertMessage(makeRow("u2-shared", "c2", sharedFile.absolutePath))

        repo.deleteAllMessagesForContactWithBlobCleanup("c1")

        assertTrue("sharedFile still referenced by c2's row", sharedFile.exists())
        assertFalse("soloFile had only c1's row → must be gone", soloFile.exists())
        assertEquals(1, db.messageDao().countByEncryptedFilePath(sharedFile.absolutePath))
    }
}
