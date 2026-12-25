package com.voicedrop.service

import com.voicedrop.storage.MessageEntity
import com.voicedrop.ui.MessageDisplayStatus
import com.voicedrop.ui.displayStatus
import com.voicedrop.util.MessageIds
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * The placeholder row [MultiRecipientSender] has nowhere else to write a row for
 * (every recipient failed). Its id must be an outbound id an outbound lookup can
 * find again — `UUID.randomUUID().toString()` (dashed) is not one.
 */
class UndeliverableRecipientRowTest {

    @Test
    fun `its uuid is an outbound id, hex without dashes, that round-trips to the same frame uuid`() {
        val frameUuid = ByteArray(16) { it.toByte() }
        val row = undeliverableRecipientRow(
            contactId = "c1", sharedPath = "/tmp/x.opus", durationMs = 500, deleteAfterMs = 0L,
            waveformPeaks = ByteArray(0), tooLarge = false, now = 1_000L, frameUuid = frameUuid,
        )
        assertEquals(32, row.uuid.length)
        assertTrue("no dashes", '-' !in row.uuid)
        assertArrayEquals(frameUuid, MessageIds.toFrameUuid(row.uuid))
        // The exact bug this fixes: an outbound lookup by uuid must find this row.
        assertEquals(row.uuid, MessageIds.outbound(MessageIds.toFrameUuid(row.uuid)!!))
    }

    @Test
    fun `default id is random — two rows never collide`() {
        val a = undeliverableRecipientRow("c1", "/tmp/a.opus", 1, 0L, ByteArray(0), false, 0L)
        val b = undeliverableRecipientRow("c1", "/tmp/a.opus", 1, 0L, ByteArray(0), false, 0L)
        assertTrue(a.uuid != b.uuid)
    }

    @Test
    fun `too large is its own status and cannot be retried`() {
        val row = undeliverableRecipientRow("c1", "/tmp/x.opus", 1, 0L, ByteArray(0), tooLarge = true, now = 0L)
        assertEquals(MessageEntity.DELIVERY_TOO_LARGE, row.delivery_state)
        assertEquals(MessageDisplayStatus.TOO_LARGE, row.displayStatus())
        assertTrue(!row.displayStatus().canRetry)
    }

    @Test
    fun `an ordinary failure is FAILED and can be retried`() {
        val row = undeliverableRecipientRow("c1", "/tmp/x.opus", 1, 0L, ByteArray(0), tooLarge = false, now = 0L)
        assertEquals(MessageEntity.DELIVERY_PENDING, row.delivery_state)
        assertEquals(MessageDisplayStatus.FAILED, row.displayStatus())
        assertTrue(row.displayStatus().canRetry)
        assertNotNull(row.encryptedFilePath)
    }
}
