package com.voicedrop.crypto

import com.voicedrop.storage.ContactEntity
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ResetRecoveryTest {
    private val start = 1_800_000_000_000L
    private val healthy = ContactEntity("id", "Peer", "AA==", addedAt = 0L, dhr_pub = ByteArray(32))
    private val waitsForReply = healthy.copy(reset_epoch = 1, expecting_ack = 1, dhr_pub = null, reset_started_at = start)
    private val waitsForFirstMessage = waitsForReply.copy(expecting_ack = 0)

    private fun offered(contact: ContactEntity, afterMs: Long, requestQueued: Boolean) =
        contact.shouldOfferRePairing(requestQueued, start + afterMs)

    @Test
    fun `a side that can send needs no help, however old its reset is`() {
        val finished = waitsForFirstMessage.copy(dhr_pub = ByteArray(32))
        assertFalse(offered(finished, afterMs = 100 * RESET_RECOVERY_AFTER_MS, requestQueued = false))
    }

    /** The higher side cannot send right after pairing either, but no reset is to blame. */
    @Test
    fun `a new contact is not a failed reset`() =
        assertFalse(offered(healthy.copy(dhr_pub = null), afterMs = RESET_RECOVERY_AFTER_MS, requestQueued = false))

    @Test
    fun `an unfinished reset gets one day`() {
        for (contact in listOf(waitsForReply, waitsForFirstMessage)) {
            assertFalse(offered(contact, RESET_RECOVERY_AFTER_MS - 1, requestQueued = true))
            assertTrue(offered(contact, RESET_RECOVERY_AFTER_MS, requestQueued = true))
        }
    }

    @Test
    fun `without a queued request no reply can come`() {
        assertTrue(offered(waitsForReply, afterMs = 0, requestQueued = false))
        assertFalse("the peer still sends its first message", offered(waitsForFirstMessage, afterMs = 0, requestQueued = false))
    }
}
