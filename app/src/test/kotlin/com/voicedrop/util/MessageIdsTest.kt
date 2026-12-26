package com.voicedrop.util

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test
import java.util.UUID

class MessageIdsTest {

    private val frameUuid = ByteArray(16) { (it * 17).toByte() } // 00 11 22 .. ff

    @Test
    fun eachDirectionHasItsOwnForm_andBothConvertBack() {
        assertEquals("00112233-4455-6677-8899-aabbccddeeff", MessageIds.inbound(frameUuid))
        assertEquals("00112233445566778899aabbccddeeff", MessageIds.outbound(frameUuid))
        assertArrayEquals(frameUuid, MessageIds.toFrameUuid(MessageIds.inbound(frameUuid)))
        assertArrayEquals(frameUuid, MessageIds.toFrameUuid(MessageIds.outbound(frameUuid)))
        assertArrayEquals(frameUuid, MessageIds.toBytes(UUID.fromString(MessageIds.inbound(frameUuid))))
    }

    @Test
    fun otherIds_areNotFrameUuids() {
        assertNull(MessageIds.toFrameUuid("not-a-uuid"))
        assertNull(MessageIds.toFrameUuid("zz112233445566778899aabbccddeeff"))
        assertNull(MessageIds.toFrameUuid(""))
    }
}
