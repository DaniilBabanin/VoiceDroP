package com.voicedrop.audio

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class OpusStreamBufferTest {

    private val samplesPerPacket = 320 // 20 ms at 16 kHz, same as AudioRecorder

    @Test
    fun isFull_atExactlyTwentyMinutes() {
        val stream = OpusStreamBuffer()
        val packetsInTwentyMinutes = 20 * 60 * 50
        repeat(packetsInTwentyMinutes - 1) { stream.append(ByteArray(60), samplesPerPacket) }
        assertFalse(stream.isFull)
        stream.append(ByteArray(60), samplesPerPacket)
        assertTrue(stream.isFull)
    }

    @Test
    fun isFull_beforeTheByteLimitCanBeExceeded() {
        val stream = OpusStreamBuffer(maxBytes = 10_000)
        stream.append(ByteArray(4000), samplesPerPacket)
        assertFalse("4,004 used, the largest packet still fits", stream.isFull)
        stream.append(ByteArray(4000), samplesPerPacket)
        assertTrue("8,008 used, the largest packet might not fit", stream.isFull)
        assertTrue(stream.toByteArray().size <= 10_000)
    }

    @Test
    fun toByteArray_prefixesEachPacketWithItsLittleEndianLength() {
        val stream = OpusStreamBuffer()
        stream.append(byteArrayOf(7, 8), samplesPerPacket)
        stream.append(byteArrayOf(9), samplesPerPacket)
        assertArrayEquals(byteArrayOf(2, 0, 0, 0, 7, 8, 1, 0, 0, 0, 9), stream.toByteArray())
        assertEquals(11, stream.toByteArray().size)
    }
}
