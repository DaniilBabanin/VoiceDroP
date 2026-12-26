package com.voicedrop.audio

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class PeakExtractorTest {
    /** Two packets of one byte each, with their little-endian length prefix. */
    private val twoPackets = byteArrayOf(1, 0, 0, 0, 7, 1, 0, 0, 0, 8)
    private val loud = shortArrayOf(Short.MIN_VALUE)

    private fun peaks(bytes: ByteArray, isActive: () -> Boolean = { true }, decode: (ByteArray) -> ShortArray?) =
        PeakExtractor().peaksOf(bytes, isActive, decode)

    @Test
    fun `a damaged packet ends the waveform and is not an error`() {
        val result = peaks(twoPackets) { packet -> if (packet[0].toInt() == 7) loud else null }!!
        assertEquals(255, result[0].toInt() and 0xff)
        assertEquals(0, result[1].toInt())
    }

    @Test
    fun `an interrupted or truncated read gives no waveform`() {
        assertNull(peaks(twoPackets, isActive = { false }) { loud })
        assertNull(peaks(twoPackets.copyOf(7)) { loud })
    }
}
