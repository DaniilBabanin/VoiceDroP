package com.voicedrop.audio

import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder

/**
 * Collects a recording as length-prefixed Opus packets and knows when it is full.
 * Bytes are limited as well as time, because the encoder picks its own bitrate and
 * a frame that is too large for the relay could never be delivered.
 */
class OpusStreamBuffer(
    private val maxSamples: Long = MAX_SAMPLES,
    private val maxBytes: Int = MAX_BYTES
) {
    private val output = ByteArrayOutputStream()
    private var sampleCount = 0L

    /** True when another packet might not fit. */
    val isFull: Boolean
        get() = sampleCount >= maxSamples || output.size() + LENGTH_PREFIX_BYTES + MAX_PACKET_BYTES > maxBytes

    fun append(packet: ByteArray, samplesInPacket: Int) {
        output.write(
            ByteBuffer.allocate(LENGTH_PREFIX_BYTES).order(ByteOrder.LITTLE_ENDIAN).putInt(packet.size).array()
        )
        output.write(packet)
        sampleCount += samplesInPacket
    }

    fun toByteArray(): ByteArray = output.toByteArray()

    companion object {
        const val SAMPLE_RATE = 16_000

        /** 20 minutes, decided by the project owner on 2026-12-25. */
        const val MAX_SAMPLES = 20L * 60 * SAMPLE_RATE

        /**
         * Leaves room for the payload and frame headers below
         * [com.voicedrop.crypto.RatchetEncryptAndSend.MAX_FRAME_BYTES].
         */
        const val MAX_BYTES = 5 * 1024 * 1024

        /** Size of the encoder's output buffer. */
        const val MAX_PACKET_BYTES = 4000

        private const val LENGTH_PREFIX_BYTES = 4
    }
}
