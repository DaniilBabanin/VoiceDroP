package com.voicedrop.audio

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.isActive
import kotlinx.coroutines.withContext
import java.io.ByteArrayInputStream
import java.io.File
import java.nio.ByteBuffer
import java.nio.ByteOrder

/**
 * Pure-decode peak extraction for backfilling `MessageEntity.waveformPeaks`
 * on rows predating v1.4.0.3.
 *
 * Distinct from [AudioPlayer.play]: opens no AudioTrack, emits no progress,
 * and never advances message state. The only persistence is via the
 * `waveformPeaks IS NULL`-guarded DAO update at the caller. A row that has
 * never been played stays "unplayed" after extraction.
 */
class PeakExtractor {

    private val sampleRate = 16000

    /**
     * Decode the length-prefixed opus stream at [opusPath] and return a
     * downsampled peak array (same encoding as [PeakAccumulator.build]).
     * Returns null on missing file or malformed framing — callers should
     * leave the row unchanged in that case rather than writing zeros.
     */
    suspend fun extract(opusPath: String): ByteArray? = withContext(Dispatchers.IO) {
        val file = File(opusPath)
        if (!file.exists()) return@withContext null
        val decoder = OpusDecoder()
        decoder.init(sampleRate, 1)
        try {
            peaksOf(file.readBytes(), { isActive }, decoder::decodeOrNull)
        } finally {
            decoder.release()
        }
    }

    /** [decode] returns null for a damaged packet. The waveform ends there, like playback does. */
    internal fun peaksOf(
        opusBytes: ByteArray,
        isActive: () -> Boolean,
        decode: (ByteArray) -> ShortArray?
    ): ByteArray? {
        val accumulator = PeakAccumulator()
        val input = ByteArrayInputStream(opusBytes)
        val lenBuf = ByteArray(4)
        while (input.available() > 0) {
            // A partial read must not produce peaks: we'd persist a truncated
            // waveform under the IS-NULL guard, locking it in.
            if (!isActive()) return null
            if (input.read(lenBuf) != 4) return null
            val packetSize = ByteBuffer.wrap(lenBuf).order(ByteOrder.LITTLE_ENDIAN).int
            if (packetSize <= 0 || packetSize > 65536) return null

            val packetBuf = ByteArray(packetSize)
            if (input.read(packetBuf) != packetSize) return null

            val pcm = decode(packetBuf) ?: break
            accumulator.feed(pcm, pcm.size)
        }
        return accumulator.build()
    }
}
