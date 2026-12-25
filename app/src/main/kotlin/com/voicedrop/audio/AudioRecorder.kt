package com.voicedrop.audio

import android.media.AudioFormat
import android.media.AudioRecord
import android.media.MediaRecorder
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.isActive
import kotlinx.coroutines.withContext

class AudioRecorder : VoiceRecorder {

    private val sampleRate = OpusStreamBuffer.SAMPLE_RATE
    private val frameSize = sampleRate / 50
    private val frameSizeBytes = frameSize * 2

    @Volatile
    private var recording = false
    private var audioRecord: AudioRecord? = null

    override suspend fun start(): Unit = withContext(Dispatchers.IO) {
        val minBufSize = AudioRecord.getMinBufferSize(
            sampleRate,
            AudioFormat.CHANNEL_IN_MONO,
            AudioFormat.ENCODING_PCM_16BIT
        )
        if (minBufSize == AudioRecord.ERROR_BAD_VALUE) {
            throw IllegalStateException("AudioRecord parameters not supported")
        }
        val bufSize = maxOf(minBufSize, frameSizeBytes * 2)

        val newRecord = AudioRecord(
            MediaRecorder.AudioSource.MIC,
            sampleRate,
            AudioFormat.CHANNEL_IN_MONO,
            AudioFormat.ENCODING_PCM_16BIT,
            bufSize
        )
        try {
            check(newRecord.state == AudioRecord.STATE_INITIALIZED) {
                "AudioRecord failed to initialize"
            }
            newRecord.startRecording()
        } catch (e: Exception) {
            newRecord.release()
            throw e
        }
        audioRecord = newRecord
        recording = true
    }

    override fun stopRecording() {
        recording = false
    }

    override suspend fun recordLoop(): VoiceRecorder.RecordResult = withContext(Dispatchers.IO) {
        val ar = checkNotNull(audioRecord) { "recordLoop without start" }
        var encoder: OpusEncoder? = null
        try {
            encoder = OpusEncoder()
            encoder.init(sampleRate, 1, 24000)
            val stream = OpusStreamBuffer()
            val buffer = ShortArray(frameSize)
            val peakAccumulator = PeakAccumulator()

            while (recording && isActive && !stream.isFull) {
                val read = ar.read(buffer, 0, frameSize)
                if (read > 0) {
                    peakAccumulator.feed(buffer, read)
                    val pcmBytes = shortsToBytes(buffer, read)
                    stream.append(encoder.encode(pcmBytes), read)
                }
            }
            VoiceRecorder.RecordResult(stream.toByteArray(), peakAccumulator.build(), stream.isFull)
        } finally {
            // Teardown must run even when encoder setup or encoding throws — otherwise the mic
            // stream stays open (blocking other apps) and the native encoder leaks.
            runCatching { ar.stop() }
            runCatching { ar.release() }
            runCatching { encoder?.release() }
            audioRecord = null
        }
    }
}
