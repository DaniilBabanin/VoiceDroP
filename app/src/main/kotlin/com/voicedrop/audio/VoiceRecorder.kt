package com.voicedrop.audio

/** The microphone side of a recording. One recording at a time. */
interface VoiceRecorder {

    /** Opens the microphone. When this throws, nothing is left open. */
    suspend fun start()

    /** Records until [stopRecording] is called or the length limit is reached, then closes the microphone. */
    suspend fun recordLoop(): RecordResult

    fun stopRecording()

    /**
     * The length-prefixed Opus stream for the wire and disk, plus a fixed-size
     * peak array for the waveform bar (§D / Phase B).
     */
    class RecordResult(val opus: ByteArray, val peaks: ByteArray, val limitReached: Boolean)
}
