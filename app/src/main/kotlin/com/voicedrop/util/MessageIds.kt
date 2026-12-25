package com.voicedrop.util

import java.nio.ByteBuffer
import java.util.UUID

/**
 * Maps a 16-byte frame UUID to the id of its `messages` row, and back.
 *
 * The two directions store different forms: received messages use the dashed UUID,
 * sent messages the plain hex. Every lookup by frame UUID must go through here,
 * because a query with the wrong form finds nothing and looks like "no such message".
 */
internal object MessageIds {

    fun inbound(frameUuid: ByteArray): String = toUuid(frameUuid).toString()

    fun outbound(frameUuid: ByteArray): String {
        require(frameUuid.size == UUID_BYTES) { "frame uuid must be $UUID_BYTES bytes" }
        return bytesToHex(frameUuid)
    }

    /** Accepts both forms. Null when [messageId] is neither. */
    fun toFrameUuid(messageId: String): ByteArray? {
        val hex = messageId.replace("-", "")
        if (hex.length != UUID_BYTES * 2 || hex.any { Character.digit(it, 16) < 0 }) return null
        return ByteArray(UUID_BYTES) { hex.substring(it * 2, it * 2 + 2).toInt(16).toByte() }
    }

    fun toBytes(uuid: UUID): ByteArray =
        ByteBuffer.allocate(UUID_BYTES)
            .putLong(uuid.mostSignificantBits)
            .putLong(uuid.leastSignificantBits)
            .array()

    private fun toUuid(bytes: ByteArray): UUID {
        require(bytes.size == UUID_BYTES) { "frame uuid must be $UUID_BYTES bytes" }
        val buffer = ByteBuffer.wrap(bytes)
        return UUID(buffer.long, buffer.long)
    }

    private const val UUID_BYTES = 16
}
