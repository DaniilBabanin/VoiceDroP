package com.voicedrop.network

/** What became of a frame that was given to the transport. */
enum class Handover {
    /** Written to a connection with the peer. That does not prove that it arrived. */
    DIRECT,

    /** Stored by the relay, which keeps it for the peer. */
    RELAY,

    /** There is no way to the peer right now. */
    NONE,

    /** The relay will never accept a frame of this size. */
    TOO_LARGE
}
