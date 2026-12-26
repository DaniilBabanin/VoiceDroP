package com.voicedrop.storage

import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.withContext
import java.io.File
import java.util.concurrent.ConcurrentHashMap

/**
 * Erases recordings that no message uses any more. One file can belong to messages of
 * several contacts.
 *
 * A send saves those messages one after the other. If the user deletes the first before
 * the second is saved, no message uses the file, but it is still needed. So a send holds
 * the file with [holdWhile] until all its messages are saved.
 */
object SharedAudio {
    private val held: MutableSet<File> = ConcurrentHashMap.newKeySet()

    /** Runs [saveMessages], which saves the messages for [file]. If none is left by then, erases it. */
    suspend fun <T> holdWhile(messageDao: MessageDao, file: File, saveMessages: suspend () -> T): T {
        held += file
        try {
            return saveMessages()
        } finally {
            held -= file
            withContext(NonCancellable) { eraseIfUnused(messageDao, file) }
        }
    }

    /**
     * Call this after the transaction that deleted a message of [file]. The order matters:
     * a file that is no longer held gets no new messages, so only then is the count final.
     * For a held file, the end of [holdWhile] does the same check.
     */
    suspend fun eraseIfUnused(messageDao: MessageDao, file: File) {
        if (file in held) return
        if (messageDao.countByEncryptedFilePath(file.path) == 0) MessageRepository.secureDelete(file)
    }
}
