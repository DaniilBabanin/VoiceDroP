package com.voicedrop.service

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import androidx.work.testing.TestListenableWorkerBuilder
import com.voicedrop.storage.AppDatabase
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.io.File

/**
 * `MessageRepository.deleteMessageWithBlobCleanup` deletes the row, then wipes the
 * file in a second step outside the DB transaction — a crash between the two leaves
 * a file on disk with zero rows referencing it. This proves `AutoDeleteWorker`'s
 * orphan-blob sweep actually catches that: zero references plus old enough
 * (`SWEEP_GRACE_MS`) is exactly the state such a crash leaves behind.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [33])
class AutoDeleteWorkerOrphanSweepTest {

    private lateinit var context: Context
    private lateinit var messagesDir: File

    @Before
    fun setUp() {
        context = ApplicationProvider.getApplicationContext()
        messagesDir = File(context.filesDir, "messages").apply { mkdirs() }
    }

    /** AutoDeleteWorker opens the on-disk `AppDatabase.getInstance` singleton, which persists across tests. */
    @After
    fun tearDown() {
        runBlocking(Dispatchers.IO) { AppDatabase.getInstance(context).clearAllTables() }
        messagesDir.deleteRecursively()
    }

    @Test
    fun anOrphanLeftByACrashBetweenRowDeleteAndFileWipeIsSwept() = runBlocking {
        val file = File(messagesDir, "orphan.opus").apply { writeText("opus") }
        // No message row references it (simulating: the row's half of the delete
        // already committed, the file-wipe half never ran) and it is older than
        // the sweep's grace window, so it reads as a genuine orphan, not a send
        // still in flight.
        file.setLastModified(System.currentTimeMillis() - 2 * 60 * 60 * 1000)

        TestListenableWorkerBuilder<AutoDeleteWorker>(context).build().doWork()

        assertFalse("orphan left by the crash must be swept", file.exists())
    }

    @Test
    fun aFileWithZeroReferencesButWrittenJustNowIsNotSweptYet() = runBlocking {
        val file = File(messagesDir, "fresh.opus").apply { writeText("opus") }
        // lastModified defaults to now — inside the grace window, so this run
        // must leave it alone (it could still be a send in flight).

        TestListenableWorkerBuilder<AutoDeleteWorker>(context).build().doWork()

        assertTrue("still inside the grace window", file.exists())
    }
}
