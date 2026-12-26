package com.voicedrop.network

import com.voicedrop.crypto.ContactMutexRegistry
import com.voicedrop.storage.ContactEntity
import com.voicedrop.storage.MessageEntity
import com.voicedrop.storage.PendingOutboundFrameEntity.Companion.FRAME_KIND_DATA
import com.voicedrop.storage.PendingOutboundFrameEntity.Companion.FRAME_KIND_RECEIPT
import com.voicedrop.testing.TestClock
import com.voicedrop.testing.TestPhone
import com.voicedrop.testing.TestPhone.Companion.sync
import com.voicedrop.testing.TestPhone.Companion.voice
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.io.File

/** Deleting a message on both phones, whoever sent it. */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [33])
class MessageDeletionTwoPhonesTest {
    private val clock = TestClock()
    private val phones = mutableListOf<TestPhone>()

    private suspend fun pair(): Pair<TestPhone, TestPhone> =
        TestPhone.pair(clock).also { phones += it.toList() }

    private suspend fun TestPhone.delete(message: MessageEntity) =
        MessageDeletion.deleteOnBothPhones(db, message.uuid, clock.now)

    private fun TestPhone.audioFiles(): List<String> = messagesDir.list()!!.toList()

    @After
    fun tearDown() {
        phones.forEach { it.close() }
        ContactMutexRegistry.clear()
    }

    /** [deleter] picks who deletes: the phone that sent the message or the one that received it. */
    private fun deletedOnBoth(deleter: (sender: TestPhone, receiver: TestPhone) -> TestPhone) = runBlocking {
        val (alice, bob) = pair()
        sync(alice, bob) // so that both can send
        alice.send(voice("warm-up")); sync(alice, bob)
        for ((sender, receiver) in listOf(alice to bob, bob to alice)) {
            sender.send(voice("secret"))
            sync(sender, receiver)
            val phone = deleter(sender, receiver)
            val isSender = phone === sender
            val message = phone.messages().single {
                (it.direction == MessageEntity.DIRECTION_OUTBOUND) == isSender && File(it.encryptedFilePath!!).readText() == "secret"
            }

            assertTrue(phone.delete(message))
            sync(sender, receiver)

            for (each in listOf(sender, receiver)) {
                assertEquals("only the other message is left", 1, each.messages().size)
                assertEquals("its audio too", 1, each.audioFiles().size)
                assertEquals("nothing left to send", 0, each.outboxRows().size)
            }
        }
    }

    @Test
    fun `the sender deletes a delivered message on both phones`() = deletedOnBoth { sender, _ -> sender }

    @Test
    fun `the receiver deletes a message on both phones`() = deletedOnBoth { _, receiver -> receiver }

    @Test
    fun `a message deleted before it was sent never arrives`() = runBlocking {
        val (alice, bob) = pair()
        alice.send(voice("second thoughts"))

        alice.delete(alice.messages().single())
        sync(alice, bob)

        assertEquals(0, bob.messages().size)
        assertEquals(emptyList<String>(), bob.notifiedMessageIds)
        assertEquals(emptyList<String>(), alice.audioFiles() + bob.audioFiles())
    }

    @Test
    fun `a request that overtakes the message keeps it from being shown`() = runBlocking {
        val (alice, bob) = pair()
        val slowMessage = alice.send(voice("slow"))
        alice.delete(alice.messages().single())
        alice.flush { bob.receive(it); true }

        assertEquals(FrameOutcome.DONE, bob.receive(slowMessage))

        assertEquals(0, bob.messages().size)
        assertEquals(emptyList<String>(), bob.audioFiles())
        assertEquals("not taken for tampering", 0, bob.contact().consecutive_aead_failures)
        sync(alice, bob)
        alice.send(voice("next"))
        sync(alice, bob)
        assertEquals("the conversation goes on", listOf("next"), bob.inboundTexts())
    }

    @Test
    fun `a deletion by the receiver also stops repeats of the message`() = runBlocking {
        val (alice, bob) = pair()
        alice.send(voice())
        alice.flush { bob.receive(it); true }
        bob.takeOutbox(FRAME_KIND_RECEIPT) // lost, so Alice would send the message again
        assertEquals(1, alice.outboxRows(FRAME_KIND_DATA).size)

        bob.delete(bob.messages().single())
        bob.flush { alice.receive(it); true }

        assertEquals(0, alice.messages().size)
        assertEquals(0, alice.outboxRows(FRAME_KIND_DATA).size)
    }

    @Test
    fun `both delete at the same time`() = runBlocking {
        val (alice, bob) = pair()
        alice.send(voice()); sync(alice, bob)

        alice.delete(alice.messages().single())
        bob.delete(bob.messages().single())
        sync(alice, bob)

        for (phone in listOf(alice, bob)) {
            assertEquals(0, phone.messages().size)
            assertEquals(0, phone.outboxRows().size)
        }
    }

    @Test
    fun `a deletion during a reset is carried out afterwards`() = runBlocking {
        val (alice, bob) = pair()
        alice.send(voice()); sync(alice, bob)
        bob.resetReceive.manualResetInitiate(bob.peerId)

        assertTrue(bob.delete(bob.messages().single()))
        sync(bob, alice)

        assertEquals(0, alice.messages().size + bob.messages().size)
    }

    @Test
    fun `audio that was also sent to someone else stays until that message is deleted too`() = runBlocking {
        val (alice, bob) = pair()
        alice.send(voice()); sync(alice, bob)
        val toBob = alice.messages().single()
        alice.db.contactDao().upsert(ContactEntity(id = "carol", name = "Carol", publicKeyBase64 = "", addedAt = 0L))
        val toCarol = toBob.copy(uuid = "ab".repeat(16), contactId = "carol")
        alice.db.messageDao().insert(toCarol)

        bob.delete(bob.messages().single())
        sync(alice, bob)

        assertEquals("Bob's copy is gone", 0, alice.messages().size)
        assertEquals("audio", File(toCarol.encryptedFilePath!!).readText())
        assertTrue(alice.delete(toCarol))
        assertFalse(File(toCarol.encryptedFilePath).exists())
    }

    @Test
    fun `a contact cannot delete a message of another conversation`() = runBlocking {
        val (alice, bob) = pair()
        alice.send(voice()); sync(alice, bob)
        alice.db.contactDao().upsert(ContactEntity(id = "carol", name = "Carol", publicKeyBase64 = "", addedAt = 0L))
        val withCarol = alice.messages().single().copy(uuid = "ab".repeat(16), contactId = "carol")
        alice.db.messageDao().insert(withCarol)

        bob.db.messageDao().insert(withCarol.copy(contactId = bob.peerId)) // Bob has learned the id
        bob.delete(withCarol)
        sync(alice, bob)

        assertTrue(alice.db.messageDao().existsBlocking(withCarol.uuid))
    }

    @Test
    fun `a message that was never sent is deleted without a request`() = runBlocking {
        val (alice, bob) = pair()
        alice.send(voice()); sync(alice, bob)
        val failed = alice.messages().single().copy(uuid = "cd".repeat(16), state = MessageEntity.STATE_UNDELIVERABLE)
        alice.db.messageDao().insert(failed)

        assertTrue(alice.delete(failed))

        assertEquals(0, alice.outboxRows().size)
        assertEquals(1, alice.messages().size)
    }

    @Test
    fun `a second tap does nothing`() = runBlocking {
        val (alice, bob) = pair()
        alice.send(voice()); sync(alice, bob)
        val message = alice.messages().single()

        assertTrue(alice.delete(message))
        assertFalse(alice.delete(message))

        assertEquals("one request", 1, alice.outboxRows(FRAME_KIND_DATA).size)
    }
}
