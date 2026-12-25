package com.voicedrop.storage

import android.content.Context
import android.database.sqlite.SQLiteDatabase
import androidx.room.Room
import androidx.test.core.app.ApplicationProvider
import com.voicedrop.util.MessageIds
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.io.File

/**
 * Upgrades a populated version 7 file, built from the exported schema that shipped
 * in 1.4.2.10. Opening it through Room also checks the result against version 8.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [33])
class Migration7To8Test {

    private val context = ApplicationProvider.getApplicationContext<Context>()
    private val databaseName = "migration-7-8.db"
    private var db: AppDatabase? = null

    private val healthy = "1".repeat(64)
    private val initiator = "2".repeat(64)
    private val responder = "3".repeat(64)
    private val responderWithoutRow = "4".repeat(64)

    @Before
    fun setUp() {
        context.deleteDatabase(databaseName)
    }

    @After
    fun tearDown() {
        db?.close()
        context.deleteDatabase(databaseName)
    }

    @Test
    fun receivedMessages_areInTheLedger_includingDeletedOnes() = runBlocking {
        createVersion7 {
            contact(healthy)
            message(inboundId(1), healthy, INBOUND, state = 2, createdAt = 10, deliveredAt = 20, receiptResends = 3)
            message(inboundId(2), healthy, INBOUND, state = 4, createdAt = 30, deliveredAt = 0)
            message(outboundId(3), healthy, OUTBOUND, state = 1, createdAt = 40)
        }
        val version8 = openVersion8()
        val ledger = version8.receivedFrameDao()

        val first = ledger.find(healthy, uuid(1))!!
        assertEquals(20L, first.received_at)
        assertEquals("the resend budget carries over", 3, first.receipt_resends)
        assertEquals("falls back to createdAt", 30L, ledger.find(healthy, uuid(2))!!.received_at)
        assertNull("sent messages are not received frames", ledger.find(healthy, uuid(3)))
        assertNull(
            "decision 4: a soft-deleted row disappears once its frame is in the ledger",
            version8.messageDao().getByUuid(inboundId(2))
        )
    }

    @Test
    fun softDeletedOutboundRows_alsoDisappear() = runBlocking {
        createVersion7 {
            contact(healthy)
            // Outbound rows have no ledger entry (fillReceivedFrames only reads INBOUND),
            // so this one must be swept purely on state, independent of that step.
            message(outboundId(1), healthy, OUTBOUND, state = 4, createdAt = 10)
            message(outboundId(2), healthy, OUTBOUND, state = 1, createdAt = 10)
        }
        val messages = openVersion8().messageDao()

        assertNull(messages.getByUuid(outboundId(1)))
        assertNotNull(messages.getByUuid(outboundId(2)))
    }

    @Test
    fun pendingRows_keepTheirFrame_andAreDueAtOnce() {
        createVersion7 {
            contact(healthy)
            contact(initiator, resetEpoch = 2, expectingAck = 1)
            outboxRow(uuid(1), healthy, DATA, attempts = 7)
            outboxRow(uuid(2), initiator, DATA)
            outboxRow(uuid(3), healthy, RECEIPT, attempts = 7)
        }
        val rows = rowsByUuid()

        val untouchedSession = rows.getValue(outboundId(1))
        assertArrayEquals(byteArrayOf(1, 2, 3), untouchedSession.wrapped_frame)
        assertEquals("tries of version 7 do not make it wait longer", 0, untouchedSession.attempts)
        assertEquals("receipts still have a limit of tries", 7, rows.getValue(outboundId(3)).attempts)
        assertEquals(0L, untouchedSession.next_attempt_at)
        assertEquals("never reset, so sealed for epoch 0", 0, untouchedSession.session_epoch)
        assertEquals(
            "the contact was reset; which session sealed this row is unknown",
            PendingOutboundFrameEntity.SESSION_UNKNOWN, rows.getValue(outboundId(2)).session_epoch
        )
    }

    @Test
    fun resetRoles_comeFromThePrekeyState() = runBlocking {
        createVersion7 {
            contact(healthy)
            contact(initiator, resetEpoch = 2, expectingAck = 1)
            prekey(initiator, epoch = 1, status = "active")
            prekey(initiator, epoch = 2, status = "pending")
            outboxRow(uuid(1), initiator, RESET)

            contact(responder, resetEpoch = 5, expectingAck = 1)
            prekey(responder, epoch = 4, status = "previous")
            prekey(responder, epoch = 5, status = "active")
            outboxRow(uuid(2), responder, RESET)

            contact(responderWithoutRow, resetEpoch = 5, expectingAck = 1)
            prekey(responderWithoutRow, epoch = 5, status = "active")
        }
        val rows = rowsByUuid()

        assertEquals(PendingOutboundFrameEntity.RESET_ROLE_INITIATION, rows.getValue(outboundId(1)).reset_role)
        assertEquals(PendingOutboundFrameEntity.RESET_ROLE_REPLY, rows.getValue(outboundId(2)).reset_role)
        val contacts = db!!.contactDao()
        assertEquals("still waiting for a reply", 1, contacts.getById(initiator)!!.expecting_ack)
        assertEquals("a responder may send", 0, contacts.getById(responder)!!.expecting_ack)
        assertEquals("also when its reply is gone", 0, contacts.getById(responderWithoutRow)!!.expecting_ack)
        assertEquals(0, contacts.getById(healthy)!!.expecting_ack)
    }

    @Test
    fun playedMessages_areSettledAsDelivered_andNotResent() = runBlocking {
        createVersion7 {
            contact(healthy)
            message(outboundId(1), healthy, OUTBOUND, state = 3, createdAt = 10, deliveredAt = 15, deliveryState = 0)
            outboxRow(uuid(1), healthy, DATA)
            message(outboundId(2), healthy, OUTBOUND, state = 1, createdAt = 10)
            outboxRow(uuid(2), healthy, DATA)
        }
        assertEquals(setOf(outboundId(2)), rowsByUuid().keys)
        val messages = db!!.messageDao()
        assertEquals(MessageEntity.DELIVERY_DELIVERED, messages.getByUuid(outboundId(1))!!.delivery_state)
        assertEquals(MessageEntity.DELIVERY_PENDING, messages.getByUuid(outboundId(2))!!.delivery_state)
    }

    @Test
    fun undeliverablePlaceholders_getAnOutboundId() = runBlocking {
        createVersion7 {
            contact(healthy)
            message(inboundId(1), healthy, OUTBOUND, state = 5, createdAt = 10)
        }
        val messages = openVersion8().messageDao()
        assertNotNull(messages.getByUuid(outboundId(1)))
        assertNull(messages.getByUuid(inboundId(1)))
    }

    @Test
    fun deletingAContact_removesItsLedger() = runBlocking {
        createVersion7 {
            contact(healthy)
            message(inboundId(1), healthy, INBOUND, state = 2, createdAt = 10)
        }
        val database = openVersion8()
        assertNotNull(database.receivedFrameDao().find(healthy, uuid(1)))
        database.contactDao().delete(database.contactDao().getById(healthy)!!)
        assertNull(database.receivedFrameDao().find(healthy, uuid(1)))
    }

    private fun rowsByUuid(): Map<String, PendingOutboundFrameEntity> = runBlocking {
        openVersion8().pendingOutboundFrameDao().getAll().associateBy { MessageIds.outbound(it.uuid) }
    }

    private fun openVersion8(): AppDatabase =
        db ?: Room.databaseBuilder(context, AppDatabase::class.java, databaseName)
            .addMigrations(Migration_7_8)
            .allowMainThreadQueries()
            .build()
            .also { db = it }

    private fun createVersion7(fill: Version7.() -> Unit) {
        val schemaFile = File("schemas/com.voicedrop.storage.AppDatabase/7.json")
        assertTrue("run from the app module: ${schemaFile.absolutePath}", schemaFile.exists())
        val schema = Json.parseToJsonElement(schemaFile.readText()).jsonObject.getValue("database").jsonObject
        val file = context.getDatabasePath(databaseName).apply { parentFile!!.mkdirs() }
        SQLiteDatabase.openOrCreateDatabase(file, null).use { raw ->
            for (entity in schema.getValue("entities").jsonArray.map { it.jsonObject }) {
                val table = entity.getValue("tableName").jsonPrimitive.content
                fun run(sql: String) = raw.execSQL(sql.replace("\${TABLE_NAME}", table))
                run(entity.getValue("createSql").jsonPrimitive.content)
                entity["indices"]?.jsonArray?.forEach { run(it.jsonObject.getValue("createSql").jsonPrimitive.content) }
            }
            schema.getValue("setupQueries").jsonArray.forEach { raw.execSQL(it.jsonPrimitive.content) }
            Version7(raw).fill()
            raw.version = 7
        }
    }

    private class Version7(private val raw: SQLiteDatabase) {
        fun contact(id: String, resetEpoch: Int = 0, expectingAck: Int = 0) = raw.execSQL(
            "INSERT INTO contacts (id, name, publicKeyBase64, addedAt, autoDeleteAfterMs, pending_repair, " +
                "rk_wrapped, rk_hmac, ns, nr, pn, reset_epoch, expecting_ack, auto_reset_window_start, " +
                "auto_reset_count_24h, last_auto_reset_at, inbound_reset_window_start, inbound_reset_count_24h, " +
                "budget_exhausted_until, consecutive_aead_failures, consecutive_aead_failures_window_start, " +
                "soft_prompt_dismissed_until) " +
                "VALUES (?, 'Peer', 'AA==', 0, 0, 0, x'01', x'02', 0, 0, 0, ?, ?, 0, 0, 0, 0, 0, 0, 0, 0, 0)",
            arrayOf<Any>(id, resetEpoch, expectingAck)
        )

        fun message(
            id: String, contactId: String, direction: Int, state: Int, createdAt: Long,
            deliveredAt: Long = 0, deliveryState: Int = 0, receiptResends: Int = 0
        ) = raw.execSQL(
            "INSERT INTO messages (uuid, contactId, direction, state, transport, durationMs, deleteAfterMs, " +
                "scheduledDeleteAt, createdAt, sentAt, deliveredAt, delivery_state, receipt_resends) " +
                "VALUES (?, ?, ?, ?, 0, 1000, 0, 0, ?, 0, ?, ?, ?)",
            arrayOf<Any>(id, contactId, direction, state, createdAt, deliveredAt, deliveryState, receiptResends)
        )

        fun outboxRow(uuid: ByteArray, contactId: String, frameKind: Int, attempts: Int = 0) = raw.execSQL(
            "INSERT INTO pending_outbound_frames (uuid, contact_id, frame_kind, wrapped_frame, frame_hmac, " +
                "created_at, attempts) VALUES (?, ?, ?, x'010203', x'04', 100, ?)",
            arrayOf<Any>(uuid, contactId, frameKind, attempts)
        )

        fun prekey(contactId: String, epoch: Int, status: String) = raw.execSQL(
            "INSERT INTO prekey_epochs (contact_id, epoch, status, my_priv_wrapped, my_priv_hmac, my_pub) " +
                "VALUES (?, ?, ?, x'01', x'02', x'03')",
            arrayOf<Any>(contactId, epoch, status)
        )
    }

    private companion object {
        const val INBOUND = MessageEntity.DIRECTION_INBOUND
        const val OUTBOUND = MessageEntity.DIRECTION_OUTBOUND
        const val DATA = PendingOutboundFrameEntity.FRAME_KIND_DATA
        const val RESET = PendingOutboundFrameEntity.FRAME_KIND_RESET
        const val RECEIPT = PendingOutboundFrameEntity.FRAME_KIND_RECEIPT

        fun uuid(seed: Int) = ByteArray(16) { (seed * 16 + it).toByte() }
        fun inboundId(seed: Int) = MessageIds.inbound(uuid(seed))
        fun outboundId(seed: Int) = MessageIds.outbound(uuid(seed))
    }
}
