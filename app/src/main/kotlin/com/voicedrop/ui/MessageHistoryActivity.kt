package com.voicedrop.ui

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Bundle
import android.view.Menu
import android.view.MenuItem
import android.view.View
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import androidx.appcompat.widget.PopupMenu
import android.widget.Toast
import androidx.core.content.ContextCompat
import androidx.recyclerview.widget.LinearLayoutManager
import androidx.recyclerview.widget.RecyclerView
import com.google.android.material.floatingactionbutton.FloatingActionButton
import com.google.android.material.snackbar.Snackbar
import com.google.crypto.tink.subtle.X25519
import com.voicedrop.R
import com.voicedrop.audio.PeakExtractor
import com.voicedrop.audio.VoiceMessageShare
import com.voicedrop.crypto.AeadFailureSoftPrompt
import com.voicedrop.crypto.Bootstrap
import com.voicedrop.crypto.KeyManager
import com.voicedrop.crypto.ResetReceive
import com.voicedrop.network.MessageDeletion
import com.voicedrop.notification.NotificationHelper
import com.voicedrop.service.PermissionActivity
import com.voicedrop.service.ServiceState
import com.voicedrop.service.VoiceDropService
import com.voicedrop.storage.AppDatabase
import com.voicedrop.storage.MessageEntity
import com.voicedrop.storage.MessageRepository
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.util.concurrent.ConcurrentHashMap

class MessageHistoryActivity : AppCompatActivity() {

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main)
    private lateinit var adapter: MessageAdapter
    private lateinit var repository: MessageRepository
    private lateinit var contactId: String

    // §3.1 — cache the local identity public key after the first KeyManager read.
    // Read by both the subtitle render and the in-chat Verify panel; cached because
    // KeyManager.getPublicKeyBytes hits SharedPreferences. Only mutated from `scope`,
    // which is Main-confined, so no synchronisation required.
    private var cachedMyIdPub: ByteArray? = null

    private lateinit var resetRecoveryBanner: ResetRecoveryBanner

    // Guards showResetSessionConfirm against stacking a second dialog — see
    // maybeOpenResetConfirmFromIntent.
    private var resetSessionConfirmDialog: AlertDialog? = null

    // Visible-window waveform backfill for legacy rows (peaks null). A single
    // worker drains [peakRequests] serially so we never thrash CPU even when the
    // user scrolls fast through a long history. Inflight uuids dedupe enqueues
    // between the scroll listener and the post-submitList scan. Pure decode —
    // no playback side effects (see PeakExtractor docstring).
    private val peakExtractor = PeakExtractor()
    private val peakRequests = Channel<String>(Channel.UNLIMITED)
    private val peakInFlight: MutableSet<String> = ConcurrentHashMap.newKeySet()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // Message history: block recents thumbnails and screen capture.
        window.setFlags(
            android.view.WindowManager.LayoutParams.FLAG_SECURE,
            android.view.WindowManager.LayoutParams.FLAG_SECURE
        )
        setContentView(R.layout.activity_message_history)
        EdgeToEdgeSetup.apply(this)

        contactId = intent.getStringExtra(EXTRA_CONTACT_ID) ?: run { finish(); return }
        val contactName = intent.getStringExtra(EXTRA_CONTACT_NAME) ?: contactId

        val toolbar = findViewById<com.google.android.material.appbar.MaterialToolbar>(R.id.toolbar)
        setSupportActionBar(toolbar)
        supportActionBar?.title = contactName
        supportActionBar?.setDisplayHomeAsUpEnabled(true)
        toolbar.setNavigationOnClickListener { finish() }

        adapter = MessageAdapter(
            onMenuRequest = ::showMessageMenu,
            onRetryRequest = { message ->
                scope.launch {
                    val queued = withContext(Dispatchers.IO) {
                        ManualRetry.retry(AppDatabase.getInstance(this@MessageHistoryActivity), message.uuid)
                    }
                    if (queued) {
                        startForegroundService(VoiceDropService.flushOutboxIntent(this@MessageHistoryActivity))
                    }
                }
            },
        )

        val recyclerView = findViewById<RecyclerView>(R.id.recycler_messages)
        val layoutManager = LinearLayoutManager(this).apply { stackFromEnd = true }
        recyclerView.layoutManager = layoutManager
        recyclerView.adapter = adapter
        EdgeToEdgeSetup.applyBottomInset(recyclerView)

        recyclerView.addOnScrollListener(object : RecyclerView.OnScrollListener() {
            override fun onScrolled(rv: RecyclerView, dx: Int, dy: Int) {
                scanVisibleForPeakBackfill(layoutManager)
            }
        })

        val emptyState = findViewById<View>(R.id.empty_state_messages)

        val db = AppDatabase.getInstance(this)
        repository = MessageRepository(db.contactDao(), db.messageDao(), db.pendingActionDao())

        startPeakBackfillWorker()

        scope.launch {
            val (myIdPub, theirIdPub) = loadKeyPair() ?: return@launch
            supportActionBar?.subtitle =
                com.voicedrop.crypto.Sas.codeFor(myIdPub, theirIdPub).joinToString(" ")
        }

        scope.launch {
            repository.getMessages(contactId).collectLatest { messages ->
                if (messages.isEmpty()) {
                    emptyState.visibility = View.VISIBLE
                    recyclerView.visibility = View.GONE
                } else {
                    emptyState.visibility = View.GONE
                    recyclerView.visibility = View.VISIBLE
                    // After a deletion the user stays where they are.
                    val isShorter = messages.size < adapter.itemCount
                    adapter.submitList(messages) {
                        // Layout has settled — visible positions are now real.
                        scanVisibleForPeakBackfill(layoutManager)
                    }
                    if (!isShorter) recyclerView.scrollToPosition(messages.size - 1)
                }
            }
        }

        scope.launch {
            ServiceState.playingUuid.collectLatest { uuid ->
                adapter.setPlayingUuid(uuid)
            }
        }

        scope.launch {
            ServiceState.playingProgress.collectLatest { progress ->
                adapter.setPlayingProgress(progress)
            }
        }

        val fab = findViewById<FloatingActionButton>(R.id.fab_record_in_chat)
        EdgeToEdgeSetup.applyBottomInset(fab)
        val slideTrack = findViewById<View>(R.id.slide_to_cancel_track)
        val gestureDetector = RecordGestureDetector(
            view = fab,
            onStart = { startRecording() },
            onStop = {
                // Mirrors the legacy tap-stop path: in-chat FAB only stops if WE are
                // the active-recording target. The "recording for someone else" snackbar
                // remains in onRecordToggle; we still dispatch through it for that branch.
                onRecordToggle(fab)
            },
            onCancel = {
                startForegroundService(VoiceDropService.recordCancelIntent(this))
                slideTrack.visibility = View.GONE
            },
            isRecording = {
                val s = ServiceState.recordingState.value
                s.state == ServiceState.State.RECORDING && s.activeContactIds.contains(contactId)
            },
            onSlideProgress = { progress ->
                if (progress > 0f) {
                    slideTrack.visibility = View.VISIBLE
                    slideTrack.alpha = 0.3f + (0.7f * progress)
                    fab.translationX = -fab.width * progress * 0.6f
                } else {
                    slideTrack.visibility = View.GONE
                    fab.translationX = 0f
                }
            },
        )
        fab.setOnTouchListener(gestureDetector)
        scope.launch {
            ServiceState.recordingState.collectLatest { state ->
                updateFabState(fab, state)
            }
        }

        val recordingBannerRoot = findViewById<View>(R.id.banner_recording)
        RecordingBanner(recordingBannerRoot, repository, scope)
            .bind(ServiceState.recordingState)

        val playbackBannerRoot = findViewById<View>(R.id.banner_playback)
        PlaybackBanner(playbackBannerRoot, repository, scope).bind()

        resetRecoveryBanner = ResetRecoveryBanner(
            rootView = findViewById(R.id.banner_reset_recovery),
            repository = repository,
            outboxDao = db.pendingOutboundFrameDao(),
            contactId = contactId,
            scope = scope,
            onRepair = ::showRepairConfirm,
        )

        // Not when Android restores the screen: it may hand over the original intent again.
        if (savedInstanceState == null) maybeOpenResetConfirmFromIntent(intent)
    }

    override fun onStart() {
        super.onStart()
        resetRecoveryBanner.start()
    }

    override fun onStop() {
        resetRecoveryBanner.stop()
        super.onStop()
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        maybeOpenResetConfirmFromIntent(intent)
    }

    /**
     * The contact-list AEAD banner opens this screen with [EXTRA_OPEN_RESET_CONFIRM] to
     * pre-open "Reset secure session" (§5 "Controls"). Consumed here, from whichever
     * intent is current, so a later rotation or a plain return to this screen never
     * re-shows it. [FLAG_ACTIVITY_SINGLE_TOP] on the caller's side plus
     * [showResetSessionConfirm]'s own already-showing guard means repeated taps neither
     * stack a second screen nor a second dialog.
     */
    private fun maybeOpenResetConfirmFromIntent(intent: Intent) {
        if (intent.getBooleanExtra(EXTRA_OPEN_RESET_CONFIRM, false)) {
            intent.removeExtra(EXTRA_OPEN_RESET_CONFIRM)
            showResetSessionConfirm()
        }
    }

    /**
     * Single-consumer drain of [peakRequests] — extracts peaks for one row at
     * a time so a fast scroll through 200 legacy rows doesn't pin the CPU. Each
     * iteration suspends into IO inside [PeakExtractor.extract], so the Main
     * dispatcher we're hosted on isn't blocked. The DAO update is guarded by
     * `waveformPeaks IS NULL`, so a concurrent playback-driven backfill (Phase
     * F) and this worker can race harmlessly — first writer wins, second is a
     * no-op.
     */
    private fun startPeakBackfillWorker() {
        scope.launch {
            for (uuid in peakRequests) {
                try {
                    val message = repository.getMessage(uuid) ?: continue
                    if (message.waveformPeaks != null) continue
                    val path = message.encryptedFilePath ?: continue
                    if (message.state == MessageEntity.STATE_DELETED) continue
                    val peaks = peakExtractor.extract(path) ?: continue
                    repository.updateWaveformPeaks(uuid, peaks)
                } finally {
                    peakInFlight.remove(uuid)
                }
            }
        }
    }

    /**
     * Enqueue any currently-visible message rows whose `waveformPeaks` are
     * still null. Called on every scroll event and after each list commit;
     * dedupes via [peakInFlight] so the worker queue doesn't grow on repeated
     * scroll-back. Rows with non-null peaks or no opus file are skipped. Does
     * **not** mark the message as played — the only DB write is the peak blob.
     */
    private fun scanVisibleForPeakBackfill(layoutManager: LinearLayoutManager) {
        val first = layoutManager.findFirstVisibleItemPosition()
        val last = layoutManager.findLastVisibleItemPosition()
        if (first == RecyclerView.NO_POSITION || last == RecyclerView.NO_POSITION) return
        val list = adapter.currentList
        for (i in first..last) {
            if (i < 0 || i >= list.size) continue
            val msg = list[i]
            if (msg.waveformPeaks != null) continue
            if (msg.encryptedFilePath == null) continue
            if (msg.state == MessageEntity.STATE_DELETED) continue
            if (!peakInFlight.add(msg.uuid)) continue
            peakRequests.trySend(msg.uuid)
        }
    }

    /**
     * §B — FAB tap. Three states:
     *   - IDLE: start recording for this contact (after a mic-permission check —
     *     in practice always granted by the time the user reaches this screen,
     *     but we still gate to match the widget's pattern and survive a revoke).
     *   - RECORDING this contact: stop.
     *   - RECORDING a different contact: refuse via Snackbar; the user is in the
     *     wrong room for that "stop" tap.
     */
    private fun onRecordToggle(fab: FloatingActionButton) {
        val state = ServiceState.recordingState.value
        when {
            state.state == ServiceState.State.IDLE -> startRecording()
            state.state == ServiceState.State.RECORDING &&
                state.activeContactIds.contains(contactId) -> {
                startForegroundService(VoiceDropService.recordStopIntent(this))
            }
            state.state == ServiceState.State.RECORDING -> {
                val otherId = state.activeContactIds.firstOrNull()
                scope.launch {
                    val otherName = otherId?.let { repository.getContact(it)?.name } ?: ""
                    Snackbar.make(
                        fab,
                        getString(R.string.recording_other_contact, otherName),
                        Snackbar.LENGTH_LONG
                    ).show()
                }
            }
            else -> { /* SENDING: ignore — short-lived */ }
        }
    }

    private fun startRecording() {
        if (ContextCompat.checkSelfPermission(this, Manifest.permission.RECORD_AUDIO)
            != PackageManager.PERMISSION_GRANTED
        ) {
            val intent = Intent(this, PermissionActivity::class.java).apply {
                action = VoiceDropService.ACTION_RECORD_START
                putExtra(VoiceDropService.EXTRA_CONTACT_ID, contactId)
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TASK)
            }
            startActivity(intent)
            return
        }
        startForegroundService(VoiceDropService.recordStartIntent(this, contactId))
    }

    private fun updateFabState(fab: FloatingActionButton, state: ServiceState.RecordingState) {
        val recordingThisContact = state.state == ServiceState.State.RECORDING &&
            state.activeContactIds.contains(contactId)
        if (recordingThisContact) {
            fab.setImageResource(R.drawable.ic_stop_square)
            fab.contentDescription = getString(R.string.action_stop)
            fab.backgroundTintList = android.content.res.ColorStateList.valueOf(
                ContextCompat.getColor(this, R.color.red_recording)
            )
            fab.imageTintList = android.content.res.ColorStateList.valueOf(
                com.google.android.material.color.MaterialColors.getColor(
                    fab, com.google.android.material.R.attr.colorOnError, android.graphics.Color.WHITE
                )
            )
        } else {
            fab.setImageResource(R.drawable.ic_mic)
            fab.contentDescription = getString(R.string.action_record)
            fab.backgroundTintList = android.content.res.ColorStateList.valueOf(
                com.google.android.material.color.MaterialColors.getColor(
                    fab,
                    com.google.android.material.R.attr.colorPrimaryContainer,
                    android.graphics.Color.GRAY
                )
            )
            fab.imageTintList = android.content.res.ColorStateList.valueOf(
                com.google.android.material.color.MaterialColors.getColor(
                    fab,
                    com.google.android.material.R.attr.colorOnPrimaryContainer,
                    android.graphics.Color.WHITE
                )
            )
        }
    }

    override fun onCreateOptionsMenu(menu: Menu): Boolean {
        menuInflater.inflate(R.menu.menu_message_history, menu)
        return true
    }

    override fun onOptionsItemSelected(item: MenuItem): Boolean {
        return when (item.itemId) {
            R.id.action_auto_delete -> { showAutoDeletePicker(); true }
            R.id.action_verify_identity -> { showVerifyIdentity(); true }
            R.id.action_reset_session -> { showResetSessionConfirm(); true }
            R.id.action_repair -> { showRepairConfirm(); true }
            else -> super.onOptionsItemSelected(item)
        }
    }

    /**
     * DR17.5 W5 — "Reset secure session" affordance. Atomically wipes the ratchet
     * and enqueues an outbound RESET, which the outbox (running in the service) sends
     * until the peer answers.
     */
    private fun showResetSessionConfirm() {
        // A second tap (e.g. via EXTRA_OPEN_RESET_CONFIRM while this one is still up)
        // must not stack a second dialog on top of it.
        if (resetSessionConfirmDialog?.isShowing == true) return
        resetSessionConfirmDialog = AlertDialog.Builder(this)
            .setTitle(R.string.reset_secure_session)
            .setMessage(R.string.reset_secure_session_description)
            .setPositiveButton(R.string.reset_secure_session) { _, _ -> runManualReset() }
            .setNegativeButton(R.string.cancel, null)
            .show()
    }

    /**
     * §3.1 — opens the in-chat identity-verification panel. Single-sided: tapping
     * "Mark as verified" writes `verified_at` for this device only. No frame is sent.
     * Sibling write site: `QrPairActivity.confirmPairing` writes verified_at at
     * pair-time when the user taps Match. Both writes are local; no peer round-trip.
     */
    private fun showVerifyIdentity() {
        scope.launch {
            val (myIdPub, theirIdPub) = loadKeyPair() ?: return@launch
            VerifyIdentityDialog(
                context = this@MessageHistoryActivity,
                contactId = contactId,
                myIdPub = myIdPub,
                theirIdPub = theirIdPub,
                scope = scope,
            ).show()
        }
    }

    /**
     * §3.1 — loads `(myIdPub, theirIdPub)` for `Sas.codeFor` / `Sas.fpPairBinding`.
     * `myIdPub` is cached after the first read (KeyManager hits SharedPreferences);
     * the contact's public key is reread each call so a re-pair mid-session reflects.
     * Returns null only if the contact row was deleted between activity-open and call.
     */
    private suspend fun loadKeyPair(): Pair<ByteArray, ByteArray>? {
        val contact = repository.getContact(contactId) ?: return null
        val theirIdPub = android.util.Base64.decode(
            contact.publicKeyBase64, android.util.Base64.NO_WRAP
        )
        val myIdPub = cachedMyIdPub ?: withContext(Dispatchers.IO) {
            KeyManager(this@MessageHistoryActivity).getPublicKeyBytes()
        }.also { cachedMyIdPub = it }
        return myIdPub to theirIdPub
    }

    private fun runManualReset() {
        scope.launch {
            val outcome = withContext(Dispatchers.IO) {
                val db = AppDatabase.getInstance(this@MessageHistoryActivity)
                val keyManager = KeyManager(this@MessageHistoryActivity)
                val ownFp32 = Bootstrap.fingerprintBytes(keyManager.getPublicKeyBytes())
                val resetReceive = ResetReceive(
                    db = db,
                    wrapMac = keyManager,
                    ownFingerprint32 = ownFp32,
                    idSharedSecretFor = { id ->
                        val c = repository.getContact(id)
                            ?: error("contact $id not found")
                        val peerPub = android.util.Base64.decode(
                            c.publicKeyBase64, android.util.Base64.NO_WRAP
                        )
                        val priv = keyManager.getPrivateKeyBytes()
                        try {
                            X25519.computeSharedSecret(priv, peerPub)
                        } finally {
                            priv.fill(0)
                        }
                    }
                )
                val result = resetReceive.manualResetInitiate(contactId)
                if (result == ResetReceive.Outcome.InitiatedReset) {
                    // Otherwise the AEAD soft-prompt banner (dr14 §6.4) would come right
                    // back: a reset does not itself clear consecutive_aead_failures.
                    AeadFailureSoftPrompt(db).dismiss(contactId)
                }
                result
            }
            val msg = when (outcome) {
                ResetReceive.Outcome.InitiatedReset -> R.string.reset_initiated
                ResetReceive.Outcome.InitiationRefusedBudget -> R.string.reset_refused_budget
                else -> {
                    Toast.makeText(this@MessageHistoryActivity,
                        "Reset outcome: $outcome", Toast.LENGTH_SHORT).show()
                    return@launch
                }
            }
            Toast.makeText(this@MessageHistoryActivity, msg, Toast.LENGTH_LONG).show()
            // Kick the outbox to send the RESET frame immediately.
            startForegroundService(VoiceDropService.flushOutboxIntent(this@MessageHistoryActivity))
        }
    }

    private fun showMessageMenu(anchor: View, message: MessageEntity, canShare: Boolean) {
        PopupMenu(this, anchor).apply {
            if (canShare) menu.add(R.string.message_menu_share).setOnMenuItemClickListener { share(message); true }
            menu.add(R.string.message_menu_delete).setOnMenuItemClickListener { showDeleteConfirm(message); true }
        }.show()
    }

    private fun share(message: MessageEntity) {
        scope.launch {
            val file = VoiceMessageShare.prepare(this@MessageHistoryActivity, message.uuid)
            if (file == null) {
                Toast.makeText(
                    this@MessageHistoryActivity,
                    R.string.share_unavailable,
                    Toast.LENGTH_SHORT
                ).show()
            } else {
                VoiceMessageShare.share(this@MessageHistoryActivity, file)
            }
        }
    }

    private fun showDeleteConfirm(message: MessageEntity) {
        AlertDialog.Builder(this)
            .setTitle(R.string.delete_message_title)
            .setMessage(R.string.delete_message_description)
            .setPositiveButton(R.string.delete) { _, _ -> deleteOnBothPhones(message) }
            .setNegativeButton(R.string.cancel, null)
            .show()
    }

    private fun deleteOnBothPhones(message: MessageEntity) {
        scope.launch {
            if (ServiceState.playingUuid.value == message.uuid) {
                startForegroundService(VoiceDropService.stopPlayIntent(this@MessageHistoryActivity))
            }
            NotificationHelper(this@MessageHistoryActivity).cancelNotification(message.uuid.hashCode())
            if (MessageDeletion.deleteOnBothPhones(AppDatabase.getInstance(this@MessageHistoryActivity), message.uuid)) {
                startForegroundService(VoiceDropService.flushOutboxIntent(this@MessageHistoryActivity))
            }
        }
    }

    /**
     * DR17.5 W5 — "Identity key compromised? Re-pair" affordance. Per dr15 §6.5,
     * re-pair wipes the contact's ratchet/outbox/skipped-key state before the new
     * QR scan; the actual wipe is owned by [com.voicedrop.crypto.RePairWipe] and
     * runs from QrPairActivity in re-pair mode.
     */
    private fun showRepairConfirm() {
        AlertDialog.Builder(this)
            .setTitle(R.string.repair_contact_title)
            .setMessage(R.string.repair_warning)
            .setPositiveButton(R.string.repair_contact_title) { _, _ ->
                val intent = Intent(this, QrPairActivity::class.java).apply {
                    putExtra(QrPairActivity.EXTRA_REPAIR_CONTACT_ID, contactId)
                }
                startActivity(intent)
            }
            .setNegativeButton(R.string.cancel, null)
            .show()
    }

    private fun showAutoDeletePicker() {
        scope.launch {
            val contact = repository.getContact(contactId) ?: return@launch
            val options = AUTO_DELETE_OPTIONS
            val labels = options.map { ms ->
                when (ms) {
                    0L -> getString(R.string.auto_delete_none)
                    else -> formatDuration(ms)
                }
            }.toTypedArray()
            val currentIndex = options.indexOfFirst { it == contact.autoDeleteAfterMs }
                .takeIf { it >= 0 } ?: 0

            AlertDialog.Builder(this@MessageHistoryActivity)
                .setTitle(R.string.auto_delete)
                .setSingleChoiceItems(labels, currentIndex) { dialog, which ->
                    val selected = options[which]
                    scope.launch {
                        repository.updateAutoDelete(contactId, selected)
                    }
                    dialog.dismiss()
                }
                .setNegativeButton(android.R.string.cancel, null)
                .show()
        }
    }

    private fun formatDuration(ms: Long): String {
        val hours = ms / (60 * 60 * 1000L)
        return if (hours < 24) {
            resources.getQuantityString(R.plurals.hours, hours.toInt(), hours.toInt())
        } else {
            val days = hours / 24
            resources.getQuantityString(R.plurals.days, days.toInt(), days.toInt())
        }
    }

    override fun onDestroy() {
        // Close the channel first so the for-loop exits cleanly, then cancel
        // any in-flight decode the worker was on.
        peakRequests.close()
        scope.cancel()
        super.onDestroy()
    }

    companion object {
        const val EXTRA_CONTACT_ID = "contact_id"
        const val EXTRA_CONTACT_NAME = "contact_name"
        /** Set by the contact-list AEAD banner to pre-open "Reset secure session". */
        const val EXTRA_OPEN_RESET_CONFIRM = "open_reset_confirm"

        private val AUTO_DELETE_OPTIONS = longArrayOf(
            0L,
            60 * 60 * 1000L,           // 1 hour
            24 * 60 * 60 * 1000L,       // 24 hours
            7 * 24 * 60 * 60 * 1000L    // 7 days
        )
    }
}
