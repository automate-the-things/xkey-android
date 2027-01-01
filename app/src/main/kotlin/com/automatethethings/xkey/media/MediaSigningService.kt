/*
 * Copyright (c) 2025 Jeremy Hahn
 * Copyright (c) 2025 Automate The Things, LLC
 *
 * This file is part of xKey.
 *
 * xKey is dual-licensed:
 *
 * 1. GNU Affero General Public License v3.0 (AGPL-3.0)
 *    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
 *
 * 2. Commercial License
 *    Contact licensing@automatethethings.com for commercial licensing options.
 */

package com.automatethethings.xkey.media

import android.app.ForegroundServiceStartNotAllowedException
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.ContentResolver
import android.content.ContentUris
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.database.ContentObserver
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.os.PowerManager
import android.provider.MediaStore
import android.util.Log
import androidx.core.app.NotificationCompat
import com.automatethethings.xkey.R
import com.automatethethings.xkey.audit.AuditLogger
import com.automatethethings.xkey.crypto.KeystoreManager
import com.automatethethings.xkey.settings.MediaSigningSettingsRepository
import com.automatethethings.xkey.storage.XKeyDatabase
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.cancel
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import java.io.File
import java.io.IOException
import java.time.Instant
import java.util.UUID

/**
 * The content hash the automatic signer signs, kept apart from the service so
 * the signing-to-verification round trip can be tested on the JVM.
 *
 * Memory stays bounded for every capture: media other than JPEG is hashed by
 * streaming, and a JPEG is read into memory only up to
 * [MAX_CANONICAL_JPEG_BYTES].
 */
internal object AutoSignHash {

    /**
     * Largest JPEG the automatic signer canonicalises: 32 MiB, above any
     * phone camera's JPEG output. Canonicalising needs the file in memory
     * (about three times this at peak: the read buffer, its copy and the
     * canonical bytes), so a larger JPEG is refused with
     * [TooLargeException] rather than risking the app heap.
     */
    const val MAX_CANONICAL_JPEG_BYTES = 32 * 1024 * 1024

    /** A JPEG above [limit] bytes, which the automatic signer refuses to sign. */
    class TooLargeException(val limit: Int) :
        java.io.IOException("JPEG is larger than $limit bytes, the most the automatic signer canonicalises")

    /**
     * The stored `contentHash` for [data], typed by [mimeType]: the canonical
     * hash ([MediaHasher.hashCanonical]). The signature is embedded in the
     * file after hashing, so a whole-file hash would never match again, and
     * the in-band check ([MediaHasher.contentHashMatches]) accepts only the
     * canonical one.
     */
    fun contentHash(data: ByteArray, mimeType: String?): String =
        MediaHasher.hashCanonical(data, mimeType)

    /**
     * [contentHash] over the content at [uri], typed by [mimeType] (the
     * resolver's type unless given). Content [MediaHasher.isJpeg] says is not
     * a JPEG, by the type or its first bytes, is hashed whole by streaming:
     * its signature goes to a sidecar, and for it the canonical hash is the
     * whole-file hash. A JPEG above [limit] bytes throws [TooLargeException].
     */
    fun contentHashUri(
        contentResolver: ContentResolver,
        uri: Uri,
        limit: Int = MAX_CANONICAL_JPEG_BYTES,
        mimeType: String? = contentResolver.getType(uri)
    ): String {
        val input = contentResolver.openInputStream(uri)?.buffered()
            ?: throw IllegalArgumentException("Cannot open URI: $uri")
        return input.use { stream ->
            stream.mark(MediaHasher.JPEG_HEAD_SIZE)
            val head = MediaHasher.readFully(stream, MediaHasher.JPEG_HEAD_SIZE)
            stream.reset()
            if (MediaHasher.isJpeg(mimeType, head = head)) {
                contentHash(readAtMost(stream, limit), MediaHasher.JPEG_MIME_TYPE)
            } else {
                MediaHasher.hashStream(stream)
            }
        }
    }

    /**
     * The type to hash the file at [filePath] as, decided the way
     * [XmpMetadataHelper.writeSignature] decides where its signature goes: a
     * file [MediaHasher.isJpegFile] says is a JPEG gets the signature
     * embedded, so it is hashed canonically as a JPEG; any other file gets a
     * sidecar, so it is hashed whole (null).
     */
    fun hashTypeForPath(filePath: String): String? =
        if (MediaHasher.isJpegFile(filePath)) MediaHasher.JPEG_MIME_TYPE else null

    /** All of [input], or [TooLargeException] as soon as it passes [limit] bytes. */
    private fun readAtMost(input: java.io.InputStream, limit: Int): ByteArray {
        val out = java.io.ByteArrayOutputStream()
        val buffer = ByteArray(8192)
        var total = 0L
        while (true) {
            val n = input.read(buffer)
            if (n == -1) return out.toByteArray()
            total += n
            if (total > limit) throw TooLargeException(limit)
            out.write(buffer, 0, n)
        }
    }
}

/**
 * Runs the automatic signer at most once per capture.
 *
 * One capture delivers a burst of MediaStore events (insert, pending
 * cleared, rescan), and each arrives before the first has finished its
 * [delayMs] wait. The URI is claimed when the event arrives, not when the
 * signature is written, so the burst starts one job: one signature, one
 * audit row, one writer on the file.
 *
 * The signing block returns the [Outcome]; a block that throws gives
 * [Outcome.RETRY]. Only [Outcome.DONE] keeps the claim.
 */
internal class AutoSignQueue(
    private val scope: CoroutineScope,
    private val delayMs: Long,
    private val onError: (String, Throwable) -> Unit = { _, _ -> }
) {
    enum class Outcome {
        /** Signed, or a failure audited: later events are ignored. */
        DONE,

        /**
         * Nothing to sign now (switched off, deleted, or already signed):
         * handled, but a later event is looked at again.
         */
        SKIPPED,

        /** Could not be signed yet: still unfinished. */
        RETRY
    }

    private val claimed = java.util.concurrent.ConcurrentHashMap<String, Deferred<Outcome>>()

    /** The signing job for [uri] with its final outcome, or null when it is already claimed. */
    fun submit(uri: String, sign: suspend () -> Outcome): Deferred<Outcome>? {
        lateinit var job: Deferred<Outcome>
        job = scope.async(start = CoroutineStart.LAZY) {
            var outcome = Outcome.RETRY
            try {
                delay(delayMs)
                outcome = sign()
            } catch (e: kotlinx.coroutines.CancellationException) {
                throw e
            } catch (e: Throwable) {
                // Errors too: hashing is bounded, but one capture that runs
                // the heap out must not take the process down, and nobody
                // may be waiting for this job to see what it threw.
                onError(uri, e)
            } finally {
                // Only its own claim: trim may have dropped it, and a newer job claimed the URI.
                if (outcome != Outcome.DONE) claimed.remove(uri, job)
            }
            outcome
        }
        if (claimed.putIfAbsent(uri, job) != null) {
            job.cancel()
            return null
        }
        trim()
        job.start()
        return job
    }

    /** The job that claimed [uri], running or done, if there is one. */
    fun claim(uri: String): Deferred<Outcome>? = claimed[uri]

    /** Keeps the claims bounded; they are unordered, so any half goes. */
    private fun trim() {
        if (claimed.size <= MAX_CLAIMED) return
        val iterator = claimed.keys.iterator()
        repeat(MAX_CLAIMED / 2) { if (iterator.hasNext()) { iterator.next(); iterator.remove() } }
    }

    private companion object {
        const val MAX_CLAIMED = 1000
    }
}

/**
 * The foreground service that signs new photos and videos while "Auto-Sign
 * Media" is on.
 *
 * The system can take the foreground away: a dataSync service gets 6 hours a
 * day ([onTimeout]), and a start from the background may be refused. Signing
 * is then paused, not switched off: the time is kept in
 * [MediaSigningSettingsRepository], a notification says so, and once the
 * unlocked app is in the foreground again ([resumeIfPaused]) the service
 * starts and signs what it missed ([catchUp]). The same happens when the
 * process was killed and the service is just not running.
 */
class MediaSigningService : Service() {

    companion object {
        private const val TAG = "MediaSigningService"
        private const val CHANNEL_ID = "media_signing_channel"
        private const val NOTIFICATION_ID = 2002
        private const val PAUSED_NOTIFICATION_ID = 2003
        private const val WAKE_LOCK_TAG = "xkey:media_signing"
        private const val SIGN_DELAY_MS = 500L

        /** Rows one catch-up query reads; the next query continues after them. */
        private const val CATCH_UP_PAGE = 200

        /** Missed captures signed at the same time: a JPEG is hashed in memory. */
        private const val CATCH_UP_PARALLEL = 4

        /**
         * Taken off the time a pause is recorded for. A row is added before
         * its change event arrives, and a repeat is skipped by its signature.
         */
        private const val EVENT_LAG_MS = 30_000L

        /**
         * How long a capture without a visible row stays unfinished, from its
         * first event; after that it counts as deleted. MediaStore hides a
         * row while its owner still writes it, which no camera and no copy
         * does for an hour once an event was sent. A longer bound would only
         * make the next catch-up list more.
         */
        internal const val MISSING_ROW_MS = 60 * 60 * 1000L

        /**
         * Unfinished captures kept in memory. The next start tries each of
         * them, so more would only make it slower; one page of the catch-up
         * finds as many.
         */
        internal const val MAX_UNFINISHED = 200

        /** The time every capture is measured with, in epoch milliseconds; a test sets it. */
        @Volatile
        internal var clock: () -> Long = System::currentTimeMillis

        /** Work that must outlive one service instance: recording a pause, and resuming. */
        private val processScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

        /** True while the service of this process is in the foreground, false in a new process. */
        @Volatile
        private var running = false

        private const val EXTRA_START_ID = "com.automatethethings.xkey.media.START_ID"

        /**
         * One start that was requested and that [onStartCommand] has not
         * answered. Its intent carries [id]. The stop belongs to this start
         * alone, so one that never arrives stops no later one.
         */
        private class PendingStart {
            val id: String = UUID.randomUUID().toString()

            /** Switched off meanwhile: [onStartCommand] stops the service when this start arrives. */
            var stop = false
        }

        private val pendingLock = Any()

        /** The latest start that was requested, until it arrives or fails. */
        private var pendingStart: PendingStart? = null

        /** Starts signing; a start the system refuses leaves it paused since the last recorded progress. */
        fun start(context: Context) {
            val start = PendingStart()
            synchronized(pendingLock) { pendingStart = start }
            var accepted = false
            try {
                val intent = Intent(context, MediaSigningService::class.java).putExtra(EXTRA_START_ID, start.id)
                accepted = context.startForegroundService(intent) != null
            } catch (e: IllegalStateException) {
                if (!isRefusedStart(e)) throw e
                Log.w(TAG, "Media signing service start refused")
                recordPause(context, null)
            } finally {
                // This start never arrives, so a stop must not wait for it.
                if (!accepted && takeStop(start.id)) {
                    context.stopService(Intent(context, MediaSigningService::class.java))
                }
            }
        }

        /**
         * Stops signing because the user switched it off, and removes the
         * paused notification. The system crashes the app when a service is
         * stopped between a start and its arrival, so the stop is then left to
         * [onStartCommand].
         */
        fun stop(context: Context) {
            val left = synchronized(pendingLock) { pendingStart?.also { it.stop = true } != null }
            if (!left) context.stopService(Intent(context, MediaSigningService::class.java))
            cancelPausedNotification(context)
        }

        /** Start [id] arrived or failed: it is no longer pending. True when it was switched off meanwhile. */
        private fun takeStop(id: String?): Boolean = synchronized(pendingLock) {
            val start = pendingStart?.takeIf { it.id == id } ?: return false
            pendingStart = null
            start.stop
        }

        /**
         * Starts the service again when it is switched on and either paused or
         * not running: a process that was killed leaves no pause behind, and
         * [catchUp] then goes on from the last recorded progress. Called while
         * the unlocked app is in the foreground, which is when the system
         * allows the start and gives the service its time back.
         */
        fun resumeIfPaused(context: Context) {
            val app = context.applicationContext
            processScope.launch {
                try {
                    val repository = MediaSigningSettingsRepository(app)
                    if (!repository.getSettings().autoSignEnabled) return@launch
                    if (running && repository.pausedSince() == null) return@launch
                    start(app)
                    // Switched off while the start was requested.
                    if (!repository.getSettings().autoSignEnabled) stop(app)
                } catch (e: IOException) {
                    Log.e(TAG, "Cannot read whether media signing is paused", e)
                }
            }
        }

        /** Whether the user can see that signing is paused: notifications are on for the app and the channel. */
        fun notificationsOn(context: Context): Boolean {
            val manager = context.getSystemService(NotificationManager::class.java)
            // A channel that does not exist yet is created switched on.
            return manager.areNotificationsEnabled() &&
                manager.getNotificationChannel(CHANNEL_ID)?.importance != NotificationManager.IMPORTANCE_NONE
        }

        /** The system refused a foreground start: from the background, or with the daily time used up. */
        private fun isRefusedStart(e: IllegalStateException): Boolean =
            Build.VERSION.SDK_INT >= Build.VERSION_CODES.S && e is ForegroundServiceStartNotAllowedException

        /**
         * Records the pause ([MediaSigningSettingsRepository.pause]) and
         * tells the user, off the main thread.
         */
        private fun recordPause(context: Context, sinceMillis: Long?) {
            val app = context.applicationContext
            processScope.launch {
                try {
                    val repository = MediaSigningSettingsRepository(app)
                    if (!repository.pause(sinceMillis)) return@launch
                    showPausedNotification(app)
                    // Switched off or resumed while the notification was posted.
                    if (repository.pausedSince() == null) cancelPausedNotification(app)
                } catch (e: IOException) {
                    Log.e(TAG, "Cannot record that media signing is paused", e)
                }
            }
        }

        private fun showPausedNotification(context: Context) {
            createNotificationChannel(context)
            val text = context.getString(R.string.media_signing_paused_text)
            val notification = NotificationCompat.Builder(context, CHANNEL_ID)
                .setContentTitle(context.getString(R.string.media_signing_paused_title))
                .setContentText(text)
                .setStyle(NotificationCompat.BigTextStyle().bigText(text))
                .setSmallIcon(R.drawable.ic_launcher_foreground)
                .setContentIntent(launchIntent(context))
                .setAutoCancel(true)
                .build()
            context.getSystemService(NotificationManager::class.java).notify(PAUSED_NOTIFICATION_ID, notification)
        }

        private fun cancelPausedNotification(context: Context) =
            context.getSystemService(NotificationManager::class.java).cancel(PAUSED_NOTIFICATION_ID)

        private fun createNotificationChannel(context: Context) {
            val channel = NotificationChannel(
                CHANNEL_ID,
                context.getString(R.string.media_signing_channel_name),
                NotificationManager.IMPORTANCE_LOW
            ).apply {
                description = context.getString(R.string.media_signing_channel_description)
            }
            context.getSystemService(NotificationManager::class.java).createNotificationChannel(channel)
        }

        private fun launchIntent(context: Context): PendingIntent = PendingIntent.getActivity(
            context,
            0,
            context.packageManager.getLaunchIntentForPackage(context.packageName),
            PendingIntent.FLAG_IMMUTABLE
        )
    }

    private lateinit var keystoreManager: KeystoreManager
    private lateinit var settingsRepository: MediaSigningSettingsRepository
    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var wakeLock: PowerManager.WakeLock? = null
    private var imageObserver: ContentObserver? = null
    private var videoObserver: ContentObserver? = null
    /**
     * Claims each capture's URI when its first MediaStore event arrives, so
     * a repeated notification for the same item is ignored.
     */
    private val signingQueue = AutoSignQueue(
        serviceScope,
        SIGN_DELAY_MS,
        onError = { uri, e -> Log.e(TAG, "Failed to auto-sign media: $uri", e) }
    )

    /**
     * Every in-flight signing coroutine and when its capture arrived (epoch
     * milliseconds), so [onDestroy] cancels all of them rather than only the
     * most recently started one, and a pause reaches back to the oldest.
     */
    private val signingJobs = java.util.concurrent.ConcurrentHashMap<Job, Long>()

    /** A capture that is not signed yet, and when it arrived first (epoch milliseconds). */
    private class Unfinished(val type: CaptureType, val arrivedAt: Long) {

        /**
         * MediaStore showed no row for it when it was tried last, with full
         * access to its type: its owner still writes it, or it was deleted.
         */
        @Volatile
        var missing = false

        /** Whether it is missing for so long at [now] that it counts as deleted. */
        fun isDeleted(now: Long): Boolean = missing && now - arrivedAt >= MISSING_ROW_MS
    }

    /**
     * The captures this instance could not sign yet, by item URI. Neither the
     * recorded progress nor a pause passes the oldest of them that is not
     * [Unfinished.isDeleted] ([handledUpTo]), and [catchUp] tries them again.
     * Only [keep] adds to it, up to [MAX_UNFINISHED].
     */
    private val unfinished = java.util.concurrent.ConcurrentHashMap<Uri, Unfinished>()

    /** When the first and the last capture arrived that did not fit in [unfinished] (epoch milliseconds). */
    private class LeftOut(val first: Long, val last: Long)

    /**
     * Set while a capture may be unsigned that is not in [unfinished]: the
     * progress stays before the first of them ([handledUpTo]), and [catchUp]
     * lists the items again to find it. Each one left out sets a new object.
     */
    private val leftOut = java.util.concurrent.atomic.AtomicReference<LeftOut?>()

    /** The running [catchUp], if any. */
    private var catchUpJob: Job? = null

    /** The types [catchUp] listed to the end for the pause that began at [since]. */
    private class Scan(val since: Long, val types: Set<CaptureType>)

    @Volatile
    private var lastScan: Scan? = null

    override fun onCreate() {
        super.onCreate()
        keystoreManager = KeystoreManager(this)
        settingsRepository = MediaSigningSettingsRepository(this)
        createNotificationChannel(this)
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val startedAt = clock()
        try {
            enterForeground()
        } catch (e: IllegalStateException) {
            if (!isRefusedStart(e)) throw e
            Log.w(TAG, "Media signing service refused the foreground")
            takeStop(intent?.getStringExtra(EXTRA_START_ID))
            // An instance that was not observing knows of no capture, so back
            // to the last recorded progress.
            pauseSigning(if (imageObserver != null) pauseTime() else null)
            return START_NOT_STICKY
        }
        if (takeStop(intent?.getStringExtra(EXTRA_START_ID))) {
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf()
            return START_NOT_STICKY
        }
        running = true
        cancelPausedNotification(this)
        // START_STICKY means this runs again on redelivery, and a second
        // startService call reaches it too. The wake lock is renewed; the
        // observers stay registered, so no capture falls between two of them.
        releaseWakeLock()
        acquireWakeLock()
        if (imageObserver == null) registerObservers()
        // After the observers, so no capture falls between the two.
        if (catchUpJob?.isActive != true) {
            catchUpJob = serviceScope.launch { catchUp(startedAt) }
        }
        Log.i(TAG, "Media signing service started")
        return START_STICKY
    }

    private fun enterForeground() {
        // The type must be passed here as well as declared in the manifest. On
        // API 34+ a start without it registers as typeless, which the system logs
        // and which forfeits the dataSync allowances the manifest asks for.
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(
                NOTIFICATION_ID,
                buildNotification(),
                ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC
            )
        } else {
            startForeground(NOTIFICATION_ID, buildNotification())
        }
    }

    /**
     * The daily time limit for dataSync services is used up. The system
     * crashes the app unless the service stops within a few seconds.
     */
    override fun onTimeout(startId: Int, fgsType: Int) {
        Log.w(TAG, "Media signing service reached its daily time limit")
        pauseSigning(pauseTime())
    }

    /**
     * The time a pause of this instance begins. Null, the recorded progress,
     * while [catchUp] runs: it may not have recorded the earlier pause yet.
     */
    private fun pauseTime(): Long? = if (catchUpJob?.isActive == true) null else handledUpTo()

    /**
     * Stops this instance and leaves signing paused since [sinceMillis] (null:
     * the recorded time, see [MediaSigningSettingsRepository.pause]). Jobs in
     * flight are cancelled; [catchUp] finds their captures again.
     */
    private fun pauseSigning(sinceMillis: Long?) {
        running = false
        unregisterObservers()
        releaseWakeLock()
        serviceScope.cancel()
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
        recordPause(this, sinceMillis)
    }

    /**
     * The time up to which every capture was handled: before the oldest
     * capture that is in flight, other than [except], unfinished or left
     * out; now when there is none.
     */
    private fun handledUpTo(except: Job? = null): Long {
        val now = clock()
        // The jobs first: one that ends meanwhile is unfinished or left out by then.
        val inFlight = signingJobs.entries.filter { it.key !== except }.minOfOrNull { it.value } ?: now
        val oldestUnfinished = unfinished.values.filterNot { it.isDeleted(now) }.minOfOrNull { it.arrivedAt } ?: now
        return minOf(inFlight, oldestUnfinished, leftOut.get()?.first ?: now, now) - EVENT_LAG_MS
    }

    override fun onDestroy() {
        super.onDestroy()
        running = false
        unregisterObservers()
        releaseWakeLock()
        // Cancelling the scope, not only the jobs in flight, means a change
        // already dispatched to an observer starts no new signing after this.
        serviceScope.cancel()
        signingJobs.keys.forEach { it.cancel() }
        signingJobs.clear()
        Log.i(TAG, "Media signing service stopped")
    }

    override fun onBind(intent: Intent?): IBinder? = null

    private fun registerObservers() {
        val handler = Handler(Looper.getMainLooper())

        imageObserver = object : ContentObserver(handler) {
            override fun onChange(selfChange: Boolean, uri: Uri?) {
                uri?.let { handleNewMedia(it, CaptureType.PHOTO) }
            }
        }
        videoObserver = object : ContentObserver(handler) {
            override fun onChange(selfChange: Boolean, uri: Uri?) {
                uri?.let { handleNewMedia(it, CaptureType.VIDEO) }
            }
        }

        contentResolver.registerContentObserver(
            MediaStore.Images.Media.EXTERNAL_CONTENT_URI,
            true,
            imageObserver!!
        )
        contentResolver.registerContentObserver(
            MediaStore.Video.Media.EXTERNAL_CONTENT_URI,
            true,
            videoObserver!!
        )
    }

    private fun unregisterObservers() {
        imageObserver?.let { contentResolver.unregisterContentObserver(it) }
        videoObserver?.let { contentResolver.unregisterContentObserver(it) }
        imageObserver = null
        videoObserver = null
    }

    /**
     * Starts the signing job for [uri]; null when the capture is already
     * claimed. Change events and [catchUp] both come through here, so this
     * is where a capture becomes [unfinished] and where that ends.
     */
    private fun handleNewMedia(uri: Uri, type: CaptureType): Deferred<AutoSignQueue.Outcome>? {
        val arrivedAt = clock()
        // MediaStore also notifies the bare collection URI, which is no
        // capture and must not hold the progress back for ever.
        val isItem = uri.lastPathSegment?.toLongOrNull() != null
        // Claimed here, before the delay, so a burst of events for one
        // capture starts one job (AutoSignQueue).
        val job = signingQueue.submit(uri.toString()) {
            // A repeated attempt keeps the first time.
            val capture = if (isItem) unfinished[uri] ?: Unfinished(type, arrivedAt) else null
            var outcome = AutoSignQueue.Outcome.RETRY
            try {
                outcome = signNewMedia(uri, type, capture)
            } finally {
                // One that throws is unfinished too. Until here the job itself holds the progress back.
                if (outcome == AutoSignQueue.Outcome.RETRY && capture != null) keep(uri, capture)
            }
            if (outcome != AutoSignQueue.Outcome.RETRY) {
                unfinished.remove(uri)
                recordProgress()
            }
            outcome
        } ?: return null
        signingJobs[job] = arrivedAt
        job.invokeOnCompletion { signingJobs.remove(job) }
        return job
    }

    /** Adds [capture] to [unfinished]; when that is full, to the times of [leftOut]. */
    @Synchronized
    private fun keep(uri: Uri, capture: Unfinished) {
        if (unfinished.size >= MAX_UNFINISHED) {
            val now = clock()
            unfinished.values.removeAll { it.isDeleted(now) }
        }
        if (unfinished.size < MAX_UNFINISHED || uri in unfinished.keys) {
            unfinished[uri] = capture
            return
        }
        Log.w(TAG, "Too many unsigned captures: the next start looks for $uri")
        val time = capture.arrivedAt
        leftOut.updateAndGet { LeftOut(minOf(it?.first ?: time, time), maxOf(it?.last ?: time, time)) }
    }

    /**
     * Records how far signing got, for a restart the system refuses. A
     * failure here must not make the capture look unsigned to the queue.
     */
    private suspend fun recordProgress() {
        try {
            settingsRepository.setSignedUpTo(handledUpTo(except = currentCoroutineContext()[Job]))
        } catch (e: IOException) {
            Log.w(TAG, "Cannot record media signing progress", e)
        }
    }

    /**
     * Signs what was missed while signing was paused, or since the last
     * recorded progress when the process died without a pause. Each capture
     * takes the same path as a change event.
     *
     * The pause ends only when every type that is switched on was listed to
     * the end, with full access, and no capture tried here is unfinished
     * while its row is there. (One without a row may be deleted; only the
     * recorded progress stays before it, see [handledUpTo].)
     * Otherwise it stays recorded and the next start goes on. A start that
     * finds the pause and the access unchanged since this instance listed
     * them only tries the unfinished captures: change events cover the rest,
     * unless one was [leftOut].
     */
    private suspend fun catchUp(startedAt: Long) {
        try {
            val since = settingsRepository.pausedSince()
                // Recorded as a pause first, so that a catch-up that is cut short is not forgotten.
                ?: settingsRepository.signedUpTo()?.also { settingsRepository.pause(it) }
            if (since == null) {
                settingsRepository.setSignedUpTo(startedAt)
                return
            }
            val settings = settingsRepository.getSettings()
            if (settings.signingKeyId?.let { signingKey(it) } == null) {
                Log.w(TAG, "No signing key: missed media stays unsigned")
                return
            }
            val readable = CaptureType.entries.filter {
                it.isOn(settings) && MediaAccess.access(this, it) == MediaAccess.Level.FULL
            }.toSet()
            val tried = mutableSetOf<Uri>()
            val leftOutBefore = leftOut.get()
            var scanned = lastScan?.takeIf { it.since == since && leftOutBefore == null }
                ?.types.orEmpty() intersect readable
            for (type in readable - scanned) {
                if (signMissed(type, since, tried)) scanned = scanned + type
                lastScan = Scan(since, scanned)
            }
            lastScan = Scan(since, scanned)
            unfinished.values.removeAll { !it.type.isOn(settings) }
            for (type in readable) {
                val onSince = onSince(type)
                if (onSince != null) {
                    unfinished.entries.removeAll { (uri, capture) ->
                        capture.type == type && (capture.arrivedAt < onSince || addedBefore(uri, onSince))
                    }
                }
                signUnsigned(unfinished.filterValues { it.type == type }.keys - tried, type, onSince, tried)
            }
            val switchedOn = settingsRepository.getSettings().let { now -> CaptureType.entries.filter { it.isOn(now) } }
            val isLeft = tried.any { unfinished[it]?.missing == false } || leftOut.get() !== leftOutBefore
            if (!scanned.containsAll(switchedOn) || isLeft) {
                Log.w(TAG, "Missed media is still unsigned")
                return
            }
            settingsRepository.clearPause(since)
            // Found now, or deleted. One that arrived lately may still have no row: the next start looks again.
            if (leftOutBefore != null && clock() - leftOutBefore.last >= MISSING_ROW_MS) {
                leftOut.compareAndSet(leftOutBefore, null)
            }
            // A capture that arrived meanwhile may still be unfinished.
            settingsRepository.setSignedUpTo(minOf(startedAt, handledUpTo()))
        } catch (e: kotlinx.coroutines.CancellationException) {
            throw e
        } catch (e: Exception) {
            Log.e(TAG, "Cannot catch up on missed media", e)
        }
    }

    /** When [type] was last switched on after it had been off: the catch-up signs nothing added before. */
    private suspend fun onSince(type: CaptureType): Long? = when (type) {
        CaptureType.PHOTO -> settingsRepository.photosOnSince()
        CaptureType.VIDEO -> settingsRepository.videosOnSince()
    }

    /**
     * Signs every unsigned capture of [type] added since [sinceMillis], and
     * since the type was switched on. False when the type was switched off
     * before the end, even if it is on again.
     */
    private suspend fun signMissed(type: CaptureType, sinceMillis: Long, tried: MutableSet<Uri>): Boolean {
        val collection = when (type) {
            CaptureType.PHOTO -> MediaStore.Images.Media.EXTERNAL_CONTENT_URI
            CaptureType.VIDEO -> MediaStore.Video.Media.EXTERNAL_CONTENT_URI
        }
        var afterId = -1L
        while (true) {
            if (!type.isOn(settingsRepository.getSettings())) return false
            val onSince = onSince(type)
            val ids = missedIds(collection, sinceMillis, onSince, afterId)
            val uris = ids.map { ContentUris.withAppendedId(collection, it) }
            if (!signUnsigned(uris, type, onSince, tried)) return false
            if (ids.size < CATCH_UP_PAGE) return true
            afterId = ids.last()
        }
    }

    /**
     * Signs those of [uris] that carry no signature, adds them to [tried]
     * and waits for their outcomes. False, with nothing opened any more,
     * once [type] is switched off. A type that is on, but no longer since
     * [onSince], was off meanwhile: [uris] may hold captures made then.
     */
    private suspend fun signUnsigned(
        uris: Collection<Uri>,
        type: CaptureType,
        onSince: Long?,
        tried: MutableSet<Uri>
    ): Boolean {
        for (batch in uris.chunked(CATCH_UP_PARALLEL)) {
            if (!type.isOn(settingsRepository.getSettings()) || onSince(type) != onSince) return false
            val (signed, unsigned) = batch.partition(::carriesSignature)
            signed.forEach(unfinished::remove)
            tried += unsigned
            // A change event may have claimed one already: wait for that job.
            unsigned.mapNotNull { handleNewMedia(it, type) ?: signingQueue.claim(it.toString()) }.awaitAll()
        }
        return true
    }

    /**
     * One page of the items of [collection] after [afterId], in id order,
     * added since [sinceMillis]. An item modified since then counts too: a
     * recording that began before the pause was finished after it. None was
     * added before the type was switched on, at [onSince]: there the time of
     * the change says nothing, because an item made while the type was off
     * can be changed later.
     */
    private fun missedIds(collection: Uri, sinceMillis: Long, onSince: Long?, afterId: Long): List<Long> {
        val id = MediaStore.MediaColumns._ID
        val added = MediaStore.MediaColumns.DATE_ADDED
        // MediaStore keeps both times in seconds.
        val since = (sinceMillis / 1000).toString()
        val query = Bundle().apply {
            putString(
                ContentResolver.QUERY_ARG_SQL_SELECTION,
                "$id > ? AND ($added >= ? OR ${MediaStore.MediaColumns.DATE_MODIFIED} >= ?) AND $added >= ?"
            )
            putStringArray(
                ContentResolver.QUERY_ARG_SQL_SELECTION_ARGS,
                arrayOf(afterId.toString(), since, since, (onSince?.let(::firstSecondAfter) ?: 0L).toString())
            )
            putString(ContentResolver.QUERY_ARG_SQL_SORT_ORDER, "$id ASC")
            // Honoured from API 30; reading only a page keeps the bound below it.
            putInt(ContentResolver.QUERY_ARG_LIMIT, CATCH_UP_PAGE)
        }
        val cursor = contentResolver.query(collection, arrayOf(id), query, null)
            ?: throw IOException("MediaStore did not answer for $collection")
        return cursor.use {
            buildList { while (size < CATCH_UP_PAGE && it.moveToNext()) add(it.getLong(0)) }
        }
    }

    /**
     * The first whole second after [millis], when a type was switched on.
     * MediaStore keeps seconds, so an item added in the second of the switch
     * may have been made before it: that second counts as off, and the
     * catch-up signs nothing made while the type was off.
     */
    private fun firstSecondAfter(millis: Long): Long = millis / 1000 + 1

    /** Whether the item at [uri] was added before its type was switched on, at [onSince]. False when it is not visible. */
    private fun addedBefore(uri: Uri, onSince: Long): Boolean {
        val query = Bundle().apply {
            putString(ContentResolver.QUERY_ARG_SQL_SELECTION, "${MediaStore.MediaColumns.DATE_ADDED} < ?")
            putStringArray(
                ContentResolver.QUERY_ARG_SQL_SELECTION_ARGS,
                arrayOf(firstSecondAfter(onSince).toString())
            )
        }
        val cursor = contentResolver.query(uri, arrayOf(MediaStore.MediaColumns._ID), query, null)
            ?: throw IOException("MediaStore did not answer for $uri")
        return cursor.use { it.moveToFirst() }
    }

    /**
     * Whether the item at [uri] has a signature: embedded, in a sidecar, or
     * in the private store. Signature data with an empty list is none.
     * The two reads fail apart, so an unreadable path does not hide a
     * signature the read through the resolver finds.
     */
    private fun carriesSignature(uri: Uri): Boolean {
        fun isSigned(read: () -> ContentAuthenticityData?): Boolean = try {
            read()?.signatures.orEmpty().isNotEmpty()
        } catch (e: Exception) {
            // Unreadable is not signed; signing it reports what is wrong.
            Log.w(TAG, "Cannot check $uri for a signature: ${e.javaClass.simpleName}")
            false
        }
        return isSigned { getFilePathFromUri(uri).path?.let(XmpMetadataHelper::readSignature) } ||
            isSigned { XmpMetadataHelper.readSignatureFromUri(contentResolver, uri, contentResolver.getType(uri)) }
    }

    /** The database row of the key [keyId]. */
    private suspend fun signingKey(keyId: String) = XKeyDatabase.getInstance(this).keyDao().getByKeyId(keyId)

    /**
     * Signs one capture. [AutoSignQueue.Outcome.SKIPPED] when its type is
     * switched off, it counts as deleted or its content already has a
     * signature ([hasSignatureFor]); [AutoSignQueue.Outcome.RETRY] when
     * there is no key, its row is not visible yet or the content could not
     * be read yet (a pending capture throws). Signature data that cannot be
     * read is left alone and audited as a failure. [capture] is its entry in
     * [unfinished], null for a URI that is no item.
     */
    private suspend fun signNewMedia(uri: Uri, type: CaptureType, capture: Unfinished?): AutoSignQueue.Outcome {
        val uriString = uri.toString()
        val settings = settingsRepository.getSettings()
        if (!type.isOn(settings)) return AutoSignQueue.Outcome.SKIPPED

        val keyId = settings.signingKeyId ?: return AutoSignQueue.Outcome.RETRY

        val db = XKeyDatabase.getInstance(this@MediaSigningService)
        val keyEntity = signingKey(keyId) ?: run {
            Log.w(TAG, "Signing key not found: $keyId")
            return AutoSignQueue.Outcome.RETRY
        }

        // The path decides where the signature goes, and so which hash it
        // must carry; without one the content type decides, and a write
        // the app is refused goes to the private store.
        val row = getFilePathFromUri(uri)
        // Without full access MediaStore hides rows that are there. With it,
        // it still hides one its owner is writing, so no row is no proof that
        // the item was deleted until it has been missing for long.
        val missing = row.missing && MediaAccess.access(this, type) == MediaAccess.Level.FULL
        capture?.missing = missing
        if (missing) {
            return if (capture == null || capture.isDeleted(clock())) AutoSignQueue.Outcome.SKIPPED
            else AutoSignQueue.Outcome.RETRY
        }
        val filePath = row.path
        val hashType = if (filePath != null) AutoSignHash.hashTypeForPath(filePath) else contentResolver.getType(uri)
        // A non-JPEG row with no path yet is retried once the row has its path.
        if (filePath == null && !MediaHasher.isJpeg(hashType)) return AutoSignQueue.Outcome.RETRY

        // Hash the media content
        val contentHash = try {
            AutoSignHash.contentHashUri(contentResolver, uri, mimeType = hashType)
        } catch (e: AutoSignHash.TooLargeException) {
            // Refused, not failed: record it once so a repeated
            // MediaStore event does not audit it again.
            Log.w(TAG, "Not auto-signing $uri: ${e.message}")
            AuditLogger.logKeyUsed(
                keyId = keyId,
                keyLabel = keyEntity.label,
                keyType = keyEntity.keyType,
                operation = "media_auto_sign",
                success = false,
                errorMessage = e.message
            )
            return AutoSignQueue.Outcome.DONE
        }

        // From here a failure is audited and the capture is done: retrying
        // on every later MediaStore event would fail the same way, and a
        // log line alone leaves the user believing the capture is signed.
        fun failed(e: Exception): AutoSignQueue.Outcome {
            Log.w(TAG, "Auto-signing $uri failed: ${e.javaClass.simpleName}")
            AuditLogger.logKeyUsed(
                keyId = keyId,
                keyLabel = keyEntity.label,
                keyType = keyEntity.keyType,
                operation = "media_auto_sign",
                success = false,
                errorMessage = e.javaClass.simpleName
            )
            return AutoSignQueue.Outcome.DONE
        }

        // Signing replaces what is there, co-signatures included.
        try {
            if (hasSignatureFor(contentHash, uri, filePath, hashType)) return AutoSignQueue.Outcome.SKIPPED
        } catch (e: kotlinx.coroutines.CancellationException) {
            throw e
        } catch (e: Exception) {
            return failed(e)
        }

        val where = try {
            // Under the material-use lock and its deleted-key recheck (#255 review).
            val data = com.automatethethings.xkey.storage.KeyPolicyStore.of(db, keystoreManager)
                .withUsableKey(keyId, com.automatethethings.xkey.crypto.UserKeyKind.GENERAL) { permit ->
                    signContentHash(keyId, keyEntity, contentHash, permit)
                }
            // Asked again with the write: while the key was used, a copy of this
            // capture may have been signed into the private store and co-signed.
            XmpMetadataHelper.withContentLock(contentHash) {
                if (hasSignatureFor(contentHash, uri, filePath, hashType)) null
                else XmpMetadataHelper.persistSignature(data) { writeIntoMedia(uri, filePath, hashType, data) }
            } ?: return AutoSignQueue.Outcome.SKIPPED
        } catch (e: kotlinx.coroutines.CancellationException) {
            throw e
        } catch (e: Exception) {
            return failed(e)
        }

        AuditLogger.logMediaAutoSigned(keyId, keyEntity.label, uriString)
        Log.i(TAG, "Auto-signed ${type.name.lowercase()} ($where): $uri")
        return AutoSignQueue.Outcome.DONE
    }

    /**
     * Whether the item at [uri] already has a signature for [contentHash]:
     * at [filePath], in the JPEG behind [uri] or in the private store. It
     * asks whether signature data is there, not whether it verifies. Data
     * with an empty list or for other content (the file was edited after
     * signing) does not count. Throws when no place has one and a place
     * holds signature data that cannot be read.
     */
    private fun hasSignatureFor(contentHash: String, uri: Uri, filePath: String?, hashType: String?): Boolean {
        fun matching(data: ContentAuthenticityData?): ContentAuthenticityData? =
            data?.takeIf { it.signatures.isNotEmpty() && it.contentHash.equals(contentHash, ignoreCase = true) }

        fun matchingIn(read: () -> ContentAuthenticityData?): ContentAuthenticityData? = try {
            matching(read())
        } catch (e: Exception) {
            if (saysNotOpenToApp(e)) null else throw e
        }

        return XmpMetadataHelper.firstFound(
            {
                filePath?.let { path ->
                    matchingIn {
                        try {
                            XmpMetadataHelper.readSignature(path)
                        } catch (e: IOException) {
                            // A directory in the sidecar's place holds no signature data.
                            if (File(XmpMetadataHelper.getSidecarPath(path)).isDirectory) null else throw e
                        }
                    }
                }
            },
            {
                // The path may not be readable where the URI is. Other types have nothing at the URI.
                if (!MediaHasher.isJpeg(hashType)) null
                else matchingIn { XmpMetadataHelper.readSignatureFromUri(contentResolver, uri, hashType) }
            },
            // The reads above stop at the first data they find, which may be for other content.
            { matchingIn { XmpMetadataHelper.privateStore?.get(contentHash) } }
        ) != null
    }

    /**
     * Whether [e] says that a file is not there or not open to the app, as
     * other apps' files are by path on Android 10. That is no sign of
     * signature data, and a write to it is refused too.
     */
    private fun saysNotOpenToApp(e: Exception): Boolean =
        e is java.io.FileNotFoundException || e is java.nio.file.NoSuchFileException ||
            e is java.nio.file.AccessDeniedException || e is SecurityException

    /**
     * The signature data for [contentHash] under the configured key. The key
     * fingerprinted and the key signed with are one lookup: the public key
     * under the alias the signature is made with.
     */
    private suspend fun signContentHash(
        keyId: String,
        keyEntity: com.automatethethings.xkey.storage.entity.KeyEntity,
        contentHash: String,
        permit: com.automatethethings.xkey.crypto.KeyUsePermit
    ): ContentAuthenticityData {
        val hashBytes = contentHash.chunked(2).map { it.toInt(16).toByte() }.toByteArray()
        val alias = KeystoreManager.generalKeyAlias(keyId)
        val pubKeyDer = keystoreManager.publicKeyDERAt(alias, permit)
            ?: throw com.automatethethings.xkey.crypto.KeyNotFoundException(keyId)
        val signature = keystoreManager.signApproved(
            alias,
            pubKeyDer,
            hashBytes,
            KeystoreManager.jcaSignatureAlgorithm(keyEntity.algorithm)
        )
        val entry = SignatureEntry(
            keyFingerprint = MediaHasher.hashBytes(pubKeyDer),
            signerName = keyEntity.label,
            algorithm = keyEntity.algorithm,
            value = android.util.Base64.encodeToString(signature, android.util.Base64.NO_WRAP),
            timestamp = Instant.now().toString(),
            role = SignerRole.CREATOR
        )
        return ContentAuthenticityData(contentHash = contentHash, signatures = listOf(entry))
    }

    /**
     * Writes [data] into the capture itself: at [filePath] when there is one
     * (embedded in a JPEG, a sidecar otherwise), else a JPEG through the
     * ContentResolver. On API 30+ another app's capture refuses the write
     * (EACCES, SecurityException), and [XmpMetadataHelper.persistSignature]
     * keeps the signature privately.
     */
    private fun writeIntoMedia(uri: Uri, filePath: String?, hashType: String?, data: ContentAuthenticityData) {
        if (filePath != null) {
            XmpMetadataHelper.writeSignature(filePath, data)
        } else if (MediaHasher.isJpeg(hashType)) {
            XmpMetadataHelper.writeSignature(contentResolver, uri, data)
        } else {
            throw java.io.FileNotFoundException("no file path for $uri")
        }
    }

    /** The file [path] of an item, if it has one; [missing] when MediaStore answered that there is no such item. */
    private class MediaRow(val path: String?, val missing: Boolean = false)

    private fun getFilePathFromUri(uri: Uri): MediaRow {
        // Query MediaStore for DATA column (file path)
        try {
            @Suppress("DEPRECATION")
            val projection = arrayOf(MediaStore.MediaColumns.DATA)
            contentResolver.query(uri, projection, null, null, null)?.use { cursor ->
                if (!cursor.moveToFirst()) return MediaRow(path = null, missing = true)
                val columnIndex = cursor.getColumnIndexOrThrow(MediaStore.MediaColumns.DATA)
                return MediaRow(cursor.getString(columnIndex))
            }
        } catch (_: Exception) {}
        // No answer says nothing about the item.
        return MediaRow(path = null)
    }

    private fun buildNotification(): Notification {
        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setContentTitle(getString(R.string.media_signing_notification_title))
            .setContentText(getString(R.string.media_signing_notification_text))
            .setSmallIcon(R.drawable.ic_launcher_foreground)
            .setContentIntent(launchIntent(this))
            .setOngoing(true)
            .build()
    }

    private fun acquireWakeLock() {
        val powerManager = getSystemService(POWER_SERVICE) as PowerManager
        wakeLock = powerManager.newWakeLock(
            PowerManager.PARTIAL_WAKE_LOCK,
            WAKE_LOCK_TAG
        ).apply {
            acquire(10 * 60 * 1000L) // 10 minutes max
        }
    }

    private fun releaseWakeLock() {
        wakeLock?.let {
            if (it.isHeld) it.release()
        }
        wakeLock = null
    }
}
