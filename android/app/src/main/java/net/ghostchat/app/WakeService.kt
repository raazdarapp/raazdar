package net.ghostchat.app

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.media.AudioAttributes
import android.media.RingtoneManager
import android.net.ConnectivityManager
import android.net.Network
import android.os.Build
import android.os.IBinder
import android.os.PowerManager
import java.io.BufferedReader
import java.io.InputStreamReader
import java.net.HttpURLConnection
import java.net.URL

/**
 * "Ring when Raazdar is closed", without Google.
 *
 * The app keeps one quiet connection open to the Raazdar server (GET /api/wake/<secret>). When a call or a
 * message is waiting and the app isn't open, the server writes a single word down it: "call" or "msg".
 * Nothing else ever travels on it: no name, no ID, no text. The phone then rings (a full-screen call notice)
 * or shows "New message". Opening the app fetches the sealed messages as usual.
 *
 * Off while "Hide my IP" is on, because this connection doesn't go through Tor.
 */
class WakeService : Service() {
    @Volatile private var running = false
    @Volatile private var conn: HttpURLConnection? = null
    private var worker: Thread? = null
    private val lock = Object()
    private var netCb: ConnectivityManager.NetworkCallback? = null

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onCreate() {
        super.onCreate()
        channels(this)
        val n = Notification.Builder(this, CH_BG)
            .setSmallIcon(R.drawable.ic_stat_rz)
            .setContentTitle("Ready for calls")
            .setContentText("Raazdar can ring when it's closed. You can hide this notice.")
            .setContentIntent(openApp(this, ""))
            .setOngoing(true)
            .setShowWhen(false)
            .build()
        if (Build.VERSION.SDK_INT >= 34) startForeground(ID_BG, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        else startForeground(ID_BG, n)
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (url(this).isEmpty()) { stopSelf(); return START_NOT_STICKY }
        if (!running) {
            running = true
            worker = Thread { loop() }.apply { isDaemon = true; start() }
            try {
                val cm = getSystemService(ConnectivityManager::class.java)
                val cb = object : ConnectivityManager.NetworkCallback() {
                    override fun onAvailable(network: Network) { kick() } // reconnect at once when the phone gets a network back
                }
                cm.registerDefaultNetworkCallback(cb); netCb = cb
            } catch (_: Exception) { }
        } else kick()
        return START_STICKY
    }

    override fun onDestroy() {
        running = false
        try { conn?.disconnect() } catch (_: Exception) { }
        try { netCb?.let { getSystemService(ConnectivityManager::class.java).unregisterNetworkCallback(it) } } catch (_: Exception) { }
        kick()
        super.onDestroy()
    }

    private fun kick() { synchronized(lock) { lock.notifyAll() } }
    private fun nap(ms: Long) { synchronized(lock) { try { lock.wait(ms) } catch (_: InterruptedException) { } } }

    private fun loop() {
        var backoff = 5_000L
        while (running) {
            val u = url(this)
            if (u.isEmpty()) { stopSelf(); return }
            val started = System.currentTimeMillis()
            var gone = false
            try {
                val c = URL(u).openConnection() as HttpURLConnection
                conn = c
                c.connectTimeout = 20_000
                c.readTimeout = 120_000 // the server says something every 45 s; silence means the line is dead
                c.useCaches = false
                c.setRequestProperty("Accept", "text/event-stream")
                c.setRequestProperty("Cache-Control", "no-store")
                when (c.responseCode) {
                    200 -> BufferedReader(InputStreamReader(c.inputStream, Charsets.UTF_8)).use { r ->
                        while (running) {
                            val line = r.readLine() ?: break
                            when (line.trim()) {
                                "data: call" -> event("call")
                                "data: msg" -> event("msg")
                            }
                        }
                    }
                    404 -> gone = true // the server doesn't know this phone any more; the app registers again when opened
                }
                c.disconnect()
            } catch (_: Exception) { }
            conn = null
            if (!running) return
            if (System.currentTimeMillis() - started > 60_000) backoff = 5_000L // it was working: retry quickly
            nap(if (gone) 15 * 60_000L else backoff)
            backoff = (backoff * 2).coerceAtMost(5 * 60_000L)
        }
    }

    private fun event(what: String) {
        val pm = getSystemService(PowerManager::class.java)
        val wl = pm?.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "raazdar:wake")
        try {
            wl?.acquire(10_000)
            if (what == "call") showCall(this) else showMessage(this)
        } finally { try { if (wl?.isHeld == true) wl.release() } catch (_: Exception) { } }
    }

    companion object {
        const val CH_BG = "rz_ready"
        const val CH_CALL = "rz_calls"
        const val CH_MSG = "rz_msgs"
        const val ID_BG = 41
        const val ID_CALL = 42
        const val ID_MSG = 43
        const val EXTRA = "rz_wake"
        const val ACTION_DECLINE = "app.raazdar.DECLINE"
        private val urlRe = Regex("^https://[A-Za-z0-9.-]+(:\\d+)?/api/wake/[A-Za-z0-9_-]{32,64}$")

        /** The connection's address, or "" when it's off. Always off while "Hide my IP" (Tor) is on. */
        fun url(ctx: Context): String {
            val p = ctx.getSharedPreferences("gc", Context.MODE_PRIVATE)
            return if (p.getBoolean("tor", false)) "" else p.getString("wake_url", "") ?: ""
        }

        fun turnOn(ctx: Context, u: String): Boolean {
            if (!urlRe.matches(u)) return false
            ctx.getSharedPreferences("gc", Context.MODE_PRIVATE).edit().putString("wake_url", u).apply()
            start(ctx); return true
        }

        fun turnOff(ctx: Context) {
            ctx.getSharedPreferences("gc", Context.MODE_PRIVATE).edit().remove("wake_url").apply()
            try { ctx.stopService(Intent(ctx, WakeService::class.java)) } catch (_: Exception) { }
            clear(ctx)
        }

        fun start(ctx: Context) {
            if (url(ctx).isEmpty()) { try { ctx.stopService(Intent(ctx, WakeService::class.java)) } catch (_: Exception) { }; return }
            try {
                val i = Intent(ctx, WakeService::class.java)
                if (Build.VERSION.SDK_INT >= 26) ctx.startForegroundService(i) else ctx.startService(i)
            } catch (_: Exception) { } // e.g. not allowed from the background right now; the app starts it when opened
        }

        /** Stops the ringing and removes the call / message notices (the app is open now). */
        fun clear(ctx: Context) {
            val nm = ctx.getSystemService(NotificationManager::class.java) ?: return
            nm.cancel(ID_CALL); nm.cancel(ID_MSG)
        }

        fun channels(ctx: Context) {
            val nm = ctx.getSystemService(NotificationManager::class.java) ?: return
            if (Build.VERSION.SDK_INT < 26) return
            nm.createNotificationChannel(NotificationChannel(CH_BG, "Ready for calls (can be hidden)", NotificationManager.IMPORTANCE_MIN).apply {
                description = "Raazdar keeps a private connection so calls can ring while it's closed."
                setShowBadge(false)
            })
            nm.createNotificationChannel(NotificationChannel(CH_CALL, "Incoming calls", NotificationManager.IMPORTANCE_HIGH).apply {
                description = "Rings when someone calls you on Raazdar."
                val tone = RingtoneManager.getActualDefaultRingtoneUri(ctx, RingtoneManager.TYPE_RINGTONE) ?: RingtoneManager.getDefaultUri(RingtoneManager.TYPE_RINGTONE)
                setSound(tone, AudioAttributes.Builder().setUsage(AudioAttributes.USAGE_NOTIFICATION_RINGTONE).setContentType(AudioAttributes.CONTENT_TYPE_SONIFICATION).build())
                enableVibration(true); vibrationPattern = longArrayOf(0, 600, 400, 600, 1400)
                lockscreenVisibility = Notification.VISIBILITY_PUBLIC
                setBypassDnd(false)
            })
            nm.createNotificationChannel(NotificationChannel(CH_MSG, "New messages", NotificationManager.IMPORTANCE_HIGH).apply {
                description = "Says only “New message”. Never a name or the text."
                lockscreenVisibility = Notification.VISIBILITY_PUBLIC
            })
        }

        fun openApp(ctx: Context, what: String): PendingIntent {
            val i = Intent(ctx, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP)
            if (what.isNotEmpty()) i.putExtra(EXTRA, what)
            val code = when (what) { "answer" -> 2; "call" -> 1; "msg" -> 3; else -> 0 }
            return PendingIntent.getActivity(ctx, code, i, PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
        }

        fun showCall(ctx: Context) {
            channels(ctx)
            val nm = ctx.getSystemService(NotificationManager::class.java) ?: return
            val decline = PendingIntent.getBroadcast(ctx, 4, Intent(ctx, DeclineReceiver::class.java).setAction(ACTION_DECLINE), PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
            val b = Notification.Builder(ctx, CH_CALL)
                .setSmallIcon(R.drawable.ic_stat_rz)
                .setContentTitle("Incoming Raazdar call")
                .setContentText("Tap Answer to open Raazdar")
                .setCategory(Notification.CATEGORY_CALL)
                .setVisibility(Notification.VISIBILITY_PUBLIC)
                .setContentIntent(openApp(ctx, "call"))
                .setFullScreenIntent(openApp(ctx, "call"), true)
                .setOngoing(true)
                .setAutoCancel(true)
                .setTimeoutAfter(45_000) // the caller gives up after 45 s
                .addAction(Notification.Action.Builder(null, "Decline", decline).build())
                .addAction(Notification.Action.Builder(null, "Answer", openApp(ctx, "answer")).build())
            val n = b.build()
            n.flags = n.flags or Notification.FLAG_INSISTENT // keep ringing until answered, declined or timed out
            nm.notify(ID_CALL, n)
        }

        fun showMessage(ctx: Context) {
            channels(ctx)
            val nm = ctx.getSystemService(NotificationManager::class.java) ?: return
            nm.notify(ID_MSG, Notification.Builder(ctx, CH_MSG)
                .setSmallIcon(R.drawable.ic_stat_rz)
                .setContentTitle("New message")
                .setContentText("Open Raazdar to read it")
                .setCategory(Notification.CATEGORY_MESSAGE)
                .setVisibility(Notification.VISIBILITY_PUBLIC)
                .setContentIntent(openApp(ctx, "msg"))
                .setAutoCancel(true)
                .build())
        }
    }
}

/** Starts the connection again after the phone restarts or Raazdar is updated; "Decline" on the call notice. */
class WakeReceiver : BroadcastReceiver() {
    override fun onReceive(ctx: Context, intent: Intent) {
        when (intent.action) {
            Intent.ACTION_BOOT_COMPLETED, Intent.ACTION_MY_PACKAGE_REPLACED -> WakeService.start(ctx)
        }
    }
}

/** "Decline" on the incoming-call notice. Not exported (security fix, Dec 2026): the boot receiver above must be
 *  exported, so any app could send it "decline" and silently reject Raazdar calls. Only our own notice reaches this one. */
class DeclineReceiver : BroadcastReceiver() {
    override fun onReceive(ctx: Context, intent: Intent) {
        if (intent.action == WakeService.ACTION_DECLINE) WakeService.clear(ctx)
    }
}
