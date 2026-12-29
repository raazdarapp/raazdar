package net.ghostchat.app

import android.Manifest
import android.annotation.SuppressLint
import android.app.Activity
import android.app.ActivityManager
import android.bluetooth.BluetoothAdapter
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.media.AudioDeviceInfo
import android.media.AudioManager
import android.os.PowerManager
import android.os.Bundle
import android.view.View
import android.view.WindowManager
import android.view.inputmethod.EditorInfo
import android.view.inputmethod.InputConnection
import android.content.Context
import android.webkit.CookieManager
import android.webkit.PermissionRequest
import android.webkit.ValueCallback
import android.webkit.WebChromeClient
import android.webkit.WebResourceRequest
import android.webkit.WebResourceResponse
import android.webkit.WebSettings
import android.webkit.WebStorage
import android.webkit.WebView
import android.webkit.WebViewClient
import androidx.webkit.WebViewAssetLoader
import org.json.JSONObject
import org.json.JSONArray
import android.provider.Settings
import java.io.IOException

/**
 * Raazdar for Android.
 *  - The whole app (HTML/JS/crypto) is bundled inside the APK and served from a private
 *    in-app address, so its code is never downloaded from the server.
 *  - FLAG_SECURE blocks screenshots, screen recording and casting, and blanks the
 *    app in the recent-apps switcher.
 */
class MainActivity : Activity() {
    lateinit var web: WebView
    lateinit var mesh: Mesh
    lateinit var tor: Tor
    lateinit var bio: Bio
    lateinit var ota: Ota
    private var fileCallback: ValueCallback<Array<Uri>>? = null
    private var pendingMic: PermissionRequest? = null
    private var pendingRes: Array<String> = arrayOf()
    private var pendingMeshId: String? = null

    @SuppressLint("SetJavaScriptEnabled")
    // ---- "Share to Raazdar" (e.g. WhatsApp → Export chat → Raazdar) ----
    // The files are read here and handed to the app when it asks (it may be locked first). Nothing is uploaded.
    @Volatile var pendingShare: String? = null

    fun takeShare(): String { val s = pendingShare ?: ""; pendingShare = null; return s }

    // ---- Raazdar links and QR codes (raazdar.app/app?add=ID) open here instead of the browser ----
    @Volatile var pendingLink: String? = null
    fun takeLink(): String { val s = pendingLink ?: ""; pendingLink = null; return s }
    private fun handleLink(intent: android.content.Intent?): Boolean {
        if (intent == null) return false
        val d = intent.data ?: return false
        if (intent.action != android.content.Intent.ACTION_VIEW || d.scheme != "https" || d.host != "raazdar.app" || d.path != "/app") return false
        val o = JSONObject()
        val add = d.getQueryParameter("add") ?: ""
        if (Regex("^[A-Za-z0-9]{4,40}$").matches(add)) o.put("add", add)
        // Raazdar Work: a firm setup link (#setup=…) or a team join link (#team=…); the app checks them itself
        val frag = d.encodedFragment ?: ""
        Regex("(?:^|&)setup=([A-Za-z0-9_-]{20,3000})").find(frag)?.let { o.put("setup", it.groupValues[1]) }
        Regex("(?:^|&)team=([A-Za-z0-9_-]{20,1000})").find(frag)?.let { o.put("team", it.groupValues[1]) }
        Regex("(?:^|&)grp=([A-Za-z0-9_-]{20,1000})").find(frag)?.let { o.put("grp", it.groupValues[1]) } // group invite link
        if (o.length() == 0) return false
        pendingLink = o.toString(); return true
    }

    // ---- "Ring when closed": which notice opened the app ("call", "answer" or "msg") ----
    @Volatile var pendingWake: String? = null
    fun takeWake(): String { val s = pendingWake ?: ""; pendingWake = null; return s }
    private fun handleWake(intent: android.content.Intent?) {
        if (intent == null) return
        val w = intent.getStringExtra(WakeService.EXTRA) ?: return
        intent.removeExtra(WakeService.EXTRA)
        // Only our own notification may say "answer": it targets MainActivity itself, which other apps and web links
        // can't reach (they arrive through the exported aliases, LinkTarget/ShareTarget/LauncherGhost). RZ-19F12E, RZ-CB3DE9
        if (intent.component?.className != MainActivity::class.java.name) return
        if (w != "call" && w != "answer" && w != "msg") return
        pendingWake = w
        if (w != "msg" && Build.VERSION.SDK_INT >= 27) { setShowWhenLocked(true); setTurnScreenOn(true) } // answer from the lock screen
    }
    fun wakeOn(url: String): Boolean {
        val ok = WakeService.turnOn(this, url)
        if (ok && Build.VERSION.SDK_INT >= 33 && checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED)
            runOnUiThread { requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), REQ_NOTIF) }
        return ok
    }
    fun wakeState(): String {
        val nm = getSystemService(android.app.NotificationManager::class.java)
        val pm = getSystemService(Context.POWER_SERVICE) as PowerManager
        return JSONObject()
            .put("on", WakeService.url(this).isNotEmpty())
            .put("notif", nm?.areNotificationsEnabled() ?: false)
            .put("battery", pm.isIgnoringBatteryOptimizations(packageName))
            .put("fullscreen", if (Build.VERSION.SDK_INT >= 34) nm?.canUseFullScreenIntent() ?: false else true)
            .toString()
    }
    /** "Don't let Android put Raazdar to sleep": without this, many phones cut the connection after a while. */
    fun wakeBattery() {
        try {
            val i = if (checkSelfPermission(Manifest.permission.REQUEST_IGNORE_BATTERY_OPTIMIZATIONS) == PackageManager.PERMISSION_GRANTED)
                android.content.Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS, Uri.parse("package:$packageName"))
            else android.content.Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS)
            startActivity(i)
        } catch (e: Exception) { try { startActivity(android.content.Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS)) } catch (_: Exception) { } }
    }
    /** Android 14+: "full-screen notifications" lets a call show over the lock screen. */
    fun wakeFullScreen() {
        try {
            if (Build.VERSION.SDK_INT >= 34) startActivity(android.content.Intent(Settings.ACTION_MANAGE_APP_USE_FULL_SCREEN_INTENT, Uri.parse("package:$packageName")))
            else startActivity(android.content.Intent(Settings.ACTION_APP_NOTIFICATION_SETTINGS).putExtra(Settings.EXTRA_APP_PACKAGE, packageName))
        } catch (e: Exception) { }
    }
    /** A call arrived while Raazdar is open but in the background: show the same ringing notice. */
    fun callNote(on: Boolean) {
        if (on) { if (!hasWindowFocus() || !isResumedNow) WakeService.showCall(this) } else WakeService.clear(this)
    }
    @Volatile private var isResumedNow = false

    private fun handleShare(intent: android.content.Intent?) {
        if (intent == null || (intent.action != android.content.Intent.ACTION_SEND && intent.action != android.content.Intent.ACTION_SEND_MULTIPLE)) return
        Thread {
            try {
                val uris = ArrayList<Uri>()
                if (intent.action == android.content.Intent.ACTION_SEND) {
                    @Suppress("DEPRECATION") val one: Uri? = intent.getParcelableExtra(android.content.Intent.EXTRA_STREAM)
                    if (one != null) uris.add(one)
                } else {
                    @Suppress("DEPRECATION") val many: ArrayList<Uri>? = intent.getParcelableArrayListExtra(android.content.Intent.EXTRA_STREAM)
                    if (many != null) uris.addAll(many)
                }
                val files = org.json.JSONArray(); var total = 0L
                // the chat text first, then media, until 40 MB
                val sorted = uris.sortedBy { if ((nameOf(it) ?: "").endsWith(".txt", true)) 0 else 1 }
                for (u in sorted.take(400)) {
                    // Security fix (Dec 2026): another app could "share" a file:// path or a content:// address that
                    // points into Raazdar's own private storage (vault, keys), and we'd read it with our permissions.
                    // Only content:// from other apps, and never more than the 40 MB budget (a huge file used to crash us).
                    if (u.scheme != "content") continue
                    val auth = u.authority ?: continue
                    if (auth == packageName || auth.startsWith("$packageName.")) continue
                    val name = nameOf(u) ?: "file"
                    val bytes = contentResolver.openInputStream(u)?.use { ins ->
                        val out = java.io.ByteArrayOutputStream(); val buf = ByteArray(64 * 1024); var n = 0L; var tooBig = false
                        while (true) { val r = ins.read(buf); if (r < 0) break; n += r; if (n > 40L * 1024 * 1024) { tooBig = true; break }; out.write(buf, 0, r) }
                        if (tooBig) null else out.toByteArray()
                    } ?: continue
                    if (total + bytes.size > 40L * 1024 * 1024 && files.length() > 0) continue
                    total += bytes.size
                    files.put(org.json.JSONObject().put("name", name).put("b64", android.util.Base64.encodeToString(bytes, android.util.Base64.NO_WRAP)))
                }
                val text = intent.getStringExtra(android.content.Intent.EXTRA_TEXT) ?: ""
                if (files.length() == 0 && text.isEmpty()) return@Thread
                pendingShare = org.json.JSONObject().put("files", files).put("text", text).toString()
                runOnUiThread { if (::web.isInitialized) web.evaluateJavascript("window.onShareIn&&onShareIn()", null) }
            } catch (e: Exception) { }
        }.start()
    }

    private fun nameOf(u: Uri): String? {
        var n: String? = null
        try {
            contentResolver.query(u, arrayOf(android.provider.OpenableColumns.DISPLAY_NAME), null, null, null)?.use { c -> if (c.moveToFirst()) n = c.getString(0) }
        } catch (e: Exception) { }
        return n ?: u.lastPathSegment
    }

    /** Web pages, WhatsApp (wa.me), e-mail and phone links open in the right app. Nothing else is allowed. */
    fun openExternal(url: String) {
        try {
            val u = Uri.parse(url)
            if (u.scheme !in setOf("https", "http", "mailto", "tel")) return
            startActivity(android.content.Intent(android.content.Intent.ACTION_VIEW, u).addFlags(android.content.Intent.FLAG_ACTIVITY_NEW_TASK))
        } catch (e: Exception) { }
    }

    /** Android's own share sheet (WhatsApp, SMS, Telegram, e-mail…). */
    fun shareText(text: String) {
        try {
            val i = android.content.Intent(android.content.Intent.ACTION_SEND).setType("text/plain").putExtra(android.content.Intent.EXTRA_TEXT, text)
            startActivity(android.content.Intent.createChooser(i, "Invite with").addFlags(android.content.Intent.FLAG_ACTIVITY_NEW_TASK))
        } catch (e: Exception) { }
    }

    /** The calculator disguise was retired: make sure the home screen shows the normal Raazdar icon and name. */
    fun restoreIcon() {
        try {
            getSharedPreferences("gc", MODE_PRIVATE).edit().remove("disguise").apply()
            val pm = packageManager
            val ghost = android.content.ComponentName(this, "net.ghostchat.app.LauncherGhost")
            val old = android.content.ComponentName(this, "net.ghostchat.app.LauncherCalc")
            if (pm.getComponentEnabledSetting(ghost) == android.content.pm.PackageManager.COMPONENT_ENABLED_STATE_DISABLED)
                pm.setComponentEnabledSetting(ghost, android.content.pm.PackageManager.COMPONENT_ENABLED_STATE_ENABLED, android.content.pm.PackageManager.DONT_KILL_APP)
            if (pm.getComponentEnabledSetting(old) == android.content.pm.PackageManager.COMPONENT_ENABLED_STATE_ENABLED)
                pm.setComponentEnabledSetting(old, android.content.pm.PackageManager.COMPONENT_ENABLED_STATE_DISABLED, android.content.pm.PackageManager.DONT_KILL_APP)
        } catch (e: Exception) { }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        restoreIcon()
        handleShare(intent); handleLink(intent); handleWake(intent)
        WakeService.start(this) // "Ring when closed": make sure the quiet connection is running
        ota = Ota(this); ota.boot() // signed instant updates: use a verified newer version if one was downloaded
        window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)
        WebView.setWebContentsDebuggingEnabled(false)

        val loader = WebViewAssetLoader.Builder()
            .setDomain(HOST)
            .addPathHandler("/", WebViewAssetLoader.PathHandler { path -> asset(path) })
            .build()

        web = SecureWebView(this)
        web.filterTouchesWhenObscured = true // ignore taps while another app draws over us (tapjacking, VAPT fix A3)
        // Android 15+ draws apps edge to edge (behind the status bar, navigation bar and keyboard).
        // Pad a frame by those areas so the chat never hides under them; the keyboard inset also
        // replaces the old "adjustResize" behaviour.
        val frame = android.widget.FrameLayout(this)
        frame.setBackgroundColor(0xFF121114.toInt())
        frame.addView(web, android.widget.FrameLayout.LayoutParams(-1, -1))
        frame.setOnApplyWindowInsetsListener { v, insets ->
            if (Build.VERSION.SDK_INT >= 30) {
                val t = android.view.WindowInsets.Type.systemBars() or android.view.WindowInsets.Type.ime() or android.view.WindowInsets.Type.displayCutout()
                val i = insets.getInsets(t)
                v.setPadding(i.left, i.top, i.right, i.bottom)
                android.view.WindowInsets.CONSUMED
            } else insets
        }
        setContentView(frame)
        web.settings.apply {
            mediaPlaybackRequiresUserGesture = false  // lets the other person's call audio play without an extra tap
            javaScriptEnabled = true
            domStorageEnabled = true
            allowFileAccess = false
            allowContentAccess = false
            // the page is on the in-app https address; the server is a plain-http .onion (encrypted by Tor)
            mixedContentMode = WebSettings.MIXED_CONTENT_ALWAYS_ALLOW
            setSupportMultipleWindows(false)
            javaScriptCanOpenWindowsAutomatically = false
        }
        web.webViewClient = object : WebViewClient() {
            override fun shouldInterceptRequest(view: WebView, request: WebResourceRequest): WebResourceResponse? =
                if (request.url.host == HOST) loader.shouldInterceptRequest(request.url) else null

            // never navigate away from the bundled app
            // (web pages and WhatsApp links open in their own app instead)
            override fun shouldOverrideUrlLoading(view: WebView, request: WebResourceRequest): Boolean {
                if (request.url.host == HOST) return false
                if (request.isForMainFrame) openExternal(request.url.toString())
                return true
            }
        }
        web.webChromeClient = object : WebChromeClient() {
            // voice messages: the microphone only, and only after Android's own permission prompt
            override fun onPermissionRequest(request: PermissionRequest) {
                runOnUiThread {
                    val res = request.resources.filter { it == PermissionRequest.RESOURCE_AUDIO_CAPTURE || it == PermissionRequest.RESOURCE_VIDEO_CAPTURE }
                    if (request.origin.host != HOST || res.isEmpty()) { request.deny(); return@runOnUiThread }
                    val need = res.map { if (it == PermissionRequest.RESOURCE_VIDEO_CAPTURE) Manifest.permission.CAMERA else Manifest.permission.RECORD_AUDIO }
                        .filter { checkSelfPermission(it) != PackageManager.PERMISSION_GRANTED }
                    if (need.isEmpty()) request.grant(res.toTypedArray())
                    else {
                        // remember that Android was asked, so a later refusal can be told apart from "never asked"
                        getSharedPreferences("gc", MODE_PRIVATE).edit().apply { need.forEach { putBoolean("asked_$it", true) } }.apply()
                        pendingMic = request; pendingRes = res.toTypedArray(); requestPermissions(need.toTypedArray(), REQ_MIC)
                    }
                }
            }
            override fun onShowFileChooser(view: WebView, cb: ValueCallback<Array<Uri>>, params: FileChooserParams): Boolean {
                fileCallback?.onReceiveValue(null)
                fileCallback = cb
                return try {
                    startActivityForResult(params.createIntent(), REQ_FILE); true
                } catch (e: Exception) {
                    fileCallback = null; false
                }
            }
        }

        mesh = Mesh(this) { to, mid, env ->
            runOnUiThread {
                web.evaluateJavascript("window.ghostMeshReceive&&ghostMeshReceive(${q(to)},${q(mid)},${q(env)})", null)
            }
        }
        web.addJavascriptInterface(GhostBridge(this), "GhostNative")
        bio = Bio(this) { j -> web.post { web.evaluateJavascript("window.onBio&&onBio($j)", null) } }
        tor = Tor(this) { st -> web.evaluateJavascript("window.onTorStatus&&onTorStatus(${q(st)})", null) }
        // "Hide my IP" on: route everything through Tor (fail-closed) BEFORE the app makes any connection
        tor.boot { web.loadUrl("https://$HOST/index.html") }
    }

    /** Serves files from assets/www/ with a strict security policy: scripts may only come from the app itself. */
    private fun asset(path: String): WebResourceResponse? {
        val p = if (path.isEmpty()) "index.html" else path
        if (p.contains("..")) return null
        val mime = when (p.substringAfterLast('.', "")) {
            "html" -> "text/html"
            "js" -> "text/javascript"
            "css" -> "text/css"
            "svg" -> "image/svg+xml"
            "png" -> "image/png"
            "json", "webmanifest" -> "application/json"
            else -> "application/octet-stream"
        }
        return try {
            val stream = ota.file(p)?.inputStream() ?: assets.open("www/$p")
            WebResourceResponse(mime, "utf-8", stream).apply {
                responseHeaders = mapOf("Content-Security-Policy" to CSP, "Cache-Control" to "no-store", "Referrer-Policy" to "no-referrer")
            }
        } catch (e: IOException) {
            null
        }
    }

    // ---------- Bluetooth mesh ----------
    private fun btPerms(): Array<String> =
        if (Build.VERSION.SDK_INT >= 31) arrayOf(Manifest.permission.BLUETOOTH_SCAN, Manifest.permission.BLUETOOTH_CONNECT, Manifest.permission.BLUETOOTH_ADVERTISE)
        else arrayOf(Manifest.permission.ACCESS_FINE_LOCATION)

    fun startMesh(id: String) {
        val missing = btPerms().filter { checkSelfPermission(it) != PackageManager.PERMISSION_GRANTED }
        if (missing.isNotEmpty()) {
            pendingMeshId = id
            requestPermissions(missing.toTypedArray(), REQ_BT)
            return
        }
        mesh.start(id)
    }

    fun makeVisible() {
        try {
            startActivityForResult(Intent(BluetoothAdapter.ACTION_REQUEST_DISCOVERABLE).putExtra(BluetoothAdapter.EXTRA_DISCOVERABLE_DURATION, 300), REQ_VISIBLE)
        } catch (e: Exception) { }
    }

    // ---- call audio: earpiece by default for voice calls, like a normal phone call ----
    private var proxLock: PowerManager.WakeLock? = null
    // Incoming call: the phone's own ringtone and vibration, following its ring/vibrate/silent setting
    private var ringtone: android.media.Ringtone? = null
    fun ring(on: Boolean) {
        val am = getSystemService(Context.AUDIO_SERVICE) as AudioManager
        val vib = getSystemService(Context.VIBRATOR_SERVICE) as? android.os.Vibrator
        try { ringtone?.stop() } catch (_: Exception) {}
        ringtone = null
        try { vib?.cancel() } catch (_: Exception) {}
        if (!on) return
        if (am.ringerMode == AudioManager.RINGER_MODE_SILENT) return
        if (am.ringerMode == AudioManager.RINGER_MODE_NORMAL) {
            try {
                val uri = android.media.RingtoneManager.getActualDefaultRingtoneUri(this, android.media.RingtoneManager.TYPE_RINGTONE)
                    ?: android.media.RingtoneManager.getDefaultUri(android.media.RingtoneManager.TYPE_RINGTONE)
                ringtone = android.media.RingtoneManager.getRingtone(this, uri)?.apply {
                    audioAttributes = android.media.AudioAttributes.Builder().setUsage(android.media.AudioAttributes.USAGE_NOTIFICATION_RINGTONE)
                        .setContentType(android.media.AudioAttributes.CONTENT_TYPE_SONIFICATION).build()
                    if (Build.VERSION.SDK_INT >= 28) isLooping = true
                    play()
                }
            } catch (_: Exception) {}
        }
        try {
            val pattern = longArrayOf(0, 600, 400, 600, 1400)
            if (Build.VERSION.SDK_INT >= 26) vib?.vibrate(android.os.VibrationEffect.createWaveform(pattern, 0))
            else {
                @Suppress("DEPRECATION")
                vib?.vibrate(pattern, 0)
            }
        } catch (_: Exception) {}
    }

    fun setCallAudio(mode: String) {
        val am = getSystemService(Context.AUDIO_SERVICE) as AudioManager
        if (mode == "earpiece" || mode == "speaker") {
            val speaker = mode == "speaker"
            am.mode = AudioManager.MODE_IN_COMMUNICATION
            if (Build.VERSION.SDK_INT >= 31) {
                val devs = am.availableCommunicationDevices
                val headset = devs.firstOrNull { it.type == AudioDeviceInfo.TYPE_WIRED_HEADSET || it.type == AudioDeviceInfo.TYPE_WIRED_HEADPHONES ||
                    it.type == AudioDeviceInfo.TYPE_BLUETOOTH_SCO || it.type == AudioDeviceInfo.TYPE_BLE_HEADSET || it.type == AudioDeviceInfo.TYPE_USB_HEADSET }
                val want = if (speaker) AudioDeviceInfo.TYPE_BUILTIN_SPEAKER else AudioDeviceInfo.TYPE_BUILTIN_EARPIECE
                val dev = if (!speaker && headset != null) headset else devs.firstOrNull { it.type == want }
                if (dev != null) am.setCommunicationDevice(dev)
            } else {
                @Suppress("DEPRECATION")
                am.isSpeakerphoneOn = speaker
            }
            volumeControlStream = AudioManager.STREAM_VOICE_CALL
            proximity(!speaker) // screen turns off when the phone is at your ear
        } else {
            if (Build.VERSION.SDK_INT >= 31) am.clearCommunicationDevice() else {
                @Suppress("DEPRECATION")
                am.isSpeakerphoneOn = false
            }
            am.mode = AudioManager.MODE_NORMAL
            volumeControlStream = AudioManager.USE_DEFAULT_STREAM_TYPE
            proximity(false)
        }
    }
    private fun proximity(on: Boolean) {
        val pm = getSystemService(Context.POWER_SERVICE) as PowerManager
        if (on) {
            if (proxLock == null && pm.isWakeLockLevelSupported(PowerManager.PROXIMITY_SCREEN_OFF_WAKE_LOCK))
                proxLock = pm.newWakeLock(PowerManager.PROXIMITY_SCREEN_OFF_WAKE_LOCK, "raazdar:call").also { it.acquire(3 * 60 * 60 * 1000L) }
        } else {
            proxLock?.let { if (it.isHeld) it.release() }; proxLock = null
        }
    }

    override fun onRequestPermissionsResult(requestCode: Int, permissions: Array<out String>, grantResults: IntArray) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults)
        if (requestCode == REQ_MIC) {
            val ok = grantResults.isNotEmpty() && grantResults.all { it == PackageManager.PERMISSION_GRANTED }
            pendingMic?.let { if (ok) it.grant(pendingRes) else it.deny() }
            pendingMic = null
            return
        }
        if (requestCode == REQ_BT && grantResults.isNotEmpty() && grantResults.all { it == PackageManager.PERMISSION_GRANTED }) {
            pendingMeshId?.let { mesh.start(it) }
        }
        pendingMeshId = null
        if (requestCode == REQ_NOTIF) web.evaluateJavascript("window.onWakeState&&onWakeState()", null)
    }

    // ---------- panic: wipe everything, then ask Android to uninstall ----------
    fun panic() {
        try { WakeService.turnOff(this) } catch (e: Exception) { }
        try { mesh.stop(); mesh.clear() } catch (e: Exception) { }
        try {
            web.clearCache(true); web.clearHistory(); web.clearFormData()
            WebStorage.getInstance().deleteAllData()
            CookieManager.getInstance().removeAllCookies(null)
        } catch (e: Exception) { }
        // 1) Android's own "Uninstall Raazdar?" prompt. One tap. (Android never allows any app to uninstall itself silently.)
        // (Play Store build: Play doesn't allow the "delete apps" permission, so the store build only erases.)
        if (!BuildConfig.STORE) try {
            startActivity(Intent(Intent.ACTION_DELETE, Uri.parse("package:$packageName")).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
        } catch (e: Exception) { }
        // 2) Erase every byte of app data (IndexedDB, WebView storage, settings) and stop the app.
        web.postDelayed({
            try { (getSystemService(ACTIVITY_SERVICE) as ActivityManager).clearApplicationUserData() } catch (e: Exception) { finishAndRemoveTask() }
        }, 700)
    }

    @Deprecated("Deprecated in Java")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        if (requestCode == REQ_FILE) {
            fileCallback?.onReceiveValue(WebChromeClient.FileChooserParams.parseResult(resultCode, data))
            fileCallback = null
            return
        }
        super.onActivityResult(requestCode, resultCode, data)
    }

    @Deprecated("Deprecated in Java")
    override fun onBackPressed() {
        // Back closes an open chat; otherwise the app goes to the background (it auto-locks there).
        web.evaluateJavascript("(function(){try{if(typeof current!=='undefined'&&current){closeChat();return 1}}catch(e){}return 0})()") { r ->
            if (r != "1") moveTaskToBack(true)
        }
    }

    override fun onPause() { isResumedNow = false; super.onPause(); web.onPause() }
    override fun onResume() { super.onResume(); isResumedNow = true; web.onResume(); WakeService.clear(this) }
    override fun onNewIntent(intent: android.content.Intent) {
        super.onNewIntent(intent); setIntent(intent); handleShare(intent)
        val link = handleLink(intent); handleWake(intent)
        if (link || pendingWake != null) web.evaluateJavascript("window.onNativeIntent&&onNativeIntent()", null)
    }
    override fun onStart() { super.onStart(); watchRecording(true) }
    override fun onStop() {
        watchRecording(false)
        if (Build.VERSION.SDK_INT >= 27) { setShowWhenLocked(false); setTurnScreenOn(false) }
        super.onStop()
    }

    // ---- anti-scam device checks (nothing leaves the phone) ----
    private val remoteApps = linkedMapOf(
        "com.anydesk.anydeskandroid" to "AnyDesk", "com.teamviewer.quicksupport.market" to "TeamViewer QuickSupport",
        "com.teamviewer.teamviewer.market.mobile" to "TeamViewer", "com.carriez.flutter_hbb" to "RustDesk",
        "com.sand.airdroid" to "AirDroid", "com.sand.airdroidbiz" to "AirDroid Business",
        "com.google.chromeremotedesktop" to "Chrome Remote Desktop", "com.microsoft.rdc.androidx" to "Microsoft Remote Desktop",
        "com.splashtop.remote.pad.v2" to "Splashtop", "com.realvnc.viewer.android" to "VNC Viewer",
        "com.rsupport.remotecall" to "RemoteCall", "com.zoho.assist" to "Zoho Assist")
    @Volatile private var recording = false
    private var recCb: Any? = null
    /** Android 15+: tells us when this screen is being recorded or shared (e.g. a scammer's screen-share). */
    private fun watchRecording(on: Boolean) {
        if (Build.VERSION.SDK_INT < 35) return
        try {
            val wm = windowManager
            if (on && recCb == null) {
                val cb = java.util.function.Consumer<Int> { st -> recording = st == 1; runOnUiThread { web.evaluateJavascript("window.onScreenRecording&&onScreenRecording($recording)", null) } }
                val st = wm.javaClass.getMethod("addScreenRecordingCallback", java.util.concurrent.Executor::class.java, java.util.function.Consumer::class.java).invoke(wm, mainExecutor, cb) as Int
                recCb = cb; recording = st == 1
                if (recording) web.evaluateJavascript("window.onScreenRecording&&onScreenRecording(true)", null)
            } else if (!on && recCb != null) {
                wm.javaClass.getMethod("removeScreenRecordingCallback", java.util.function.Consumer::class.java).invoke(wm, recCb); recCb = null
            }
        } catch (e: Exception) { }
    }
    fun safetyScan(): String {
        val pm = packageManager
        @Suppress("DEPRECATION")
        val remote = remoteApps.filter { (p, _) -> try { pm.getPackageInfo(p, 0); true } catch (e: Exception) { false } }.values
        val a11y = (Settings.Secure.getString(contentResolver, Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES) ?: "")
            .split(':').map { it.substringBefore('/') }.filter { it.isNotBlank() && it != packageName }.distinct()
            .map { p -> try { pm.getApplicationLabel(pm.getApplicationInfo(p, 0)).toString() } catch (e: Exception) { p } }
        return JSONObject().put("recording", recording).put("recordingSupported", Build.VERSION.SDK_INT >= 35)
            .put("remote", JSONArray(remote.toList())).put("a11y", JSONArray(a11y)).toString()
    }
    override fun onDestroy() {
        try { mesh.stop() } catch (e: Exception) { }
        try { tor.destroy() } catch (e: Exception) { }
        web.destroy()
        super.onDestroy()
    }

    companion object {
        const val HOST = "appassets.androidplatform.net"
        const val REQ_FILE = 1
        const val REQ_BT = 2
        const val REQ_VISIBLE = 3
        const val REQ_MIC = 4
        const val REQ_NOTIF = 5
        const val CSP = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data: blob:; media-src blob:; " +
            "connect-src 'self' http: https: ws: wss:; worker-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
        fun q(s: String): String = JSONObject.quote(s)
    }
}

/** Tells the keyboard not to learn or remember anything typed in Raazdar (VAPT fix A4). */
class SecureWebView(ctx: Context) : WebView(ctx) {
    // Never offer to save or fill passcodes, keys or IDs (Google autofill / password managers)
    init { importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS }
    override fun autofill(values: android.util.SparseArray<android.view.autofill.AutofillValue>) {}
    override fun onCreateInputConnection(outAttrs: EditorInfo): InputConnection? {
        val ic = super.onCreateInputConnection(outAttrs)
        outAttrs.imeOptions = outAttrs.imeOptions or EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING
        return ic
    }
}
