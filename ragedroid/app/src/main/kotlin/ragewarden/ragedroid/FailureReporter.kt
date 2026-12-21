package ragewarden.ragedroid

import android.content.Context
import android.content.pm.PackageInfo
import android.os.Build
import android.util.Log
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.io.PrintWriter
import java.io.StringWriter
import java.net.HttpURLConnection
import java.net.URL
import java.time.Instant
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

/**
 * Captures uncaught JVM crashes in RageDroid and posts heavily-redacted stack traces
 * to Garden's POST /api/feedback endpoint over the tailnet.
 *
 * Because RageDroid is a password manager, exception messages are aggressively stripped
 * of quoted literals, key material, URLs with userinfo/query secrets, and long tokens
 * before anything is written to disk or sent over the tailnet.
 */
object FailureReporter {
    private const val TAG = "RageDroidFeedback"
    private const val FEEDBACK_URL = "https://decent.so/api/feedback"
    private const val QUEUE_FILE = "feedback-queue.json"
    private const val PREFS_NAME = "RageDroidFeedback"
    private const val PREF_SENT_PREFIX = "sent:"

    private const val QUEUE_MAX = 10
    private const val PROCESS_MAX = 10
    private const val STACK_LINES = 35
    private const val LINE_CHARS = 180
    private const val TEXT_LIMIT = 8_000
    private const val CONNECT_TIMEOUT_MS = 10_000
    private const val READ_TIMEOUT_MS = 15_000
    private const val CRASH_COOLDOWN_MS = 15 * 60_000L

    private val installed = AtomicBoolean(false)
    private val processSent = AtomicInteger(0)
    private val fileLock = Any()
    private val executor = Executors.newSingleThreadExecutor { r ->
        Thread(r, "ragedroid-feedback").apply { isDaemon = true }
    }

    fun install(context: Context) {
        if (!installed.compareAndSet(false, true)) return
        val app = context.applicationContext
        val previous = Thread.getDefaultUncaughtExceptionHandler()
        Thread.setDefaultUncaughtExceptionHandler { thread, throwable ->
            try {
                enqueueCrashSync(app, thread.name, throwable)
            } catch (e: Throwable) {
                Log.e(TAG, "failed to persist crash", e)
            }
            previous?.uncaughtException(thread, throwable)
        }
        flush(app)
    }

    fun flush(context: Context) {
        val app = context.applicationContext
        executor.execute {
            try {
                flushSync(app)
            } catch (e: Throwable) {
                Log.w(TAG, "failed to flush feedback queue: ${e.message}")
            }
        }
    }

    internal fun scrubVaultSecrets(raw: String): String =
        raw
            .replace(Regex("AGE-SECRET-KEY-[A-Z0-9-]+", RegexOption.IGNORE_CASE), "AGE-SECRET-KEY-…")
            .replace(Regex("\\bage1[0-9a-z]{16,}\\b", RegexOption.IGNORE_CASE), "age1…")
            .replace(Regex("\\bssh-(?:ed25519|rsa|ecdsa)\\s+[A-Za-z0-9+/=]+"), "ssh-key …")
            .replace(
                Regex("([?&;](?:room|token|key|code_token|access_token|auth|password|pass|secret)=)[^&#\\s\"'`)]+", RegexOption.IGNORE_CASE),
                "$1…"
            )
            .replace(Regex("(\\b[a-z][a-z0-9+.-]*://)[^/@\\s\"'`]+@", RegexOption.IGNORE_CASE), "$1…@")
            .replace(Regex("\\b(Bearer|Basic)\\s+[A-Za-z0-9._~+/=-]+"), "$1 …")
            // Redact quoted literals and long high-entropy blobs so vault fields can never leak.
            .replace(Regex("\"[^\"]{1,200}\""), "\"…\"")
            .replace(Regex("'[^']{1,200}'"), "'…'")
            .replace(Regex("\\b[A-Za-z0-9+/_=-]{24,}\\b"), "…")

    private fun appVersion(context: Context): Pair<String, Long> {
        return try {
            val info: PackageInfo = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                context.packageManager.getPackageInfo(
                    context.packageName,
                    android.content.pm.PackageManager.PackageInfoFlags.of(0)
                )
            } else {
                @Suppress("DEPRECATION")
                context.packageManager.getPackageInfo(context.packageName, 0)
            }
            val code = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                info.longVersionCode
            } else {
                @Suppress("DEPRECATION")
                info.versionCode.toLong()
            }
            (info.versionName ?: "unknown") to code
        } catch (_: Throwable) {
            "unknown" to 0L
        }
    }

    private fun enqueueCrashSync(context: Context, threadName: String, throwable: Throwable) {
        val sw = StringWriter()
        throwable.printStackTrace(PrintWriter(sw))
        val stackLines = sw.toString()
            .lineSequence()
            .map { it.trimEnd() }
            .filter { it.isNotBlank() }
            .map { line ->
                // Keep Java/Kotlin stack frames intact (class/method/line), scrub message lines aggressively.
                if (line.trimStart().startsWith("at ")) line else scrubVaultSecrets(line)
            }
            .toList()
        val keptStack = stackLines
            .take(STACK_LINES)
            .map { if (it.length > LINE_CHARS) it.take(LINE_CHARS) + "…" else it }
            .toMutableList()
        if (stackLines.size > STACK_LINES) {
            keptStack.add("… ${stackLines.size - STACK_LINES} more lines")
        }

        val name = throwable.javaClass.simpleName.ifBlank { "Throwable" }
        val msg = scrubVaultSecrets((throwable.message ?: "").replace(Regex("\\s+"), " ").trim()).take(160)
        val head = if (msg.isNotEmpty()) "$name: $msg" else name
        val firstFrame = stackLines.firstOrNull { it.trimStart().startsWith("at ") }?.trim() ?: ""
        val signature = "native|$threadName|$name|${firstFrame.take(200)}"

        val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        val now = System.currentTimeMillis()
        val lastSent = prefs.getLong(PREF_SENT_PREFIX + signature, 0L)
        if (lastSent > 0L && now - lastSent < CRASH_COOLDOWN_MS) return

        val nowIso = Instant.now().toString()
        val rawText = buildString {
            append("Crash: [RageDroid] ").append(head).append("\n\n")
            append("Native Android crash (the app closed) on thread ").append(threadName)
            append(". Sent automatically by RageDroid (messages redacted).")
            if (keptStack.isNotEmpty()) {
                append("\n\nStack:\n").append(keptStack.joinToString("\n"))
            }
        }
        val text = if (rawText.length > TEXT_LIMIT) rawText.take(TEXT_LIMIT - 1) + "…" else rawText

        val (versionName, versionCode) = appVersion(context)
        val dm = context.resources.displayMetrics
        val model = listOfNotNull(
            Build.MANUFACTURER?.takeIf { it.isNotBlank() },
            Build.MODEL?.takeIf { it.isNotBlank() }
        ).joinToString(" ").ifBlank { "Android" }

        val entry = JSONObject()
            .put("signature", signature)
            .put("at", nowIso)
            .put("text", text)
            .put(
                "context",
                JSONObject()
                    .put("route", "/ragedroid/native")
                    .put("url", "ragedroid://native")
                    .put("commit", "ragedroid-$versionName+$versionCode")
                    .put("userAgent", "RageDroid; $versionName ($versionCode); Android ${Build.VERSION.RELEASE}; $model")
                    .put("viewport", JSONObject().put("w", dm.widthPixels).put("h", dm.heightPixels))
                    .put("timestamp", nowIso)
                    .put("mainHtml", "")
                    .put("mainLength", 0)
                    .put("queryCache", JSONObject.NULL)
            )

        synchronized(fileLock) {
            val existing = readQueueLocked(context)
            val merged = JSONArray()
            for (i in 0 until existing.length()) {
                val item = existing.optJSONObject(i) ?: continue
                if (item.optString("signature") != signature) merged.put(item)
            }
            merged.put(entry)
            val trimmed = JSONArray()
            val start = (merged.length() - QUEUE_MAX).coerceAtLeast(0)
            for (i in start until merged.length()) trimmed.put(merged.get(i))
            writeQueueLocked(context, trimmed)
        }
    }

    private fun flushSync(context: Context) {
        val pending = synchronized(fileLock) { readQueueLocked(context) }
        if (pending.length() == 0) return

        val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        val remaining = JSONArray()
        var stopSending = false

        for (i in 0 until pending.length()) {
            val item = pending.optJSONObject(i) ?: continue
            if (stopSending || processSent.get() >= PROCESS_MAX) {
                remaining.put(item)
                continue
            }
            val payload = JSONObject()
                .put("text", item.optString("text"))
                .put("context", item.optJSONObject("context") ?: JSONObject())
            val status = postFeedback(payload.toString())
            when {
                status in 200..299 -> {
                    processSent.incrementAndGet()
                    val sig = item.optString("signature")
                    if (sig.isNotEmpty()) {
                        prefs.edit().putLong(PREF_SENT_PREFIX + sig, System.currentTimeMillis()).apply()
                    }
                }
                status == 400 || status == 413 || status == 422 -> Unit
                else -> {
                    remaining.put(item)
                    stopSending = true
                }
            }
        }

        synchronized(fileLock) {
            val current = readQueueLocked(context)
            val pendingSigs = HashSet<String>()
            for (i in 0 until pending.length()) {
                pending.optJSONObject(i)?.optString("signature")?.let { if (it.isNotEmpty()) pendingSigs.add(it) }
            }
            val finalQueue = JSONArray()
            for (i in 0 until remaining.length()) finalQueue.put(remaining.get(i))
            for (i in 0 until current.length()) {
                val item = current.optJSONObject(i) ?: continue
                val sig = item.optString("signature")
                if (sig.isNotEmpty() && !pendingSigs.contains(sig)) finalQueue.put(item)
            }
            val trimmed = JSONArray()
            val start = (finalQueue.length() - QUEUE_MAX).coerceAtLeast(0)
            for (i in start until finalQueue.length()) trimmed.put(finalQueue.get(i))
            writeQueueLocked(context, trimmed)
        }
    }

    private fun postFeedback(bodyJson: String): Int {
        var conn: HttpURLConnection? = null
        return try {
            conn = (URL(FEEDBACK_URL).openConnection() as HttpURLConnection).apply {
                requestMethod = "POST"
                connectTimeout = CONNECT_TIMEOUT_MS
                readTimeout = READ_TIMEOUT_MS
                instanceFollowRedirects = false
                doOutput = true
                setRequestProperty("Content-Type", "application/json; charset=utf-8")
                setRequestProperty("Accept", "application/json")
            }
            val bytes = bodyJson.toByteArray(Charsets.UTF_8)
            conn.setFixedLengthStreamingMode(bytes.size)
            conn.outputStream.use { it.write(bytes) }
            conn.responseCode
        } catch (_: Throwable) {
            -1
        } finally {
            conn?.disconnect()
        }
    }

    private fun queueFile(context: Context): File = File(context.cacheDir, QUEUE_FILE)

    private fun readQueueLocked(context: Context): JSONArray {
        val file = queueFile(context)
        if (!file.exists()) return JSONArray()
        return try {
            JSONArray(file.readText())
        } catch (_: Throwable) {
            JSONArray()
        }
    }

    private fun writeQueueLocked(context: Context, queue: JSONArray) {
        val file = queueFile(context)
        if (queue.length() == 0) {
            file.delete()
            return
        }
        val tmp = File(context.cacheDir, "$QUEUE_FILE.tmp")
        tmp.writeText(queue.toString())
        if (!tmp.renameTo(file)) {
            file.writeText(queue.toString())
            tmp.delete()
        }
    }
}
