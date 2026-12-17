package com.vphoneos.tlsinspector.crash

import android.app.ActivityManager
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.Environment
import android.os.Process
import android.provider.Settings
import java.io.File
import java.io.FileOutputStream
import java.io.PrintWriter
import java.io.StringWriter
import java.text.SimpleDateFormat
import java.util.ArrayDeque
import java.util.Date
import java.util.Locale
import java.util.TimeZone
import java.util.concurrent.TimeUnit

object CrashLogger {
    private const val LOG_FILE_NAME = "logs-vti.md"
    private const val MAX_LOG_BYTES = 512 * 1024L
    private const val MAX_BREADCRUMBS = 35
    private const val PREFS_NAME = "vti_crash_prefs"
    private const val KEY_PENDING_CRASH_REPORT = "pending_crash_report"
    private const val KEY_LAST_CRASH_PATH = "last_crash_path"

    private val breadcrumbs = ArrayDeque<String>(MAX_BREADCRUMBS)
    private var defaultHandler: Thread.UncaughtExceptionHandler? = null
    private var appContext: Context? = null
    @Volatile
    private var installed = false

    fun install(context: Context) {
        appContext = context.applicationContext
        if (installed) return
        synchronized(this) {
            if (installed) return
            defaultHandler = Thread.getDefaultUncaughtExceptionHandler()
            Thread.setDefaultUncaughtExceptionHandler { thread, throwable ->
                runCatching {
                    handleUncaughtException(thread, throwable)
                }
                defaultHandler?.uncaughtException(thread, throwable)
            }
            installed = true
        }
        breadcrumb("CrashLogger installed (SDK=${Build.VERSION.SDK_INT})")
    }

    fun breadcrumb(event: String) {
        val ts = SimpleDateFormat("HH:mm:ss.SSS", Locale.US).format(Date())
        synchronized(breadcrumbs) {
            if (breadcrumbs.size >= MAX_BREADCRUMBS) {
                breadcrumbs.removeFirst()
            }
            breadcrumbs.addLast("[$ts] $event")
        }
    }

    fun hasExternalStorageWriteAccess(context: Context): Boolean {
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            Environment.isExternalStorageManager()
        } else {
            true
        }
    }

    fun openAllFilesAccessSettings(context: Context) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            val intent = Intent(
                Settings.ACTION_MANAGE_APP_ALL_FILES_ACCESS_PERMISSION,
                Uri.parse("package:${context.packageName}")
            ).apply {
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            }
            runCatching { context.startActivity(intent) }
        }
    }

    fun getPendingCrashReport(context: Context): Pair<String, String?>? {
        val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        val report = prefs.getString(KEY_PENDING_CRASH_REPORT, null) ?: return null
        val path = prefs.getString(KEY_LAST_CRASH_PATH, null)
        return report to path
    }

    fun clearPendingCrashReport(context: Context) {
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit()
            .remove(KEY_PENDING_CRASH_REPORT)
            .apply()
    }

    fun getPrimarySdcardLogFile(): File {
        @Suppress("DEPRECATION")
        return File(Environment.getExternalStorageDirectory(), LOG_FILE_NAME)
    }

    fun recordHandledError(context: Context, tag: String, throwable: Throwable): String? {
        val report = buildMarkdownReport(context, Thread.currentThread(), throwable, "HANDLED_ERROR ($tag)")
        return persistReport(context, report)
    }

    private fun handleUncaughtException(thread: Thread, throwable: Throwable) {
        val ctx = appContext ?: return
        val report = buildMarkdownReport(ctx, thread, throwable, "UNCAUGHT_CRASH")
        val savedPath = persistReport(ctx, report)

        ctx.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit()
            .putString(KEY_PENDING_CRASH_REPORT, report)
            .putString(KEY_LAST_CRASH_PATH, savedPath)
            .commit()
    }

    private fun persistReport(context: Context, report: String): String? {
        val candidates = buildList {
            add(getPrimarySdcardLogFile())
            add(File("/sdcard", LOG_FILE_NAME))
            context.getExternalFilesDir(null)?.let { add(File(it, LOG_FILE_NAME)) }
            add(File(context.filesDir, LOG_FILE_NAME))
        }.distinctBy { it.absolutePath }

        var primarySaved: String? = null
        for (target in candidates) {
            if (writeMarkdownAppend(target, report)) {
                if (primarySaved == null) primarySaved = target.absolutePath
                // Jika sudah berhasil menulis ke /sdcard/logs-vti.md, tetap simpan backup internal
                if (target.absolutePath.startsWith(context.filesDir.absolutePath)) break
            }
        }
        return primarySaved
    }

    private fun writeMarkdownAppend(file: File, entry: String): Boolean {
        return runCatching {
            file.parentFile?.mkdirs()
            val isNew = !file.exists() || file.length() == 0L
            // Rotasi ringan jika file > 512 KB agar tetap cepat dibuka
            if (file.exists() && file.length() > MAX_LOG_BYTES) {
                val backup = File(file.parentFile, "${file.nameWithoutExtension}.prev.md")
                if (backup.exists()) backup.delete()
                file.renameTo(backup)
            }
            FileOutputStream(file, true).use { fos ->
                val writer = fos.bufferedWriter(Charsets.UTF_8)
                if (isNew) {
                    writer.appendLine("# VPhoneOS TLS Inspector — Crash & Diagnostic Logs")
                    writer.appendLine()
                }
                writer.append(entry)
                writer.appendLine()
                writer.flush()
                runCatching { fos.fd.sync() }
            }
            true
        }.getOrDefault(false)
    }

    private fun buildMarkdownReport(
        context: Context,
        crashingThread: Thread,
        throwable: Throwable,
        severity: String
    ): String {
        val isoFmt = SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss.SSSZ", Locale.US).apply {
            timeZone = TimeZone.getDefault()
        }
        val nowStr = isoFmt.format(Date())

        val pkgInfo = runCatching {
            context.packageManager.getPackageInfo(context.packageName, 0)
        }.getOrNull()
        val versionName = pkgInfo?.versionName ?: "unknown"
        @Suppress("DEPRECATION")
        val versionCode = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            pkgInfo?.longVersionCode ?: -1L
        } else {
            pkgInfo?.versionCode?.toLong() ?: -1L
        }

        val rt = Runtime.getRuntime()
        val usedHeapMb = (rt.totalMemory() - rt.freeMemory()) / (1024 * 1024)
        val totalHeapMb = rt.totalMemory() / (1024 * 1024)
        val maxHeapMb = rt.maxMemory() / (1024 * 1024)

        val memInfo = ActivityManager.MemoryInfo()
        val am = context.getSystemService(Context.ACTIVITY_SERVICE) as? ActivityManager
        am?.getMemoryInfo(memInfo)
        val sysAvailMb = memInfo.availMem / (1024 * 1024)
        val sysTotalMb = memInfo.totalMem / (1024 * 1024)

        val sw = StringWriter()
        throwable.printStackTrace(PrintWriter(sw))
        val stackTraceText = sw.toString().trimEnd()

        val rootCause = generateSequence(throwable) { it.cause }.last()
        val crumbsSnapshot = synchronized(breadcrumbs) { breadcrumbs.toList() }
        val logcatTail = captureLogcatTail()
        val activeThreads = captureOtherThreadsSummary(crashingThread.id)

        return buildString {
            appendLine("---")
            appendLine("## [$severity] $nowStr")
            appendLine()
            appendLine("- **App**: `${context.packageName}` v`$versionName` (`versionCode=$versionCode`)")
            appendLine("- **Device**: `${Build.MANUFACTURER} ${Build.MODEL}` (`${Build.DEVICE}`), Android `${Build.VERSION.RELEASE}` (API `${Build.VERSION.SDK_INT}`)")
            appendLine("- **ABI**: `${Build.SUPPORTED_ABIS.joinToString(", ")}`")
            appendLine("- **Fingerprint**: `${Build.FINGERPRINT}`")
            appendLine("- **Process**: `pid=${Process.myPid()}`, `uid=${Process.myUid()}`")
            appendLine("- **Crashing Thread**: `${crashingThread.name}` (id=`${crashingThread.id}`, state=`${crashingThread.state}`, priority=`${crashingThread.priority}`)")
            appendLine("- **JVM Heap**: `${usedHeapMb}MB used / ${totalHeapMb}MB alloc / ${maxHeapMb}MB max`")
            appendLine("- **System RAM**: `${sysAvailMb}MB free / ${sysTotalMb}MB total` (`lowMemory=${memInfo.lowMemory}`)")
            appendLine("- **Exception**: `${throwable.javaClass.name}: ${throwable.message ?: "(no message)"}`")
            if (rootCause !== throwable) {
                appendLine("- **Root Cause**: `${rootCause.javaClass.name}: ${rootCause.message ?: "(no message)"}`")
            }
            appendLine()
            appendLine("### Stacktrace")
            appendLine("```text")
            appendLine(stackTraceText)
            appendLine("```")
            if (crumbsSnapshot.isNotEmpty()) {
                appendLine()
                appendLine("### Breadcrumbs (Last ${crumbsSnapshot.size} Events)")
                appendLine("```text")
                crumbsSnapshot.forEach { appendLine(it) }
                appendLine("```")
            }
            if (activeThreads.isNotBlank()) {
                appendLine()
                appendLine("### Active Threads Snapshot")
                appendLine("```text")
                appendLine(activeThreads)
                appendLine("```")
            }
            if (logcatTail.isNotBlank()) {
                appendLine()
                appendLine("### Logcat Tail (PID ${Process.myPid()})")
                appendLine("```text")
                appendLine(logcatTail)
                appendLine("```")
            }
        }
    }

    private fun captureOtherThreadsSummary(crashingThreadId: Long): String {
        return runCatching {
            val all = Thread.getAllStackTraces()
            all.entries
                .filter { it.key.id != crashingThreadId }
                .take(15)
                .joinToString("\n") { (t, frames) ->
                    val top = frames.take(4).joinToString(" <- ") { "${it.className.substringAfterLast('.')}.${it.methodName}:${it.lineNumber}" }
                    "${t.name} [${t.state}] -> ${top.ifBlank { "(native/idle)" }}"
                }
        }.getOrDefault("")
    }

    private fun captureLogcatTail(): String {
        return runCatching {
            val pid = Process.myPid().toString()
            val proc = ProcessBuilder("logcat", "-d", "-t", "60", "-v", "time", "--pid=$pid")
                .redirectErrorStream(true)
                .start()
            proc.waitFor(1200, TimeUnit.MILLISECONDS)
            val text = proc.inputStream.bufferedReader().use { it.readText() }.trim()
            proc.destroy()
            text.lines().takeLast(50).joinToString("\n")
        }.getOrDefault("")
    }
}
