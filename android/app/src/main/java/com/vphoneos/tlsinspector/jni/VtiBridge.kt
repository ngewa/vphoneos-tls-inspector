package com.vphoneos.tlsinspector.jni

/**
 * Bridge JNI ke library native `libvti_android.so` (vti-core Phase 1).
 * Seluruh logika diagnostik berada di Rust (`vti-core`) tanpa duplikasi di Kotlin.
 */
object VtiBridge {
    init {
        System.loadLibrary("vti_android")
    }

    external fun nativeGetVersion(): String
    external fun nativeRunEnvironment(): String
    external fun nativeRunAudit(elevated: Boolean, targetPkg: String): String
    external fun nativeExportMarkdown(elevated: Boolean, targetPkg: String): String
    external fun nativeCancelScan()
}
