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

    // Phase 3: Dual-Mode, Controlled Patch Engine & Runtime TLS Observer
    external fun nativeGetOperationModeInfo(): String
    external fun nativeCreatePatchPlan(
        targetPath: String,
        ownership: String,
        kind: String,
        description: String,
        pattern: String,
        replacement: String,
        configKey: String,
        configValue: String
    ): String
    external fun nativeValidatePatchPlan(
        planJson: String,
        mode: String,
        userConfirmed: Boolean,
        confirmedBy: String,
        scope: String
    ): String
    external fun nativeApplyPatchPlan(
        planJson: String,
        mode: String,
        userConfirmed: Boolean,
        confirmedBy: String,
        scope: String,
        backupDir: String,
        auditLogPath: String
    ): String
    external fun nativeRollbackPatch(
        backupDir: String,
        backupId: String,
        auditLogPath: String
    ): String
    external fun nativeListBackups(backupDir: String): String
    external fun nativeReadAuditHistory(auditLogPath: String): String
    external fun nativeObserveRuntimeTls(targetPkg: String): String
    external fun nativeAppendAuditEntry(
        auditLogPath: String,
        action: String,
        mode: String,
        targetPath: String,
        planId: String,
        status: String,
        details: String
    ): String
}
