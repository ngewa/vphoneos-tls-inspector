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

    // Phase 5-9: TLS Deep Analysis, Evidence Correlation, Remediation & Diagnostic Report V2
    external fun nativeDeepAnalyzeTarget(targetPkg: String): String
    external fun nativeCorrelateEvidence(targetPkg: String, reqableOutcome: String): String
    external fun nativeRunDiagnosticReportV2(
        targetPkg: String,
        reqableOutcome: String,
        asMarkdown: Boolean
    ): String
    external fun nativeDryRunRemediation(
        targetPath: String,
        category: String,
        ownership: String,
        configKey: String,
        configValue: String,
        auditLogPath: String
    ): String

    // Phase 10: Real-World TLS Validation & Report V3
    external fun nativeRunPhase10ReportV3(
        targetPkg: String,
        browserVisible: Int,
        targetVisible: Int,
        targetTlsOk: Int,
        targetDecrypted: Int,
        asMarkdown: Boolean
    ): String

    // Phase 11: In-App Frida Client & Runtime Instrumentation
    external fun nativeFridaClientConnect(endpoint: String): String
    external fun nativeFridaClientDisconnect(): String
    external fun nativeFridaClientEnumerateProcesses(endpoint: String): String
    external fun nativeFridaClientAttachAndLoad(
        endpoint: String,
        pid: Int,
        packageName: String
    ): String
    external fun nativeFridaClientDetach(): String
    external fun nativeFridaClientBuildReportV4(targetPkg: String, asMarkdown: Boolean): String

    // Network Processes (IP/Port) & Controlled Kill
    external fun nativeListNetworkProcesses(useRoot: Boolean): String
    external fun nativeKillNetworkProcess(
        pid: Int,
        expectedName: String,
        forceKill: Boolean,
        useRoot: Boolean,
        userConfirmed: Boolean
    ): String
    external fun nativeCheckTargetAppRunning(packageName: String, useRoot: Boolean): String

    // Frida-ps -U / -Uai / Spawn / Kill / Live Event Polling
    external fun nativeFridaClientEnumerateApplications(endpoint: String): String
    external fun nativeFridaClientGetFrontmost(endpoint: String): String
    external fun nativeFridaClientSpawnAndAttach(endpoint: String, packageName: String): String
    external fun nativeFridaClientKill(endpoint: String, pid: Int): String
    external fun nativeFridaClientPollEvents(): String
}
