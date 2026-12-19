package com.vphoneos.tlsinspector.jni

/**
 * Bridge JNI khusus untuk VPhoneOS Frida Server Manager (Phase 3.1).
 */
object FridaBridge {
    init {
        System.loadLibrary("vti_android")
    }

    external fun nativeCheckEnvironment(installDir: String, checkRoot: Boolean): String
    external fun nativeDiscoverLatestRelease(): String
    external fun nativeDownloadArtifact(url: String, destPath: String, expectedSha256: String): String
    external fun nativeInstallBinary(
        srcPath: String,
        expectedSha256: String,
        installDir: String,
        userConfirmed: Boolean,
        useRoot: Boolean
    ): String
    external fun nativeStartServer(
        installDir: String,
        expectedSha256: String,
        userConfirmed: Boolean,
        useRoot: Boolean
    ): String
    external fun nativeStopServer(installDir: String, useRoot: Boolean): String
    external fun nativeRestartServer(
        installDir: String,
        expectedSha256: String,
        userConfirmed: Boolean,
        useRoot: Boolean
    ): String
    external fun nativeGetStatus(installDir: String): String
    external fun nativeReadLogs(installDir: String, maxLines: Int): String
    external fun nativeDownloadLatestOfficial(destBinPath: String): String
    external fun nativeParseReleaseJson(jsonStr: String): String
    external fun nativePrepareDownloadedArtifact(
        downloadedPath: String,
        destBinPath: String,
        expectedSha256: String
    ): String
    external fun nativeParseOptionalDevkitJson(jsonStr: String, devkitKind: String): String
}
