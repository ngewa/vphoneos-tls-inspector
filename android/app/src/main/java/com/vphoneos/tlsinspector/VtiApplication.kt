package com.vphoneos.tlsinspector

import android.app.Application
import com.vphoneos.tlsinspector.crash.CrashLogger

class VtiApplication : Application() {
    override fun onCreate() {
        super.onCreate()
        CrashLogger.install(this)
    }
}
