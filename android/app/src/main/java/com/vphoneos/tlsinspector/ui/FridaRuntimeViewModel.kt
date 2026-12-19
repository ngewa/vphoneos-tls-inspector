package com.vphoneos.tlsinspector.ui

import android.app.Application
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.vphoneos.tlsinspector.jni.VtiBridge
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject

data class FridaProcessItem(
    val pid: Int,
    val name: String,
    val abi: String?,
    val state: String
)

data class FridaAppItem(
    val identifier: String,
    val name: String,
    val pid: Int,
    val state: String
)

data class FridaEvidenceEventItem(
    val evidenceId: String,
    val source: String,
    val eventType: String,
    val timestamp: Long,
    val pid: Int,
    val moduleName: String?,
    val status: String,
    val provenance: String
)

class FridaRuntimeViewModel(application: Application) : AndroidViewModel(application) {
    var endpoint by mutableStateOf("127.0.0.1:27042")
        private set
    var searchQuery by mutableStateOf("com.worldance.drama")
        private set
    var moduleFilter by mutableStateOf("")
        private set
    var eventTypeFilter by mutableStateOf("")
        private set
    var pidFilter by mutableStateOf("")
        private set

    var isBusy by mutableStateOf(false)
        private set
    var connected by mutableStateOf(false)
        private set
    var serverInfoJson by mutableStateOf<String?>(null)
        private set
    var versionCompatible by mutableStateOf<Boolean?>(null)
        private set
    var serverVersionText by mutableStateOf<String?>(null)
        private set
    var processes by mutableStateOf<List<FridaProcessItem>>(emptyList())
        private set
    var applications by mutableStateOf<List<FridaAppItem>>(emptyList())
        private set
    var frontmostAppText by mutableStateOf<String?>(null)
        private set
    var evidenceEvents by mutableStateOf<List<FridaEvidenceEventItem>>(emptyList())
        private set
    var activeSessionJson by mutableStateOf<String?>(null)
        private set
    var attachedPid by mutableStateOf<Int?>(null)
        private set
    var attachedPackage by mutableStateOf<String?>(null)
        private set
    var reportV4Json by mutableStateOf<String?>(null)
        private set
    var reportV4Markdown by mutableStateOf<String?>(null)
        private set
    var lastError by mutableStateOf<String?>(null)
        private set

    fun updateEndpoint(v: String) { endpoint = v }
    fun updateSearchQuery(v: String) { searchQuery = v }
    fun updateModuleFilter(v: String) { moduleFilter = v }
    fun updateEventTypeFilter(v: String) { eventTypeFilter = v }
    fun updatePidFilter(v: String) { pidFilter = v }

    private fun runIo(block: () -> Unit) {
        if (isBusy) return
        isBusy = true
        lastError = null
        viewModelScope.launch {
            try {
                withContext(Dispatchers.IO) { block() }
            } catch (t: Throwable) {
                lastError = t.message ?: "Kesalahan tidak diketahui"
            } finally {
                isBusy = false
            }
        }
    }

    private fun checkErrorJson(raw: String): Boolean {
        val obj = runCatching { JSONObject(raw) }.getOrNull() ?: return false
        if (obj.optBoolean("error", false)) {
            lastError = "${obj.optString("code")}: ${obj.optString("message")}"
            return true
        }
        return false
    }

    fun connect() = runIo {
        val res = VtiBridge.nativeFridaClientConnect(endpoint.trim())
        if (!checkErrorJson(res)) {
            serverInfoJson = res
            val obj = runCatching { JSONObject(res) }.getOrNull()
            connected = obj?.optBoolean("connected", false) ?: false
            versionCompatible = obj?.optBoolean("version_compatible", false)
            serverVersionText = obj?.optString("server_version", "?")
        }
    }

    fun disconnect() = runIo {
        VtiBridge.nativeFridaClientDisconnect()
        connected = false
        attachedPid = null
        attachedPackage = null
        activeSessionJson = null
    }

    fun enumerateProcesses() = runIo {
        val res = VtiBridge.nativeFridaClientEnumerateProcesses(endpoint.trim())
        if (!checkErrorJson(res)) {
            val arr = runCatching { JSONArray(res) }.getOrNull() ?: JSONArray()
            val list = buildList {
                for (i in 0 until arr.length()) {
                    val o = arr.optJSONObject(i) ?: continue
                    add(
                        FridaProcessItem(
                            pid = o.optInt("pid", 0),
                            name = o.optString("name", ""),
                            abi = if (o.isNull("abi")) null else o.optString("abi"),
                            state = o.optString("state", "UNKNOWN")
                        )
                    )
                }
            }
            processes = list
            connected = true
        }
    }

    fun attachAndLoad(pid: Int, packageName: String) = runIo {
        val res = VtiBridge.nativeFridaClientAttachAndLoad(endpoint.trim(), pid, packageName)
        if (!checkErrorJson(res)) {
            activeSessionJson = res
            val obj = runCatching { JSONObject(res) }.getOrNull()
            if (obj?.optBoolean("active", false) == true) {
                attachedPid = obj.optInt("pid", pid)
                attachedPackage = obj.optString("package_name", packageName)
            }
        }
    }

    fun detach() = runIo {
        val res = VtiBridge.nativeFridaClientDetach()
        if (!checkErrorJson(res)) {
            activeSessionJson = res
            attachedPid = null
            attachedPackage = null
        }
    }

    fun generateReportV4(targetPkg: String) = runIo {
        val pkg = targetPkg.trim().ifEmpty { attachedPackage ?: "com.worldance.drama" }
        val json = VtiBridge.nativeFridaClientBuildReportV4(pkg, false)
        val md = VtiBridge.nativeFridaClientBuildReportV4(pkg, true)
        if (!checkErrorJson(json)) {
            reportV4Json = json
            reportV4Markdown = md
        }
    }

    fun autoFridaPsU() = runIo {
        val connRes = VtiBridge.nativeFridaClientConnect(endpoint.trim())
        if (!checkErrorJson(connRes)) {
            serverInfoJson = connRes
            val obj = runCatching { JSONObject(connRes) }.getOrNull()
            connected = obj?.optBoolean("connected", false) ?: false
            versionCompatible = obj?.optBoolean("version_compatible", false)
            serverVersionText = obj?.optString("server_version", "?")
        } else {
            return@runIo
        }

        val procRes = VtiBridge.nativeFridaClientEnumerateProcesses(endpoint.trim())
        if (!checkErrorJson(procRes)) {
            val arr = runCatching { JSONArray(procRes) }.getOrNull() ?: JSONArray()
            processes = buildList {
                for (i in 0 until arr.length()) {
                    val o = arr.optJSONObject(i) ?: continue
                    add(FridaProcessItem(o.optInt("pid", 0), o.optString("name", ""), if (o.isNull("abi")) null else o.optString("abi"), o.optString("state", "UNKNOWN")))
                }
            }
        }

        val appsRes = VtiBridge.nativeFridaClientEnumerateApplications(endpoint.trim())
        if (!checkErrorJson(appsRes)) {
            val arr = runCatching { JSONArray(appsRes) }.getOrNull() ?: JSONArray()
            applications = buildList {
                for (i in 0 until arr.length()) {
                    val o = arr.optJSONObject(i) ?: continue
                    add(FridaAppItem(o.optString("identifier", ""), o.optString("name", ""), o.optInt("pid", 0), o.optString("state", "INSTALLED")))
                }
            }
        }

        val fmRes = VtiBridge.nativeFridaClientGetFrontmost(endpoint.trim())
        if (!checkErrorJson(fmRes) && fmRes.trim() != "null") {
            val fm = runCatching { JSONObject(fmRes) }.getOrNull()
            if (fm != null) {
                frontmostAppText = "${fm.optString("name")} (${fm.optString("identifier")})"
            }
        }
    }

    fun spawnAndAttach(packageName: String) = runIo {
        val res = VtiBridge.nativeFridaClientSpawnAndAttach(endpoint.trim(), packageName)
        if (!checkErrorJson(res)) {
            activeSessionJson = res
            val obj = runCatching { JSONObject(res) }.getOrNull()
            if (obj?.optBoolean("active", false) == true) {
                attachedPid = obj.optInt("pid", 0)
                attachedPackage = obj.optString("package_name", packageName)
            }
        }
    }

    fun killViaFrida(pid: Int) = runIo {
        val res = VtiBridge.nativeFridaClientKill(endpoint.trim(), pid)
        if (!checkErrorJson(res)) {
            if (attachedPid == pid) {
                attachedPid = null
                attachedPackage = null
            }
            val procRes = VtiBridge.nativeFridaClientEnumerateProcesses(endpoint.trim())
            if (!checkErrorJson(procRes)) {
                val arr = runCatching { JSONArray(procRes) }.getOrNull() ?: JSONArray()
                processes = buildList {
                    for (i in 0 until arr.length()) {
                        val o = arr.optJSONObject(i) ?: continue
                        add(FridaProcessItem(o.optInt("pid", 0), o.optString("name", ""), if (o.isNull("abi")) null else o.optString("abi"), o.optString("state", "UNKNOWN")))
                    }
                }
            }
        }
    }

    fun pollLiveEvents() = runIo {
        val raw = VtiBridge.nativeFridaClientPollEvents()
        val arr = runCatching { JSONArray(raw) }.getOrNull() ?: JSONArray()
        evidenceEvents = buildList {
            for (i in 0 until arr.length()) {
                val o = arr.optJSONObject(i) ?: continue
                add(
                    FridaEvidenceEventItem(
                        evidenceId = o.optString("evidence_id", ""),
                        source = o.optString("source", ""),
                        eventType = o.optString("event_type", ""),
                        timestamp = o.optLong("timestamp", 0L),
                        pid = o.optInt("pid", 0),
                        moduleName = if (o.isNull("module_name")) null else o.optString("module_name"),
                        status = o.optString("observation_status", "UNKNOWN"),
                        provenance = o.optString("provenance", "")
                    )
                )
            }
        }
    }
}
