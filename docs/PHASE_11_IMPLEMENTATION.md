# Phase 11 — Implementation Notes (`PHASE_11_IMPLEMENTATION.md`)

## Implemented Components
- `crates/vti-core/src/frida_client/{mod.rs,dbus_wire.rs,client.rs,agent.rs,evidence.rs}`
- `crates/vti-android/src/lib.rs` (`nativeFridaClientConnect`, `Disconnect`, `EnumerateProcesses`, `AttachAndLoad`, `Detach`, `BuildReportV4`)
- `android/app/src/main/java/com/vphoneos/tlsinspector/jni/VtiBridge.kt`
- `android/app/src/main/java/com/vphoneos/tlsinspector/ui/{FridaRuntimeViewModel.kt,FridaRuntimeScreen.kt}`
- `android/app/src/main/java/com/vphoneos/tlsinspector/ui/NavigationDrawer.kt` & `MainActivity.kt`

## Known Limitations (Android / VPhoneOS)
- `frida-server` must be running on `127.0.0.1:27042` with sufficient privileges (typically root in VPhoneOS) to attach to third-party packages like `com.worldance.drama`.
- Live streaming of D-Bus `MessageFromScript` signals requires an active `frida-server` session on device; offline/CI environments validate protocol framing via a local mock D-Bus TCP server.
