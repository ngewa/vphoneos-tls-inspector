# Phase 11 — Architecture (`PHASE_11_ARCHITECTURE.md`)

- **Transport**: Pure-Rust D-Bus-over-TCP client (`crates/vti-core/src/frida_client/dbus_wire.rs`) connecting strictly to loopback (`127.0.0.1:27042`).
- **Session & Attachment**: `FridaDbusClient` (`client.rs`) implements `QuerySystemParameters`, `EnumerateProcesses`, `Attach`, `CreateScript`, `Load`, and `Detach` with `Duration` timeouts and `CancelToken`.
- **Read-Only Diagnostic Agent**: `READONLY_DIAGNOSTIC_AGENT_JS` (`agent.rs`) observes modules, exported TLS symbol entries, socket metadata, and TLS lifecycle events without modifying memory, return values, or certificate validation.
- **Evidence Pipeline & Report V4**: `EvidencePipeline` (`evidence.rs`) deduplicates events, isolates by PID, preserves `UNKNOWN` when evidence is absent, and emits 15-section `DiagnosticReportV4` (compatible with `DiagnosticReportV3`).
- **Android UI**: `FridaRuntimeViewModel` + `FridaRuntimeScreen` (`Frida Runtime` drawer tab) connected via thin JNI in `crates/vti-android/src/lib.rs` and `VtiBridge.kt`.
