# Phase 11 — Pre-Implementation Audit (`PHASE_11_PRE_IMPLEMENTATION_AUDIT.md`)

## 1. Arsitektur Existing

- **Core (`vti-core` v0.7.0)**:
  - Phase 1–2: Probe lingkungan, proses (`/proc`), library (`/proc/<pid>/maps`), metadata ELF dasar.
  - Phase 3: `Controlled Patch Engine` (default `READ_ONLY`), backup, atomic write, rollback, audit trail JSONL.
  - Phase 4: `frida/` (deteksi lingkungan, download/extract `.xz`, validasi ELF64 ARM64, instalasi `0700`, start/stop `frida-server` di `127.0.0.1:27042`) & `probes/runtime_tls.rs`.
  - Phase 5–9: `tls_deep.rs`, `correlation.rs`, `patch/remediation.rs`, `verification.rs`, `report_v2.rs`.
  - Phase 10: `phase10.rs` (resolusi simbol ELF akurat, 5 dimensi confidence, socket correlation, Reqable validation matrix, logcat TLS tersanitasi, Report V3).
- **JNI & Android (`v2.0.0`, `versionCode = 28`)**:
  - `crates/vti-android/src/lib.rs` (thin JNI exports `VtiBridge` & `FridaBridge`).
  - Jetpack Compose UI dengan `ModalNavigationDrawer` gelap (`NavigationDrawer.kt`), `InspectorViewModel.kt`, `FridaManagerScreen.kt`, `Phase3Screens.kt`, `Phase5Screens.kt`.
- **Baseline Tests**: `cargo test --workspace` — **69 passed, 0 failed**.

## 2. File yang Akan Diubah

- `Cargo.toml` (bump `0.7.0` -> `0.8.0`)
- `crates/vti-core/src/lib.rs` (ekspor modul `frida_client`, `report_v4`)
- `crates/vti-android/src/lib.rs` (JNI exports Phase 11)
- `android/app/build.gradle.kts` (bump `versionCode` `28` -> `29`, `versionName` `"2.0.0"` -> `"2.1.0"`)
- `android/app/src/main/java/com/vphoneos/tlsinspector/jni/VtiBridge.kt`
- `android/app/src/main/java/com/vphoneos/tlsinspector/ui/NavigationDrawer.kt`
- `android/app/src/main/java/com/vphoneos/tlsinspector/MainActivity.kt`

## 3. File Baru yang Diperlukan

- `crates/vti-core/src/frida_client/mod.rs`
- `crates/vti-core/src/frida_client/dbus_wire.rs` (D-Bus SASL + wire protocol client untuk `frida-server`)
- `crates/vti-core/src/frida_client/client.rs` (Connect, Disconnect, QuerySystemParameters, EnumerateProcesses, Attach, Detach, CreateScript/Load)
- `crates/vti-core/src/frida_client/agent.rs` (Read-only diagnostic JS agent + parser event Module/Function/Socket/TLS)
- `crates/vti-core/src/frida_client/evidence.rs` (Evidence Pipeline + deduplikasi + provenance + Report V4)
- `crates/vti-core/tests/phase11_integration.rs`
- `android/app/src/main/java/com/vphoneos/tlsinspector/ui/FridaRuntimeScreen.kt`
- `android/app/src/main/java/com/vphoneos/tlsinspector/ui/FridaRuntimeViewModel.kt`
- `docs/PHASE_11_ARCHITECTURE.md`, `docs/PHASE_11_IMPLEMENTATION.md`, `docs/PHASE_11_TEST_REPORT.md`

## 4. Dependency yang Diperlukan & Alasan Pemilihan

- **Tidak ada dependency eksternal baru** (memanfaatkan `std::net::TcpStream`, `serde`, `serde_json`, `sha2` yang sudah ada di `vti-core`).
- Alasan: Menjaga kompilasi `aarch64-linux-android` tetap cepat, deterministik, bebas konflik linker NDK, dan tidak menambah ukuran APK.

## 5. Strategi Komunikasi Client-Server

- `frida-server` pada Android mendengarkan di `127.0.0.1:27042` menggunakan protokol **D-Bus over TCP** (SASL `AUTH ANONYMOUS` -> `BEGIN` -> `org.freedesktop.DBus.Hello` -> interface `re.frida.HostSession17` / `re.frida.HostSession16` di `/re/frida/HostSession`).
- Client pure-Rust mengimplementasikan D-Bus wire framing (`l` little-endian, header fields, signature marshalling) untuk `QuerySystemParameters`, `EnumerateProcesses`, `Attach`, `CreateScript`, `Load`, `Detach`, serta membaca signal `MessageFromScript` dengan timeout & `CancelToken`.

## 6. Risiko Kompatibilitas Android/VPhoneOS

- Perbedaan interface D-Bus antar versi mayor Frida (`HostSession16` vs `HostSession17`) -> client mendeteksi versi via `QuerySystemParameters` dan mencoba interface yang sesuai.
- SELinux / non-root `frida-server` -> `frida-server` memerlukan root untuk attach ke aplikasi pihak ketiga (`com.worldance.drama`); jika ditolak, client mengembalikan error eksplisit tanpa crash.
- Network security / loopback-only -> endpoint dibatasi ketat ke `127.0.0.1:27042` / `::1`.

## 7. Strategi Packaging APK

- Semua logika Frida Client berada di `vti-core` dan dikompilasi ke `libvti_android.so` (`arm64-v8a`) tanpa menyertakan binary Frida CLI atau devkit eksternal.

## 8. Strategi Pengujian

- Unit & integration tests di `crates/vti-core/tests/phase11_integration.rs` menggunakan mock D-Bus TCP server lokal untuk menguji koneksi, timeout, version mismatch, enumerate, attach/detach, PID reuse guard, event deduplication, provenance, dan Report V4 (JSON + Markdown).
- Menjalankan `cargo fmt --check`, `cargo clippy --workspace --all-targets`, `cargo test --workspace`, dan CI Gradle Android APK build.
- Pengujian pada perangkat fisik (`com.worldance.drama`) dicatat sebagai `NOT RUN` jika tidak ada perangkat fisik/Frida Server aktif di environment CI/Termux.

## 9. Risiko Regresi Phase 1–10

- Perubahan pada `vti-core` hanya menambah modul baru (`frida_client`); modul Phase 1–10 (`engine`, `patch`, `probes`, `tls_deep`, `correlation`, `verification`, `report_v2`, `phase10`) tidak diubah secara breaking.

## 10. Keputusan Implementasi & Alternatif yang Ditolak

- **Dipilih**: Pure-Rust D-Bus-over-TCP client (`re.frida.HostSession`) di `vti-core`.
- **Ditolak**:
  1. `frida-rs` / `libfrida-core.a` static linking: membutuhkan tarball devkit 40+ MB di luar `crates.io` dan sering bentrok dengan linker Android NDK (`libv8`/`glib`).
  2. Memanggil `frida-ps` / `frida` CLI via `Command`: melanggar aturan larangan ketergantungan pada Frida CLI di Termux.
