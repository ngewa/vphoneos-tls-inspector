# Phase 3 Pre-Implementation Audit — VPhoneOS TLS Inspector

## 1. Ringkasan Eksekutif

Audit pra-implementasi dilakukan pada repositori `vphoneos-tls-inspector` (workspace version `0.2.1`, Android `versionCode = 7`, `versionName = "1.2.0"`, branch `main`, HEAD `f40227f`).
Seluruh 40 unit test `vti-core` saat ini berstatus **PASS** (`40 passed; 0 failed`).

Phase 3 bertujuan memperluas aplikasi dari arsitektur **Read-Only** menjadi arsitektur **Dua Mode Terpisah**:
1. `READ_ONLY` — mode default yang seluruh fitur Phase 1 dan Phase 2-nya harus tetap utuh tanpa regresi.
2. `CONTROLLED_PATCH` — mode modifikasi terbatas dengan otorisasi eksplisit, konfirmasi pengguna, backup tervalidasi, atomic write, conflict detection, rollback, dan audit trail JSON, khusus untuk konfigurasi dan test fixture milik sendiri yang diotorisasi.
3. **Runtime TLS Observer (Phase 2D)** — ekstensi diagnostik runtime **read-only** untuk memetakan modul, resolusi simbol ELF/mapping, observasi handshake/callback/QUIC/korelasi soket tanpa memodifikasi argumen, callback, return value, atau sertifikat.

---

## 2. Status Git & Working Tree Saat Audit

Berdasarkan `git status --short`:
- `M AGENTS.md`
- `M Cargo.lock`
- `M README.md`
- `?? Report/`

Semua perubahan existing pengguna di atas dipertahankan dan tidak disentuh/dihapus.

---

## 3. Audit Dokumen Proyek

- **`AGENTS.md`**: Mewajibkan version bump di `android/app/build.gradle.kts` (`versionCode` +1, `versionName` SemVer) serta `Cargo.toml` (`[workspace.package] version`) setiap kali ada perubahan pada kode Android maupun core/CLI/JNI Rust. Root (`su`) harus opsional dan hanya aktif jika diaktifkan secara eksplisit.
- **`ARCHITECTURE.md`**: Menjelaskan arsitektur terpusat di `vti-core` yang dipakai bersama oleh `vti-cli` dan `vti-android` (JNI `VtiBridge`) + Jetpack Compose UI.
- **`BUILD.md`**: Menjelaskan penggunaan `CARGO_TARGET_DIR=/data/data/com.termux/files/home/.cache/vphoneos-tls-target` karena `/storage/emulated/0` berstatus `noexec`, serta build APK via GitHub Actions / Gradle 8.7 + SDK 34.
- **`README.md`**: Mendokumentasikan struktur proyek dan 6 subcommand CLI saat ini (`version`, `environment`, `audit`, `processes`, `libraries`, `report`).
- **`TEST_PLAN.md`**: Memuat matriks pengujian Phase 1 (Unit, T01–T12) di mana CLI/core diuji di Termux & VPhoneOS, sedangkan APK build bergantung pada Android SDK / CI.

---

## 4. Audit Workspace Rust (`crates/`)

### 4.1 `crates/vti-core` (`v0.2.1`)
- **`lib.rs`**: Mengekspor `engine`, `error`, `models`, `probes`, `sys`. Belum ada modul `patch` maupun probe `runtime_tls`.
- **`error.rs`**: `VtiError` memiliki varian `PermissionDenied`, `NotFound`, `Io`, `Parse`, `Cancelled`, `InvalidInput`. Untuk Phase 3, perlu varian/kode error tambahan untuk penolakan mode/otorisasi, pelanggaran kebijakan target, konflik hash, dan kegagalan rollback tanpa merusak varian Phase 1.
- **`models.rs`**:
  - Berisi `PermissionMode` (`Standard`, `Elevated`), `Verdict`, `Confidence`, `SelinuxState`, `LibraryLoadStatus`, `EnvironmentInfo`, `ProcessDiscoveryStatus`, `ObserverAccessStatus`, `RootCapabilityStatus`, `RootInfo`, `ProcessEntry`, `ProcessObserverResult`, `LibraryClassification`, `ScanCompletion`, `MapsScanMetadata`, `EvidenceCategory`, `ProcessLibraryAttribution`, `LibraryInventoryItem`, `NetworkStackHint`, `NativeLibraryAnalysis`, `DiagnosticCheck`, `ReportSummary`, `ScanConfig`, `FridaEnvironmentInfo`, `DiagnosticReport`.
  - `default_target_libraries()` sudah mencakup `libsscronet.so`, `libttboringssl.so`, `libttcrypto.so`, `libcronet.so`, `libboringssl.so`, `libssl.so`, `libcrypto.so`, dll.
- **`engine.rs`**:
  - `run_audit()` mengorkestrasi 6 probe (`environment`, `root`, `selinux`, `processes`, `libraries`, `frida`) + `native_analysis`.
  - `DiagnosticReport.phase` diisi `"PHASE_2C_READ_ONLY"` dan `mode` diisi `"read-only"`.
  - Memiliki 4 unit test termasuk `test_phase_2d_regression_matrix_all_classifications`.
- **`probes/`**:
  - `environment.rs` (1 test), `root.rs` (2 test), `selinux.rs` (1 test), `processes.rs` (3 test), `libraries.rs` (19 test), `native_analysis.rs` (6 test), `frida.rs` (2 test).
  - `native_analysis.rs` mem-parsing ELF via `goblin` untuk `.dynsym` dan string marker. Saat ini `is_interesting_tls_symbol()` belum mencakup seluruh simbol QUIC/BoringSSL target Phase 2D (`SSL_CTX_set_quic_method`, `SSL_set_quic_use_legacy_codepoint`, `SSL_set_quic_transport_params`, `SSL_process_quic_post_handshake`, `SSL_provide_quic_data`).
- **`sys.rs`** (2 test): Berisi `CancelToken`, `now_epoch_secs()`, `observe_file_bounded()`, `sha256_file_bounded()`, dan eksekusi `su` read-only opsional.

### 4.2 `crates/vti-cli` (`v0.2.1`)
- Menggunakan `clap` (`Parser`, `Subcommand`, `ValueEnum`).
- Subcommand saat ini: `version`, `environment`, `audit`, `processes`, `libraries`, `report`.
- Belum memiliki subcommand `mode`, `patch` (`plan`, `validate`, `apply`, `rollback`, `history`), dan `runtime` (`observe`).

### 4.3 `crates/vti-android` (`v0.2.1`)
- `cdylib` (`libvti_android.so`) menggunakan crate `jni`.
- Ekspos 5 fungsi JNI di `VtiBridge`:
  - `nativeGetVersion`
  - `nativeRunEnvironment`
  - `nativeRunAudit`
  - `nativeExportMarkdown`
  - `nativeCancelScan`
- Belum ada fungsi JNI untuk `OperationMode`, Patch Engine (`plan`, `validate`, `apply`, `rollback`, `history`, `backups`, `audit_log`), dan `RuntimeTlsObserver`.

---

## 5. Audit Android Jetpack Compose UI (`android/`)

- **`android/app/build.gradle.kts`**: `compileSdk = 34`, `minSdk = 24`, `targetSdk = 34`, `versionCode = 7`, `versionName = "1.2.0"`, ABI `arm64-v8a`, Jetpack Compose BOM `2024.09.03`, Material 3 + `material-icons-extended`.
- **`VtiBridge.kt`**: Mendeklarasikan 5 `external fun` yang cocok dengan `crates/vti-android/src/lib.rs`.
- **`InspectorViewModel.kt`**: Mengelola state pemindaian (`isScanning`, `reportJson`, `reportMarkdown`, `parsedReport`, `elevatedMode`, `targetPackageFilter`, `darkThemeOverride`) melalui `SharedPreferences` (`vti_settings`).
- **`MainActivity.kt`**: Memiliki 9 `ScreenTab` (`Dashboard`, `Environment`, `Scan`, `Processes`, `Libraries`, `TlsStack`, `Reports`, `Settings`, `About`) dengan `FilterChip` scrollable di `bottomBar`.

---

## 6. Asumsi Read-Only yang Tertanam dalam Kode

1. **`crates/vti-core/src/engine.rs`**:
   - `DiagnosticReport.phase` di-hardcode `"PHASE_2C_READ_ONLY"` dan `mode` `"read-only"`.
   - `engine::tests::test_json_and_markdown_serialization` memeriksa `parsed["phase"] == "PHASE_1_READ_ONLY"` pada `sample_report()`.
2. **`crates/vti-cli/src/main.rs`**:
   - Deskripsi `#[command(about = "... (Phase 1 - Read-Only Native CLI)")]` dan `Commands::Version` mencetak `(PHASE_1_READ_ONLY)`.
3. **`crates/vti-android/src/lib.rs`**:
   - `nativeGetVersion` mencetak `(PHASE_1_READ_ONLY)`.
4. **`android/.../MainActivity.kt`**:
   - `AboutScreen` menampilkan teks kebijakan `"100% Read-Only..."`.
5. **`crates/vti-core/src/probes/native_analysis.rs` & `sys.rs`**:
   - Seluruh helper I/O hanya membuka file dengan `File::open` (read-only); belum ada mekanisme atomic write, backup directory, atau audit log writer.

---

## 7. Daftar Unit Test yang Harus Dipertahankan (40 Test)

Seluruh 40 unit test existing di `vti-core` wajib tetap lulus tanpa modifikasi perilaku Phase 1 / Phase 2:
- `engine::tests` (4 test): verdict aggregation, JSON/Markdown serialization, standard/elevated consistency, phase 2d regression matrix.
- `probes::environment::tests` (1 test)
- `probes::frida::tests` (2 test)
- `probes::libraries::tests` (19 test)
- `probes::native_analysis::tests` (6 test)
- `probes::processes::tests` (3 test)
- `probes::root::tests` (2 test)
- `probes::selinux::tests` (1 test)
- `sys::tests` (2 test)

---

## 8. Rencana Implementasi Bertahap Phase 3

1. **Model & Error (`vti-core`)**: Tambahkan `OperationMode`, `PatchAuthorization`, `PatchPlan`, `PatchOperation`, `PatchResult`, `PatchBackup`, `PatchRollbackResult`, serta model `RuntimeTlsObservation` dan `VtiError` untuk policy/conflict/authorization.
2. **Patch Engine (`crates/vti-core/src/patch/`)**: `mod.rs`, `plan.rs`, `validation.rs`, `backup.rs`, `executor.rs`, `rollback.rs`, `audit.rs` — hanya mendukung konfigurasi dan test fixture yang diotorisasi; menolak binary/APK pihak ketiga dan modifikasi verifikasi TLS/pinning.
3. **Runtime TLS Observer (`crates/vti-core/src/probes/runtime_tls.rs`)**: Observasi read-only untuk `libsscronet.so`, `libttboringssl.so`, `libttcrypto.so`, resolusi simbol target (`SSL_do_handshake`, `SSL_CTX_set_custom_verify`, `SSL_CTX_set_quic_method`, `SSL_set_quic_use_legacy_codepoint`, `SSL_set_quic_transport_params`, `SSL_process_quic_post_handshake`, `SSL_provide_quic_data`), korelasi `/proc/<pid>/net/{tcp,udp}`, dan klasifikasi `UNKNOWN` jika bukti runtime tidak tersedia.
4. **CLI (`vti-cli`)**: Tambahkan `vti mode`, `vti patch {plan,validate,apply,rollback,history}`, dan `vti runtime observe`.
5. **JNI & Android UI**: Tambahkan bridge JNI di `vti-android` & `VtiBridge.kt`, state di `InspectorViewModel.kt`, serta 8 layar Compose Material 3 baru di `MainActivity.kt` (atau file terpisah agar bersih).
6. **Testing, Versioning & Dokumentasi**: Tambahkan unit test lengkap untuk Patch Engine & Runtime Observer, bump versi Rust (`0.3.0`) & Android (`versionCode = 8`, `versionName = "1.3.0"`), serta buat 4 dokumen Phase 3 dan perbarui `README.md`, `ARCHITECTURE.md`, `BUILD.md`, `AGENTS.md`.
