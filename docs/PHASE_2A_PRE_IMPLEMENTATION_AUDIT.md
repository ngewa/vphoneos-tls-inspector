# Audit Pra-Implementasi Phase 2A (`PHASE_2A_PRE_IMPLEMENTATION_AUDIT.md`)

**Proyek:** `vphoneos-tls-inspector`  
**Fase:** Phase 2A — Adaptive Scanner & Diagnostic Reliability  
**Mode:** Strictly Read-Only Target Inspection

---

## 1. Berkas Sumber & Fungsi Terkait

1. **`crates/vti-core/src/models.rs`**:
   - `ScanConfig` (`max_procs: 256`, `max_maps: 512`, `target_package: Option<String>`).
   - `LibraryLoadStatus` (`FileFound`, `MappingObserved`, `LoadStatusUnknown`, `AccessDenied`).
   - `LibraryInventoryItem` (`name`, `path`, `load_status`, `observed_in_pids`, `sha256`, `note`).
   - `DiagnosticReport`, `DiagnosticCheck`, `ProcessObserverResult`.
2. **`crates/vti-core/src/sys.rs`**:
   - `read_lines_bounded(path: &Path, max_lines: usize) -> Result<Vec<String>, VtiError>`: Berhenti saat `idx >= max_lines` tanpa mengembalikan indikator apakah EOF tercapai atau terpotong.
3. **`crates/vti-core/src/probes/processes.rs`**:
   - `collect(max_procs, cancel)`: Mengenumerasi `/proc/<pid>` dan mem-parsing `cmdline` / `comm` / `status`.
4. **`crates/vti-core/src/probes/libraries.rs`**:
   - `collect(procs, max_maps, target_pkg, cancel)`: Memindai `/proc/<pid>/maps` untuk `self` dan proses yang cocok dengan `target_pkg` (maks 24 PID).
   - `extract_so_paths(lines, max_unique)` dan `classify_target_status(...)`.
5. **`crates/vti-core/src/engine.rs`**:
   - `run_audit(config, cancel)`, `report_to_json(report, pretty)`, `report_to_markdown(report)`.
6. **`crates/vti-cli/src/main.rs`**:
   - Subcommand `audit` dan `libraries` dengan `--max-maps` (default `512`).
7. **`crates/vti-android/src/lib.rs`**:
   - `Java_com_vphoneos_tlsinspector_jni_VtiBridge_nativeRunAudit` dan `nativeExportMarkdown` (menggunakan `max_maps: 512`).
8. **`android/app/src/main/java/com/vphoneos/tlsinspector/MainActivity.kt`**:
   - `LibrariesScreen` menampilkan `load_status` dan `path`/`note`.

---

## 2. Akar Masalah Keterbatasan 512 Baris

- `ScanConfig::default().max_maps` bernilai `512` dan `vti-android` / `vti-cli` memakai nilai default tersebut.
- `read_lines_bounded` memotong pembacaan tepat di baris ke-512 tanpa membedakan **EOF** vs **terpotong batas baca**.
- Pada proses target `com.worldance.drama` (PID `13718`), `/proc/13718/maps` berisi `5.481` baris; mapping `libmetasec_ml.so`, `libsscronet.so`, dan `libttboringssl.so` berada di baris `1125`–`1439`. Akibatnya, pemindaian default berhenti terlalu dini dan melabeli library tersebut sebagai `LoadStatusUnknown`.

---

## 3. Batasan Keamanan & Potensi Regresi

- **Batasan Keamanan**: Semua operasi tetap 100% read-only; tidak ada modifikasi APK, tidak ada ptrace/Frida/injeksi, dan pembacaan tetap memiliki *hard safety cap* agar memori tetap terukur.
- **Potensi Regresi**:
  - Konsumen JSON lama mengharapkan field `load_status` dan `libraries`. Solusi: pertahankan seluruh field lama dan tambahkan field baru (`classification`, `scan_metadata`) secara aditif.
  - Perubahan default batas maps tidak boleh menyebabkan penggunaan memori tak terbatas pada proses besar. Solusi: ekspansi progresif (`initial_limit -> 2x -> ...`) hingga `EOF` atau `hard_safety_cap` (default `65_536` baris).

---

## 4. Desain Implementasi Phase 2A

1. **Model Baru (`models.rs`)**:
   - `LibraryClassification`: `Loaded`, `NotLoaded`, `Unknown`.
   - `ScanCompletion`: `Eof`, `SafetyLimit`, `PermissionDenied`, `ProcessDisappeared`, `ReadError`, `InvalidData`.
   - `MapsScanMetadata`: `total_lines`, `scanned_lines`, `truncated`, `scan_limit`, `completion`, `read_error`, `process_identity_verified`.
   - Tambahkan `classification: LibraryClassification` pada `LibraryInventoryItem` dan `maps_scan_metadata: Option<MapsScanMetadata>` pada `DiagnosticReport` (serta di `evidence` check `native_library_inventory`).
2. **Adaptive Scanner (`probes/libraries.rs`)**:
   - Pembaca adaptif streaming/chunked yang memulai dari `initial_limit` (mis. `1024`), menggandakan batas secara progresif bila belum `EOF`, berhenti seketika saat `EOF` terkonfirmasi, dan berhenti pada `hard_safety_cap` (default `65_536`, atau `config.max_maps.max(65_536)` bila di-override lebih besar).
   - Verifikasi identitas proses (`/proc/<pid>/cmdline` / `comm`) terhadap `target_pkg` sebelum mengizinkan klasifikasi `NOT_LOADED`.
   - Aturan klasifikasi ketat: `LOADED` (mapping ditemukan), `NOT_LOADED` (identitas terverifikasi + `completion == EOF` + tidak ada mapping), `UNKNOWN` (semua kasus parsial/gagal/ditolak izin/hilang/malformed).
3. **Integrasi CLI, JNI, & Android GUI**:
   - `vti-cli` (`libraries` & `audit`) dan `vti-android` menggunakan konfigurasi adaptif yang sama.
   - `report_to_markdown` dan `MainActivity.kt` (`LibrariesScreen`) menampilkan klasifikasi (`LOADED` / `NOT_LOADED` / `UNKNOWN`) dan `completion` kelengkapan pemindaian secara jelas.

---

## 5. Daftar Berkas yang Akan Dimodifikasi

| Berkas | Alasan Perubahan |
| :--- | :--- |
| `crates/vti-core/src/models.rs` | Tambah `LibraryClassification`, `ScanCompletion`, `MapsScanMetadata`, dan field aditif |
| `crates/vti-core/src/probes/libraries.rs` | Implementasi adaptive maps scanner, verifikasi identitas proses, dan 14+ unit test |
| `crates/vti-core/src/engine.rs` | Integrasi `maps_scan_metadata` ke `DiagnosticReport` dan `report_to_markdown` |
| `crates/vti-cli/src/main.rs` | Tampilkan klasifikasi & status `completion` pada output CLI |
| `crates/vti-android/src/lib.rs` | Gunakan `ScanConfig::default()` adaptif agar paritas GUI/CLI terjaga |
| `android/.../MainActivity.kt` | Tampilkan `classification` (`LOADED`/`NOT_LOADED`/`UNKNOWN`) dan status kelengkapan scan |
