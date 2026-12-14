# Implementasi Phase 2A (`PHASE_2A_IMPLEMENTATION.md`)

**Proyek:** `vphoneos-tls-inspector`  
**Fase:** Phase 2A — Adaptive Scanner & Diagnostic Reliability  
**Mode:** Strictly Read-Only Target Inspection

---

## 1. Ringkasan Perubahan
1. **`crates/vti-core/src/models.rs`**:
   - Menambahkan enum `LibraryClassification` (`LOADED`, `NOT_LOADED`, `UNKNOWN`), `ScanCompletion` (`EOF`, `SAFETY_LIMIT`, `PERMISSION_DENIED`, `PROCESS_DISAPPEARED`, `READ_ERROR`, `INVALID_DATA`), dan struct `MapsScanMetadata` (`total_lines`, `scanned_lines`, `truncated`, `scan_limit`, `completion`, `read_error`, `process_identity_verified`).
   - Menambahkan `classification` pada `LibraryInventoryItem` dan `maps_scan_metadata` pada `DiagnosticReport` sambil mempertahankan field Phase 1 (`load_status`, `libraries`, `checks`) untuk kompatibilitas mundur.
   - Mengubah default `ScanConfig` menjadi `initial_scan_limit: 1024`, `max_maps: 65_536`.
2. **`crates/vti-core/src/probes/libraries.rs`**:
   - Mengimplementasikan `scan_maps_reader<R: BufRead>` dengan ekspansi batas progresif (`1024 -> 2048 -> 4096 -> 8192 -> ...`) hingga `EOF` terkonfirmasi atau `hard_cap` tercapai.
   - Menambahkan validasi format baris maps (`is_valid_maps_line`) dan verifikasi identitas proses (`verify_process_identity`, `matches_process_identity`).
   - Menerapkan aturan klasifikasi ketat `classify_library_evidence`: `NOT_LOADED` hanya diberikan bila identitas proses terverifikasi **dan** `completion == EOF` **dan** tidak ditemukan mapping.
   - Mengagregasi metadata pemindaian lintas PID target agar tidak tertimpa oleh proses helper berbaris sedikit.
3. **`crates/vti-core/src/engine.rs`, `crates/vti-cli/src/main.rs`, `crates/vti-android/src/lib.rs`, `android/.../MainActivity.kt`**:
   - Mengekspos `maps_scan_metadata` dan `classification` pada JSON, Markdown, output CLI, serta `LibrariesScreen` di Android Compose.
