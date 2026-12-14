# Implementasi Phase 2B (`PHASE_2B_IMPLEMENTATION.md`)

**Proyek:** `vphoneos-tls-inspector`  
**Fase:** Phase 2B — Process & Permission Reliability  
**Mode:** Strictly Read-Only Target Inspection

---

## 1. Ringkasan Perubahan

1. **`crates/vti-core/src/models.rs`**:
   - Menambahkan enum `ProcessDiscoveryStatus` (`PROCESS_FOUND`, `PROCESS_NOT_FOUND`, `PROCESS_DISAPPEARED`, `PROCESS_DISCOVERY_DENIED`, `PROCESS_IDENTITY_MISMATCH`, `PROCESS_IDENTITY_UNKNOWN`).
   - Menambahkan enum `ObserverAccessStatus` (`ACCESS_GRANTED`, `ACCESS_DENIED`, `FILE_NOT_FOUND`, `PROCESS_DISAPPEARED`, `INVALID_DATA`, `UNKNOWN_ERROR`).
   - Menambahkan enum `RootCapabilityStatus` (`ROOT_BINARY_PRESENT`, `ROOT_BINARY_ABSENT`, `ROOT_COMMAND_SUCCEEDED`, `ROOT_COMMAND_REJECTED`, `ROOT_CAPABILITY_UNKNOWN`).
   - Menambahkan field aditif (dengan `#[serde(default)]` untuk kompatibilitas mundur):
     - `RootInfo.capability_status`
     - `ProcessEntry.start_time_ticks`, `ProcessEntry.access_status`
     - `ProcessObserverResult.disappeared_count`, `ProcessObserverResult.error_count`, `ProcessObserverResult.discovery_status`
     - `MapsScanMetadata.pid_reused`
2. **`crates/vti-core/src/sys.rs`**:
   - Menambahkan `ObservedRead<T>`, `classify_io_error`, `classify_vti_error`, `observe_file_bounded`, dan `observe_lines_bounded` agar kegagalan izin, berkas tidak ditemukan, proses menghilang, atau data tidak valid tidak pernah diruntuhkan menjadi hasil kosong.
3. **`crates/vti-core/src/probes/processes.rs`**:
   - Menambahkan `parse_proc_stat_start_time` untuk membaca field ke-22 (`starttime`) dari `/proc/<pid>/stat` secara aman terhadap nama `comm` yang mengandung spasi/tanda kurung.
   - Menambahkan `read_proc_start_time`, `verify_pid_not_reused`, dan `classify_process_discovery`.
   - Memperbarui `collect` agar memakai observer sadar-izin (`observe_file_bounded` / `observe_lines_bounded`), menghitung `disappeared_count` dan `error_count` terpisah, menghindari pemanggilan ganda `parse_cmdline`, serta mengisi `start_time_ticks` dan `discovery_status`.
4. **`crates/vti-core/src/probes/root.rs`**:
   - Menambahkan `classify_root_capability` dan memperbarui `collect` agar keberadaan biner `su` (`ROOT_BINARY_PRESENT`) terpisah tegas dari kapabilitas eksekusi root (`ROOT_COMMAND_SUCCEEDED` vs `ROOT_COMMAND_REJECTED` vs `ROOT_CAPABILITY_UNKNOWN`). Mode `Standard` tetap tidak pernah mengeksekusi `su`.
5. **`crates/vti-core/src/probes/libraries.rs`**:
   - Menambahkan penjagaan *PID reuse* dan *race condition* (`apply_pid_reuse_guard`) di `scan_pid_maps_adaptive` dengan membandingkan `starttime` (`/proc/<pid>/stat` field 22) sebelum dan sesudah pembacaan `/proc/<pid>/maps`.
   - Memperbaiki penanganan `target_pkg` ketika proses target tidak aktif pada saat pemindaian agar tidak jatuh ke `ScanCompletion::ReadError`.
   - Menambahkan jalur cepat non-`.so` pada `extract_so_path_from_line`.
6. **`crates/vti-core/src/engine.rs` & `crates/vti-cli/src/main.rs`**:
   - Memperbarui `phase` laporan menjadi `PHASE_2B_READ_ONLY` dan menampilkan `capability_status` pada output Markdown dan CLI manusia tanpa mengubah skema JSON Phase 1 & 2A.

---

## 2. Verifikasi Lokal

- `cargo fmt --all -- --check`: **PASS**
- `cargo clippy --workspace --all-targets -- -D warnings`: **PASS** (0 warning)
- `cargo test --workspace`: **PASS** (`26 passed; 0 failed; 0 ignored` di `vti-core`; `0` test di `vti-cli` dan `vti-android`)
