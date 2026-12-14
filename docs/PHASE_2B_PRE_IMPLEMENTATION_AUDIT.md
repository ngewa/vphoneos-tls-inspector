# Audit Pra-Implementasi Phase 2B (`PHASE_2B_PRE_IMPLEMENTATION_AUDIT.md`)

**Proyek:** `vphoneos-tls-inspector`  
**Fase:** Phase 2B — Process & Permission Reliability  
**Mode:** Strictly Read-Only Target Inspection

---

## 1. Berkas Sumber yang Diaudit

1. **`crates/vti-core/src/models.rs`**:
   - `ProcessEntry` hanya memuat `pid`, `name`, `uid`, dan `accessible: bool`. Belum memiliki `start_time_ticks` (`/proc/<pid>/stat` field 22), `discovery_status`, maupun `access_status`.
   - `ProcessObserverResult` hanya menyimpan `total_pid_dirs_seen`, `accessible_count`, `permission_denied_count`, dan `processes`. Kegagalan `NotFound` (proses menghilang saat pemindaian), `InvalidData`, dan error lain tercampur atau diabaikan tanpa pencacahan terpisah.
   - `RootInfo` hanya memuat `permission_mode`, `real_uid`, `effective_uid`, `su_paths_found`, dan `privileged_readonly_possible: bool`. Belum membedakan `ROOT_BINARY_PRESENT`, `ROOT_BINARY_ABSENT`, `ROOT_COMMAND_SUCCEEDED`, `ROOT_COMMAND_REJECTED`, dan `ROOT_CAPABILITY_UNKNOWN`.
   - Belum ada tipe klasifikasi `ObserverAccessStatus` untuk membedakan `ACCESS_GRANTED`, `ACCESS_DENIED`, `FILE_NOT_FOUND`, `PROCESS_DISAPPEARED`, `INVALID_DATA`, dan `UNKNOWN_ERROR`.
2. **`crates/vti-core/src/sys.rs`**:
   - `read_file_bounded` dan `read_lines_bounded` mengembalikan `Result<T, VtiError>`, tetapi banyak pemanggil memakai `.ok()` sehingga kegagalan izin/hilangnya proses runtuh menjadi `None`/kosong.
   - `run_readonly_cmd` hanya mendeteksi `"permission denied"` pada `stderr`; penolakan `su` dengan exit code non-nol tanpa teks `"permission denied"` tidak dibedakan dari error I/O umum.
3. **`crates/vti-core/src/probes/processes.rs`**:
   - `collect(max_procs, cancel)` memanggil `parse_cmdline` dua kali pada baris yang sama dan tetap membaca `cmdline`/`comm`/`status` meski `processes.len() >= max_procs` (kecuali untuk menghitung `accessible_count`).
   - Error selain `PermissionDenied` (`NotFound` karena proses keluar di tengah scan, `InvalidData`, atau `Io`) diabaikan oleh lengan `_ => continue`.
   - Belum membaca `/proc/<pid>/stat` field 22 (`starttime`) untuk mendeteksi *PID reuse* dan verifikasi identitas proses (PID, UID, cmdline, package/process identity, start-time).
   - Belum mengklasifikasikan hasil penemuan proses target (`PROCESS_FOUND`, `PROCESS_NOT_FOUND`, `PROCESS_DISAPPEARED`, `PROCESS_DISCOVERY_DENIED`, `PROCESS_IDENTITY_MISMATCH`, `PROCESS_IDENTITY_UNKNOWN`).
4. **`crates/vti-core/src/probes/root.rs`**:
   - `detect_su_paths` memeriksa keberadaan biner `su` via `symlink_metadata`, sedangkan `collect` dalam mode `Standard` tidak mengeksekusi `su` (sesuai aturan keamanan) dan dalam mode `Elevated` hanya menghasilkan `priv_ok: bool`.
   - Belum ada `RootCapabilityStatus` yang secara eksplisit menyatakan bahwa keberadaan biner `su` (`ROOT_BINARY_PRESENT`) tidak sama dengan akses root yang dapat dipakai (`ROOT_COMMAND_SUCCEEDED` vs `ROOT_COMMAND_REJECTED` vs `ROOT_CAPABILITY_UNKNOWN`).
5. **`crates/vti-core/src/probes/libraries.rs`**:
   - `verify_process_identity` memakai `.ok()` pada pembacaan `cmdline`/`comm` sehingga tidak membedakan proses yang menghilang, izin ditolak, dan identitas tidak cocok.
   - `scan_pid_maps_adaptive` hanya memeriksa identitas proses *sebelum* membuka `/proc/<pid>/maps` (celah TOCTOU) dan tidak membandingkan `starttime` (`/proc/<pid>/stat` field 22) sebelum dan sesudah pembacaan `maps` untuk mendeteksi *PID reuse*.
   - Ketika `target_pkg` diberikan dan tidak ada PID yang cocok di `procs.processes`, `collect` menyisipkan `std::process::id()` lalu membiarkan `primary_meta` bernilai `None`, sehingga `effective_completion` jatuh ke `ScanCompletion::ReadError` alih-alih status ketiadaan proses target yang akurat.
6. **`crates/vti-cli/src/main.rs`**:
   - Subcommand `audit`, `processes`, dan `libraries` menampilkan ringkasan proses dan root. Penambahan field Phase 2B harus bersifat aditif agar output JSON/CLI lama tetap kompatibel.

---

## 2. Batasan Keamanan & Potensi Regresi

- **Batasan Keamanan**: Tetap 100% read-only; tidak ada modifikasi APK `com.worldance.drama`, tidak ada ptrace/Frida/injeksi, tidak ada bypass SSL, dan tidak ada perubahan konfigurasi SELinux/root. Pada mode `Standard`, `su` tetap tidak dieksekusi.
- **Potensi Regresi**:
  - Konsumen JSON Phase 1 & Phase 2A (`vti-cli`, `vti-android`, dan unit test yang ada) mengandalkan field lama (`accessible_count`, `permission_denied_count`, `privileged_readonly_possible`, `load_status`, `classification`, `maps_scan_metadata`).
  - Solusi: seluruh perubahan pada `models.rs` dan output JSON bersifat **aditif** dengan `#[serde(default)]` bila diperlukan; signature fungsi publik lama tetap dipertahankan.

---

## 3. Desain Implementasi Phase 2B

1. **2B.1 Process Discovery (`models.rs`, `probes/processes.rs`)**:
   - Tambah enum `ProcessDiscoveryStatus`: `PROCESS_FOUND`, `PROCESS_NOT_FOUND`, `PROCESS_DISAPPEARED`, `PROCESS_DISCOVERY_DENIED`, `PROCESS_IDENTITY_MISMATCH`, `PROCESS_IDENTITY_UNKNOWN`.
   - Tambah parser `/proc/<pid>/stat` (`parse_proc_stat_start_time`) yang aman terhadap nama proses (`comm`) di dalam tanda kurung `(...)` yang dapat berisi spasi atau tanda kurung bersarang, mengambil field ke-22 (`starttime` dalam clock ticks).
   - Tambah `start_time_ticks: Option<u64>` dan `access_status: ObserverAccessStatus` pada `ProcessEntry`, serta `disappeared_count`, `error_count`, dan `discovery_status: Option<ProcessDiscoveryStatus>` pada `ProcessObserverResult`.
   - Tambah fungsi `discover_target_process` / `classify_process_discovery` yang mengevaluasi kecocokan PID, UID, cmdline/comm, package/process identity, dan konsistensi `start_time_ticks`.
2. **2B.2 Permission-Aware Observer (`models.rs`, `sys.rs`)**:
   - Tambah enum `ObserverAccessStatus`: `ACCESS_GRANTED`, `ACCESS_DENIED`, `FILE_NOT_FOUND`, `PROCESS_DISAPPEARED`, `INVALID_DATA`, `UNKNOWN_ERROR`.
   - Tambah `ObservedRead<T>` serta `observe_file_bounded` dan `observe_lines_bounded` di `sys.rs` agar error I/O tidak pernah runtuh menjadi hasil kosong/sukses semu.
3. **2B.3 Root Capability Detection (`models.rs`, `probes/root.rs`)**:
   - Tambah enum `RootCapabilityStatus`: `ROOT_BINARY_PRESENT`, `ROOT_BINARY_ABSENT`, `ROOT_COMMAND_SUCCEEDED`, `ROOT_COMMAND_REJECTED`, `ROOT_CAPABILITY_UNKNOWN`.
   - Tambah `capability_status: RootCapabilityStatus` pada `RootInfo` serta pisahkan probe keberadaan biner (`su_paths_found`) dari eksekusi `su -c id -u` pada mode `Elevated`.
4. **2B.4 Race Conditions (`probes/processes.rs`, `probes/libraries.rs`)**:
   - Catat `start_time_ticks` sebelum dan sesudah pembacaan `/proc/<pid>/maps`. Jika `start_time_ticks` berubah (PID reuse) atau `/proc/<pid>` menghilang selama pemindaian, tandai `process_identity_verified = Some(false)` / `ScanCompletion::ProcessDisappeared` sehingga tidak pernah menghasilkan klaim palsu `NOT_LOADED` atau `LOADED` dari proses lain.
   - Perbaiki kasus `target_pkg` tidak ditemukan di `libraries::collect` agar tidak jatuh ke `ScanCompletion::ReadError` saat tidak ada proses target yang aktif.
5. **2B.5 Unit Test Deterministik**:
   - Tambah unit test deterministik untuk setiap varian `ProcessDiscoveryStatus`, `ObserverAccessStatus`, `RootCapabilityStatus`, parsing `/proc/<pid>/stat` (termasuk `comm` berspasi/kurung), deteksi PID reuse, dan simulasi race condition.
