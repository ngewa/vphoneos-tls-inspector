# Audit Pra-Implementasi Phase 2D (`PHASE_2D_PRE_IMPLEMENTATION_AUDIT.md`)

**Proyek:** `vphoneos-tls-inspector`  
**Fase:** Phase 2D — Regression & GUI/CLI Parity  
**Mode:** Strictly Read-Only Target Inspection

---

## 1. Cakupan Audit Regresi (`crates/vti-core`)

1. **Matriks Regresi 2D.1**:
   - **Target aktif (`PROCESS_FOUND` + `EOF`)**: Library yang terobservasi di `/proc/<pid>/maps` menghasilkan `LOADED` (`MAPPING_OBSERVED`), sedangkan library lain pada scan `EOF` lengkap dengan identitas terverifikasi menghasilkan `NOT_LOADED` (`COMPLETE_SCAN_ABSENCE`).
   - **Target tidak aktif (`PROCESS_NOT_FOUND`)**: Ketika `target_pkg` diberikan dan tidak ada proses yang cocok di `ProcessObserverResult`, `libraries::collect_with_targets` menghasilkan `UNKNOWN` (`PROCESS_IDENTITY_UNVERIFIED`), `maps_scan_metadata = None`, dan tidak pernah melaporkan `ReadError`.
   - **Izin ditolak (`ACCESS_DENIED`)**: Kegagalan `PermissionDenied` saat membaca `maps` atau `/proc/<pid>` menghasilkan `UNKNOWN` (`PERMISSION_DENIED`) dan tidak pernah diruntuhkan menjadi `NOT_LOADED` atau hasil kosong.
   - **Proses menghilang / PID reuse (`PROCESS_DISAPPEARED`)**: Kegagalan `NotFound` atau perbedaan `starttime` (`/proc/<pid>/stat` field 22) sebelum dan sesudah baca `maps` menghasilkan `UNKNOWN` (`PROCESS_DISAPPEARED`) serta mengosongkan mapping agar tidak ada atribusi silang antar proses.
   - **Ketidakcocokan identitas (`PROCESS_IDENTITY_MISMATCH`)**: Ketika `process_identity_verified == false`, bahkan jika `completion == EOF`, klasifikasi wajib tetap `UNKNOWN` (`PROCESS_IDENTITY_UNVERIFIED`).
   - **Batas aman (`SAFETY_LIMIT`)**: Pemindaian yang terhenti pada `hard_cap` sebelum `EOF` menghasilkan `UNKNOWN` (`PARTIAL_SCAN`), `truncated = true`, dan `total_lines = None`.
   - **Entri malformed (`INVALID_DATA`)**: Baris `/proc/<pid>/maps` yang seluruhnya tidak valid menghasilkan `ScanCompletion::InvalidData`, `UNKNOWN`, dan `EvidenceCategory::InvalidMappingEntry`.
   - **Konsistensi Mode `Standard` vs `Elevated`**: Mode `Elevated` yang ditolak (`ROOT_COMMAND_REJECTED`) maupun yang berhasil (`ROOT_COMMAND_SUCCEEDED`) tidak boleh merusak atau mengubah aturan klasifikasi library (`LOADED` / `NOT_LOADED` / `UNKNOWN`) maupun agregasi verdict (`UNKNOWN` tidak pernah menjadi `FAIL`).
2. **Paritas CLI / JNI (`crates/vti-cli`, `crates/vti-android`)**:
   - `vti-cli` dan `vti-android` sama-sama memakai `ScanConfig::default()` adaptif (`initial_scan_limit = 1024`, `max_maps = 65_536`, 5 target library default) serta meneruskan seluruh field JSON Phase 1–2C secara konsisten.

---

## 2. Rencana Pengujian Regresi Terpadu

Menambahkan modul `tests` regresi matriks penuh (`phase_2d_regression_matrix`) di `crates/vti-core/src/engine.rs` yang menguji seluruh skenario Matriks 2D.1 secara deterministik (termasuk serialisasi JSON/Markdown dan konsistensi `Standard` vs `Elevated`).
