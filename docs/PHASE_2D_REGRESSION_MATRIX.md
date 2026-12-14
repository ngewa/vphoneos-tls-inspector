# Matriks Regresi Phase 2D (`PHASE_2D_REGRESSION_MATRIX.md`)

**Proyek:** `vphoneos-tls-inspector`  
**Fase:** Phase 2D — Regression & GUI/CLI Parity  
**Mode:** Strictly Read-Only

---

## 1. Matriks Regresi 2D.1 (Unit Test `vti-core` + Live VPhoneOS)

| Kasus Uji | Kondisi Input / Simulasi | Ekspektasi Klasifikasi & Bukti | Verifikasi Unit (`engine.rs` / `libraries.rs`) | Verifikasi Live VPhoneOS (`127.0.0.1:6556`) |
| :--- | :--- | :--- | :--- | :--- |
| Target Aktif (`LOADED`) | Proses target berjalan, mapping `.so` terobservasi sebelum `EOF` | `LOADED` / `MAPPING_OBSERVED`, `mapping_count >= 1`, `pid_reused=false` | **PASS** (`test_phase_2d_regression_matrix_all_classifications`, `test_01`) | **PASS** (`com.worldance.drama` PID `18558`: `libsscronet.so`, `libttboringssl.so`, `libmetasec_ml.so` = `LOADED`) |
| Target Aktif (`NOT_LOADED`) | Pemindaian `/proc/<pid>/maps` selesai hingga `EOF`, identitas terverifikasi, `.so` tidak ada | `NOT_LOADED` / `COMPLETE_SCAN_ABSENCE` | **PASS** (`test_phase_2d_regression_matrix_all_classifications`, `test_03`) | **PASS** (`libpglarmor.so`, `libttmverify.so`, `libmissing_probe.so` = `NOT_LOADED` pada `completion=EOF`) |
| Target Tidak Aktif | `PROCESS_NOT_FOUND` (`target_pkg` tidak berjalan) | `UNKNOWN` / `PROCESS_IDENTITY_UNVERIFIED`, `maps_scan_metadata=null`, tanpa `ReadError` | **PASS** (`test_phase_2d_regression_matrix_all_classifications`) | **PASS** (`com.worldance.drama.inactive_probe`: 5/5 `UNKNOWN`, `maps_scan_metadata=null`) |
| Batas Aman Tercapai | `SAFETY_LIMIT` sebelum `EOF` (`--max-maps 128`) | `UNKNOWN` / `PARTIAL_SCAN`, `truncated=true` | **PASS** (`test_phase_2d_regression_matrix_all_classifications`, `test_04`, `test_10`) | **PASS** (`--max-maps 128`: 5/5 `UNKNOWN` / `PARTIAL_SCAN`, `completion=SAFETY_LIMIT`, `scanned_lines=128`) |
| Akses Ditolak | `ACCESS_DENIED` (`PermissionDenied` pada `/proc/<pid>/maps`) | `UNKNOWN` / `PERMISSION_DENIED` | **PASS** (`test_phase_2d_regression_matrix_all_classifications`, `test_05`) | Terverifikasi di unit test deterministik |
| Proses Menghilang & PID Reuse | `PROCESS_DISAPPEARED` / `starttime` berubah saat scan | `UNKNOWN` / `PROCESS_IDENTITY_UNVERIFIED`, `pid_reused=true` saat reuse | **PASS** (`test_phase_2d_regression_matrix_all_classifications`, `test_06`, `test_13`, `test_14`) | `pid_reused=false` terverifikasi pada scan valid |
| Ketidakcocokan Identitas | `PROCESS_IDENTITY_MISMATCH` (`cmdline`/`comm` tidak cocok) | `UNKNOWN` / `PROCESS_IDENTITY_UNVERIFIED` | **PASS** (`test_phase_2d_regression_matrix_all_classifications`, `test_11`) | Terverifikasi di unit test deterministik |
| Baris Maps Rusak | `INVALID_DATA` / entri `maps` malformed | `UNKNOWN` / `INVALID_MAPPING_ENTRY` | **PASS** (`test_phase_2d_regression_matrix_all_classifications`, `test_08`) | Terverifikasi di unit test deterministik |
| Konsistensi Standard vs Elevated | Mode `Standard` vs `Elevated` pada perangkat yang sama | Tidak ada korupsi state; `ROOT_BINARY_PRESENT` vs `ROOT_COMMAND_REJECTED` | **PASS** (`test_standard_elevated_classification_consistency`, `test_phase_2d_regression_matrix_all_classifications`) | **PASS** (`Standard` vs `Elevated` menghasilkan inventaris identik & status root akurat) |
