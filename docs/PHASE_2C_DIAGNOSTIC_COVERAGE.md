# Cakupan Diagnostik Phase 2C (`PHASE_2C_DIAGNOSTIC_COVERAGE.md`)

**Proyek:** `vphoneos-tls-inspector`  
**Fase:** Phase 2C — Diagnostic Coverage  
**Mode:** Strictly Read-Only Target Inspection

---

## 1. Kategori Bukti Eksplisit (`EvidenceCategory`)

| Kategori Bukti | Kondisi Pemicu | Klasifikasi (`LibraryClassification`) |
| :--- | :--- | :--- |
| `MAPPING_OBSERVED` | Minimal satu segmen mapping `.so` terobservasi di `/proc/<pid>/maps` | `LOADED` |
| `COMPLETE_SCAN_ABSENCE` | Identitas proses terverifikasi, `completion == EOF`, dan tidak ada mapping target | `NOT_LOADED` |
| `PARTIAL_SCAN` | `completion == SAFETY_LIMIT`, `PROCESS_DISAPPEARED`, atau `READ_ERROR` | `UNKNOWN` |
| `PERMISSION_DENIED` | Pembacaan `/proc/<pid>/maps` ditolak izin (`EACCES`) | `UNKNOWN` |
| `PROCESS_IDENTITY_UNVERIFIED` | Identitas proses tidak cocok/tidak terverifikasi atau PID reuse terdeteksi | `UNKNOWN` |
| `INVALID_MAPPING_ENTRY` | Tidak ada baris valid pada `/proc/<pid>/maps` (`INVALID_DATA`) | `UNKNOWN` |

---

## 2. Cakupan Path, ABI, Duplikat, & Atribusi Proses

- **Normalisasi Path & `(deleted)`**: Path dengan pemisah ganda (`//`) dinormalisasi, sedangkan entri berakhiran ` (deleted)` dicatat dengan `is_deleted_mapping = true` tanpa upaya hashing berkas yang sudah terhapus.
- **Deduplikasi & Hitungan Mapping**: Segmen ganda (`r--p`, `r-xp`, `rw-p`) untuk library yang sama dideduplikasi di `observed_paths` sambil mencatat total segmen di `mapping_count`.
- **Deteksi ABI**: Mengenali segmen `/lib/arm64/`, `/lib/arm64-v8a/`, `/lib/arm/`, `/lib/armeabi-v7a/`, `/lib/x86_64/`, `/lib/x86/`, dan `/lib64/`.
- **Atribusi Per-Proses**: `process_attributions` memetakan setiap PID ke `process_name`, `mapping_count`, `paths`, `detected_abis`, dan `has_deleted_mapping`.
- **Target Konfigurabel**: Mendukung daftar library target khusus melalui `ScanConfig::target_libraries` dan flag CLI `--lib` (default tetap 5 library target awal).
