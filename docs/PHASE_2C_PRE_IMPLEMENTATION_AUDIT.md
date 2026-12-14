# Audit Pra-Implementasi Phase 2C (`PHASE_2C_PRE_IMPLEMENTATION_AUDIT.md`)

**Proyek:** `vphoneos-tls-inspector`  
**Fase:** Phase 2C — Diagnostic Coverage  
**Mode:** Strictly Read-Only Target Inspection

---

## 1. Berkas Sumber & Kesenjangan Saat Ini

1. **`crates/vti-core/src/probes/libraries.rs`**:
   - **Normalisasi Path & Deteksi `(deleted)`**: `extract_so_path_from_line` memeriksa `path.ends_with(".so")`. Baris `/proc/<pid>/maps` yang berakhiran `.so (deleted)` (mis. library yang di-unmap/upgrade atau *anonymous/deleted* file-backed mapping) saat ini terbuang dan tidak terdeteksi. Selain itu, path dengan `//` atau trailing whitespace belum dinormalisasi.
   - **Penanganan Duplikat Mapping**: `so_set` (`BTreeSet<String>`) langsung melakukan deduplikasi tanpa mencatat jumlah mapping per library/path (`mapping_count`), padahal satu library `.so` di Linux/Android lazim memiliki beberapa segmen (`r--p`, `r-xp`, `rw-p`) dalam `/proc/<pid>/maps`.
   - **Kesadaran ABI dari Path**: Belum mengekstrak ABI dari path seperti `/lib/arm64/`, `/lib/arm64-v8a/`, `/lib64/`, `/lib/arm/`, `/lib/armeabi-v7a/`, `/lib/x86_64/`, `/lib/x86/`.
   - **Atribusi Bukti Per-Proses**: `observed_in_pids` hanya menyimpan daftar `u32`, tanpa atribusi nama proses, jumlah mapping per PID, path per PID, maupun status `(deleted)` per PID.
   - **Daftar Library Konfigurabel**: `TARGET_LIBRARIES` masih *hardcoded* di `collect(...)` tanpa opsi konfigurasi dari `ScanConfig` maupun CLI `--lib`.
   - **Kategori Bukti Eksplisit**: `LibraryClassification` (`LOADED`, `NOT_LOADED`, `UNKNOWN`) belum disertai `EvidenceCategory` yang eksplisit (`MAPPING_OBSERVED`, `COMPLETE_SCAN_ABSENCE`, `PARTIAL_SCAN`, `PERMISSION_DENIED`, `PROCESS_IDENTITY_UNVERIFIED`, `INVALID_MAPPING_ENTRY`).
2. **`crates/vti-core/src/models.rs`**:
   - `LibraryInventoryItem` belum memiliki `evidence_category`, `mapping_count`, `observed_paths`, `detected_abi`, `is_deleted_mapping`, `process_attributions`, maupun `confidence_explanation`.
   - `ScanConfig` belum memiliki `target_libraries: Vec<String>`.
3. **`crates/vti-core/src/engine.rs` & `crates/vti-cli/src/main.rs`**:
   - `engine::run_audit` belum meneruskan `config.target_libraries` ke `libraries::collect`.
   - `report_to_markdown` dan `vti-cli` (`audit`, `libraries`, `report`) belum menampilkan kategori bukti, penjelasan keyakinan, ABI terdeteksi, dan flag `--lib` yang dapat diulang.

---

## 2. Batasan Keamanan & Kompatibilitas Mundur

- **Postur Read-Only**: Seluruh analisis path, ABI, `(deleted)`, dan atribusi proses dilakukan murni dari pembacaan `/proc/<pid>/maps` dan metadata `/proc` secara read-only. Tidak ada bypass SSL, Frida, ptrace, injeksi, atau modifikasi APK `com.worldance.drama`.
- **Kompatibilitas Phase 1–2B**:
  - Seluruh field JSON lama (`load_status`, `classification`, `observed_in_pids`, `maps_scan_metadata`, dll.) dipertahankan.
  - Field baru pada `LibraryInventoryItem` dan `ScanConfig` menggunakan `#[serde(default)]` agar deserialisasi laporan lama tetap kompatibel.
  - Signature publik `libraries::collect(...)` tetap dipertahankan (memanggil `collect_with_targets(..., TARGET_LIBRARIES, ...)`), sehingga pemanggil eksternal lama tidak rusak.

---

## 3. Desain Implementasi Phase 2C

1. **2C.1 Normalisasi Path, Duplikat, `(deleted)`, ABI, & Atribusi Per-Proses**:
   - `normalize_so_path(raw: &str) -> (String, bool)`: membersihkan spasi berlebih, menormalkan `//` berulang, mendeteksi sufiks ` (deleted)` dan mengembalikan `(clean_path, is_deleted)`.
   - `detect_abi_from_path(path: &str) -> Option<&'static str>`: mendeteksi `arm64-v8a` (`/lib/arm64`, `/lib/arm64-v8a`, `/lib64/`), `armeabi-v7a` (`/lib/arm`, `/lib/armeabi-v7a`, `/lib/armeabi`), `x86_64` (`/lib/x86_64`, `/lib64/` bila x86_64), `x86` (`/lib/x86`).
   - `AdaptiveMapsResult` melacak `mapping_counts: BTreeMap<String, usize>` (selain `so_paths` yang unik/ternormalisasi) dan `deleted_paths: BTreeSet<String>`.
   - `ProcessLibraryAttribution` merekam `pid`, `process_name`, `mapping_count`, `paths`, `detected_abis`, `has_deleted_mapping` per PID yang memuat library target.
2. **2C.2 Kategori Bukti Eksplisit**:
   - Tambah enum `EvidenceCategory`: `MAPPING_OBSERVED`, `COMPLETE_SCAN_ABSENCE`, `PARTIAL_SCAN`, `PERMISSION_DENIED`, `PROCESS_IDENTITY_UNVERIFIED`, `INVALID_MAPPING_ENTRY`.
   - Tambah fungsi deterministik `classify_evidence_category(mapping_observed, completion, identity_verified)` yang memetakan kondisi scan ke `EvidenceCategory` tanpa mengubah aturan `LibraryClassification` (`LOADED` / `NOT_LOADED` / `UNKNOWN`).
3. **2C.3 Daftar Library Konfigurabel**:
   - Tambah `ScanConfig::target_libraries: Vec<String>` dengan default 5 library target (`libsscronet.so`, `libttboringssl.so`, `libmetasec_ml.so`, `libpglarmor.so`, `libttmverify.so`).
   - Tambah flag CLI `--lib <NAMA_SO>` (dapat diulang) pada subcommand `audit`, `libraries`, dan `report` di `vti-cli`.
4. **2C.4 Deskripsi Bukti & Penjelasan Keyakinan**:
   - Tambah `confidence_explanation` pada `LibraryInventoryItem` dan `evidence["confidence_explanation"]` pada check `native_library_inventory`, serta tampilkan di `report_to_markdown` dan output CLI manusia.
5. **2C.5 Unit Test Deterministik**:
   - Uji multiple mapping & deduplikasi hitungan, deteksi `(deleted)`, deteksi ABI berbeda, bukti tidak lengkap (`SafetyLimit`), entri malformed (`InvalidData`), beberapa proses sekaligus, dan ketidakcocokan identitas proses.
