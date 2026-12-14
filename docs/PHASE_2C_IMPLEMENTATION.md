# Implementasi Phase 2C (`PHASE_2C_IMPLEMENTATION.md`)

**Proyek:** `vphoneos-tls-inspector`  
**Fase:** Phase 2C — Diagnostic Coverage  
**Mode:** Strictly Read-Only Target Inspection

---

## 1. Ringkasan Perubahan

1. **`crates/vti-core/src/models.rs`**:
   - Menambahkan enum `EvidenceCategory` (`MAPPING_OBSERVED`, `COMPLETE_SCAN_ABSENCE`, `PARTIAL_SCAN`, `PERMISSION_DENIED`, `PROCESS_IDENTITY_UNVERIFIED`, `INVALID_MAPPING_ENTRY`).
   - Menambahkan struct `ProcessLibraryAttribution` (`pid`, `process_name`, `mapping_count`, `paths`, `detected_abis`, `has_deleted_mapping`).
   - Menambahkan field aditif pada `LibraryInventoryItem` (`evidence_category`, `mapping_count`, `observed_paths`, `detected_abi`, `is_deleted_mapping`, `process_attributions`, `confidence_explanation`) dengan `#[serde(default)]` agar skema Phase 1–2B tetap kompatibel.
   - Menambahkan `default_target_libraries()` dan `ScanConfig::target_libraries`.
2. **`crates/vti-core/src/probes/libraries.rs`**:
   - Menambahkan `normalize_so_path` (normalisasi `//` dan deteksi penanda `(deleted)`), `detect_abi_from_path` (`arm64-v8a`, `armeabi-v7a`, `x86_64`, `x86`, `64-bit`), dan `extract_so_mapping_from_line`.
   - Memperbarui `AdaptiveMapsResult` dan `scan_maps_reader` untuk menghitung `mapping_counts` (deduplikasi path sambil mencatat jumlah segmen mapping) dan `deleted_paths`.
   - Menambahkan `classify_evidence_category` dan `collect_with_targets` (dengan `collect` tetap dipertahankan untuk kompatibilitas mundur).
   - Mengisi atribusi per proses (`ProcessLibraryAttribution`) dan `confidence_explanation` pada setiap item serta pada `evidence["confidence_explanation"]`.
3. **`crates/vti-core/src/engine.rs` & `crates/vti-cli/src/main.rs`**:
   - `run_audit` meneruskan `config.target_libraries` ke `libraries::collect_with_targets` dan menandai `phase` sebagai `PHASE_2C_READ_ONLY`.
   - `report_to_markdown` menampilkan kolom `Kategori Bukti`, `ABI`, dan `Mapping`.
   - `vti-cli` menambahkan flag `--lib <SO_NAME>` yang dapat diulang pada subcommand `audit`, `libraries`, dan `report`.

---

## 2. Verifikasi Lokal

- `cargo fmt --all -- --check`: **PASS**
- `cargo clippy --workspace --all-targets -- -D warnings`: **PASS** (0 warning)
- `cargo test --workspace`: **PASS** (`30 passed; 0 failed; 0 ignored` di `vti-core`; `0` test di `vti-cli` dan `vti-android`)
