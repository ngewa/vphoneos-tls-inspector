# Hasil Pengujian Phase 2C (`PHASE_2C_TEST_RESULTS.md`)

**Proyek:** `vphoneos-tls-inspector`  
**Fase:** Phase 2C — Diagnostic Coverage  
**Target Build:** `CARGO_TARGET_DIR=/data/data/com.termux/files/home/.cache/vphoneos-tls-target`  
**Mode:** Strictly Read-Only

---

## 1. Ringkasan Verifikasi Statis & Unit Test

| Perintah | Status | Detail Hasil |
| :--- | :--- | :--- |
| `cargo fmt --all -- --check` | **PASS** | Exit code `0`, tidak ada penyimpangan format. |
| `cargo clippy --workspace --all-targets -- -D warnings` | **PASS** | Exit code `0`, `0` warning di seluruh workspace (`vti-core`, `vti-cli`, `vti-android`). |
| `cargo test --workspace` | **PASS** | Total **30 passed; 0 failed; 0 ignored** (seluruhnya di `vti-core`; `0` test di `vti-cli`, `0` test di `vti-android`, `0` doc-test). |
| `cargo build --release --package vti-cli` | **PASS** | Exit code `0` (`1m 11s`), menghasilkan biner `/data/data/com.termux/files/home/.cache/vphoneos-tls-target/release/vti` (`614440` bytes). |

---

## 2. Penambahan Unit Test Phase 2C (`vti-core`: 26 -> 30 tests)

Empat unit test baru Phase 2C di `probes::libraries::tests` (seluruhnya **ok**):
1. `test_15_duplicate_mappings_and_path_normalization` — memverifikasi normalisasi path, deduplikasi `observed_paths`, dan akumulasi `mapping_count`.
2. `test_16_deleted_mapping_and_abi_detection` — memverifikasi deteksi akhiran `(deleted)` (`is_deleted_mapping`) dan deteksi ABI dari path (`/lib/arm64/`, `/lib64/`, `/lib/arm/`).
3. `test_17_evidence_categories_all_variants` — memverifikasi pemetaan seluruh varian `EvidenceCategory` (`MAPPING_OBSERVED`, `COMPLETE_SCAN_ABSENCE`, `PARTIAL_SCAN`, `PERMISSION_DENIED`, `PROCESS_IDENTITY_UNVERIFIED`, `INVALID_MAPPING_ENTRY`).
4. `test_18_configurable_target_libraries_on_self` — memverifikasi daftar library kustom melalui `collect_with_targets` pada proses sendiri.

Seluruh 26 unit test Phase 1–2B tetap lulus tanpa regresi (`30 passed; 0 failed; 0 ignored`).
