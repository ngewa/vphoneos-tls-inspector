# Hasil Pengujian Phase 2D (`PHASE_2D_TEST_RESULTS.md`)

**Proyek:** `vphoneos-tls-inspector`  
**Fase:** Phase 2D — Regression & GUI/CLI Parity  
**Target Build:** `CARGO_TARGET_DIR=/data/data/com.termux/files/home/.cache/vphoneos-tls-target`  
**Mode:** Strictly Read-Only

---

## 1. Ringkasan Verifikasi Statis & Unit Test

| Perintah | Status | Detail Hasil |
| :--- | :--- | :--- |
| `cargo fmt --all -- --check` | **PASS** | Exit code `0`, tidak ada penyimpangan format. |
| `cargo clippy --workspace --all-targets -- -D warnings` | **PASS** | Exit code `0`, `0` warning di seluruh workspace (`vti-core`, `vti-cli`, `vti-android`). |
| `cargo test --workspace` | **PASS** | Total **31 passed; 0 failed; 0 ignored** (seluruhnya di `vti-core`; `0` test di `vti-cli`, `0` test di `vti-android`, `0` doc-test). |

---

## 2. Tambahan Unit Test Phase 2D

- `engine::tests::test_phase_2d_regression_matrix_all_classifications` — **ok** (menguji penuh matriks regresi 2D.1 dan konsistensi `Standard` vs `Elevated`).

---

## 3. Verifikasi Live VPhoneOS (`127.0.0.1:6556`)

- `vti audit --json --target-pkg com.worldance.drama --max-maps 128` -> `maps_scan_metadata.completion=SAFETY_LIMIT`, `scanned_lines=128`, `truncated=true`, seluruh 5 library `UNKNOWN` / `PARTIAL_SCAN`, check `native_library_inventory` = `WARN (MEDIUM)`.
- `vti audit --markdown --target-pkg com.worldance.drama --max-maps 128` -> Markdown valid dan konsisten dengan output JSON.
- `getenforce` tetap `Enforcing`; `com.worldance.drama` tetap berjalan di PID `18558` tanpa modifikasi APK atau konfigurasi sistem.

---

## 4. Status Kompilasi Android APK

- `gradle` dan `kotlinc` tidak terpasang di lingkungan Termux ini (`which gradle kotlinc` -> tidak ditemukan; hanya `/data/data/com.termux/files/usr/bin/java` yang tersedia).
- Oleh karena itu, kompilasi APK Android (`./gradlew assembleDebug`) **diblokir di Termux** dan diverifikasi melalui inspeksi kode sumber + paritas skema JSON.
