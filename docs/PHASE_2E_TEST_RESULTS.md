# Hasil Pengujian Phase 2E (`PHASE_2E_TEST_RESULTS.md`)

**Proyek:** `vphoneos-tls-inspector`  
**Fase:** Phase 2E — Performance & Stability  
**Target Build:** `CARGO_TARGET_DIR=/data/data/com.termux/files/home/.cache/vphoneos-tls-target`  
**Biner Live VPhoneOS:** `/data/local/tmp/vti` (`618208` bytes) di `127.0.0.1:6556`  
**Mode:** Strictly Read-Only

---

## 1. Verifikasi Statis & Unit Test

| Perintah | Status | Detail Hasil |
| :--- | :--- | :--- |
| `cargo fmt --all -- --check` | **PASS** | Exit code `0`. |
| `cargo clippy --workspace --all-targets -- -D warnings` | **PASS** | Exit code `0`, `0` warning di seluruh workspace (`vti-core`, `vti-cli`, `vti-android`). |
| `cargo test --workspace` | **PASS** | Total **32 passed; 0 failed; 0 ignored** (seluruhnya di `vti-core`; `0` test di `vti-cli`, `0` test di `vti-android`, `0` doc-test). |

---

## 2. Tambahan Unit Test Phase 2E

- `probes::libraries::tests::test_19_large_maps_stress_and_long_line_bounded` — **ok** (menguji stres 10.000 baris `maps` dan pemotongan batas byte per baris `MAX_MAPS_LINE_BYTES = 4096`).
- `probes::environment::tests::test_environment_parsing` — **ok** (mencakup `parse_getprop_all` untuk batching `getprop`).

---

## 3. Validasi Runtime Live VPhoneOS (`127.0.0.1:6556`)

| Skenario | Hasil | Bukti Observasi |
| :--- | :--- | :--- |
| Standard Active (`com.worldance.drama`, 5x JSON) | **PASS** | 5/5 exit `0` (`0.5431s`–`0.6223s` via ADB). Run 1–4 `completion=EOF` (`3 LOADED`, `2 NOT_LOADED`). Run 5 mendeteksi proses anak menghilang (`completion=PROCESS_DISAPPEARED`): 3 `LOADED` (`MAPPING_OBSERVED`), 2 `UNKNOWN` (`PARTIAL_SCAN`) tanpa false `NOT_LOADED`. |
| Standard Active (Markdown) | **PASS** | Exit `0` (`0.5690s`, `2578` B), `PHASE_2C_READ_ONLY` & tabel library valid. |
| Elevated Active (JSON) | **PASS** | Exit `0` (`0.6294s`), `permission_mode=ELEVATED`, `capability_status=ROOT_COMMAND_REJECTED`, `privileged_readonly_possible=false`, `3 LOADED` / `2 NOT_LOADED`. |
| Safety Limit (`--max-maps 128`) | **PASS** | Exit `0` (`0.6009s`), `completion=SAFETY_LIMIT`, `truncated=true`, 5/5 `UNKNOWN` (`PARTIAL_SCAN`). |
| Inactive Target (`com.worldance.drama.inactive_probe`) | **PASS** | Exit `0` (`0.5664s`), `maps_scan_metadata=null`, 5/5 `UNKNOWN` (`PROCESS_IDENTITY_UNVERIFIED`). |
| Integritas Target & SELinux | **PASS** | `getenforce` tetap `Enforcing`; SHA-256 ketiga APK `com.worldance.drama` identik dengan baseline (`base.apk`: `72be5609...afef23`, `split_config.arm64_v8a.apk`: `4efba989...3599`, `split_config.xxhdpi.apk`: `5966a9c3...df636`). |
