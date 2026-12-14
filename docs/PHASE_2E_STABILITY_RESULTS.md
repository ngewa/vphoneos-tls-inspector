# Hasil Uji Stabilitas Phase 2E (`PHASE_2E_STABILITY_RESULTS.md`)

**Proyek:** `vphoneos-tls-inspector`  
**Fase:** Phase 2E — Performance & Stability  
**Biner Diuji:** `/data/local/tmp/vti` (`618208` bytes di VPhoneOS `127.0.0.1:6556`) & `/data/data/com.termux/files/home/.cache/vphoneos-tls-target/release/vti` (`aarch64` Termux host)  
**Mode:** Strictly Read-Only

---

## 1. Verifikasi Unit Test & Pemulihan Kesalahan (`cargo test --workspace`)

- `cargo fmt --all -- --check`: **PASS**
- `cargo clippy --workspace --all-targets -- -D warnings`: **PASS** (`0` warning)
- `cargo test --workspace`: **PASS** (`32 passed; 0 failed; 0 ignored` di `vti-core`; `0` di `vti-cli`/`vti-android`), termasuk:
  - Pembatalan (*cancellation*): `sys::tests::test_cancel_token`, `probes::processes::tests::test_process_cmdline_and_cancel`
  - Pemulihan error & batas baris: `sys::tests::test_classify_io_error_and_observe_missing_file`, `probes::libraries::tests::test_19_large_maps_stress_and_long_line_bounded`
  - Kegagalan izin / proses menghilang / PID reuse / malformed maps: `test_05`–`test_14`

---

## 2. Pengujian Stabilitas Berulang di Live VPhoneOS (`127.0.0.1:6556`)

| Skenario | Pengulangan | Exit Code | Rentang Waktu (via ADB) | Konsistensi & Ketahanan |
| :--- | :---: | :---: | :---: | :--- |
| `vti audit --json --target-pkg com.worldance.drama` | 5x | `0` (5/5) | `0.5431s` – `0.6223s` | JSON valid (`34,819`–`35,369` B), `pid_reused=false`. Run 1–4 `EOF` (`3 LOADED`, `2 NOT_LOADED`); Run 5 menangani `PROCESS_DISAPPEARED` dengan tepat (`3 LOADED`, `2 UNKNOWN / PARTIAL_SCAN`). |
| `vti audit --markdown --target-pkg com.worldance.drama` | 1x | `0` | `0.5690s` | Markdown valid (`2,578` B). |
| `vti audit --elevated --json --target-pkg com.worldance.drama` | 1x | `0` | `0.6294s` | `ROOT_COMMAND_REJECTED`, `privileged_readonly_possible=false`, `3 LOADED` / `2 NOT_LOADED`. |
| `vti audit --json --target-pkg com.worldance.drama --max-maps 128` | 1x | `0` | `0.6009s` | `completion=SAFETY_LIMIT`, `truncated=true`, 5/5 `UNKNOWN` (`PARTIAL_SCAN`). |
| `vti audit --json --target-pkg com.worldance.drama.inactive_probe` | 1x | `0` | `0.5664s` | `maps_scan_metadata=null`, 5/5 `UNKNOWN` (`PROCESS_IDENTITY_UNVERIFIED`). |

---

## 3. Pengujian Stabilitas Berulang di Host `aarch64` Termux

| Skenario | Pengulangan | Exit Code | Rentang Waktu | Konsistensi Output |
| :--- | :---: | :---: | :---: | :--- |
| `vti audit --json` | 5x | `0` (5/5) | `0.1128s` – `0.1810s` | JSON valid, ukuran identik `13,694` B, `accessible_count=20`, `permission_denied_count=0`, 5/5 `NOT_LOADED` |
| `vti audit --markdown` | 3x | `0` (3/3) | `0.1493s` – `0.1619s` | Markdown valid (`2,204`–`2,230` B) |
| `vti audit --json --max-maps 128` | 3x | `0` (3/3) | `0.1433s` – `0.1513s` | JSON valid, `completion=SAFETY_LIMIT`, 5/5 `PARTIAL_SCAN` |
| `vti environment --json` | 1x | `0` | `0.1355s` | JSON valid, `abi=arm64-v8a`, `cpu_architecture=aarch64` |
| `vti processes --json --max-procs 32` | 1x | `0` | `0.0133s` | JSON valid |
