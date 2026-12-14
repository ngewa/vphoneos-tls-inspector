# Hasil Pengujian Phase 2A (`PHASE_2A_TEST_RESULTS.md`)

| Pemeriksaan | Status | Bukti Teramati |
| :--- | :--- | :--- |
| `cargo fmt --all -- --check` | **PASS** | Exit 0, tanpa diff format |
| `cargo clippy --workspace --all-targets -- -D warnings` | **PASS** | 0 warning, 0 error |
| `cargo test --workspace` | **PASS** | **20 passed, 0 failed** (mencakup 14+ skenario deterministik Phase 2A) |
| Build Release ARM64 (`vti`) | **PASS** | Biner `vti` (584.720 bytes) terkompilasi bersih |
| Uji Adaptif VPhoneOS (`--target-pkg com.worldance.drama`) | **PASS** | `completion=EOF`, `scanned_lines=5569`, `scan_limit=8192`, `truncated=false`; 3 library `LOADED`, 2 `NOT_LOADED` |
| Uji Safety Limit VPhoneOS (`--max-maps 128`) | **PASS** | `completion=SAFETY_LIMIT`, `truncated=true`, seluruh 5 library diklasifikasikan `UNKNOWN` (tidak pernah `NOT_LOADED`) |
| Validasi JSON & Markdown | **PASS** | `python3 -m json.tool` (`JSON_2A_VALID`) & tabel Markdown memuat `completion` dan `classification` |
| Android Gradle Debug Build Lokal | **BLOCKED** | Android SDK & Gradle tidak tersedia di host Termux (memerlukan CI push setelah otorisasi) |
