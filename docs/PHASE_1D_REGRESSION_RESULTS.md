# Hasil Uji Regresi Phase 1D (`PHASE_1D_REGRESSION_RESULTS.md`)

| Pengujian Regresi | Status | Bukti Teramati |
| :--- | :--- | :--- |
| Mode Standard (`vti audit --target-pkg com.worldance.drama --max-maps 16384`) | **PASS** | `PASS=4 WARN=1 FAIL=0`, 3/5 library target terobservasi `MappingObserved` pada PID `13718` |
| Mode Elevated CLI (`--elevated`) | **PASS** | Fallback anggun (`WARN` karena `su` ditolak untuk `uid=2000` shell), 3/5 library target tetap terobservasi |
| Mode Elevated GUI (`Report/vti_report_root.md`) | **PASS** | `PASS=5 WARN=0 FAIL=0 OVERALL=PASS` |
| Status SELinux | **PASS** | Tetap `Enforcing` (`getenforce`) |
| Integritas APK Target (Post-Test SHA-256) | **PASS** | SHA-256 `base.apk`, `split_config.arm64_v8a.apk`, `split_config.xxhdpi.apk` identik sebelum & sesudah uji |
| Unit Test Rust (`cargo test --workspace`) | **PASS** | `8 passed; 0 failed` |
| Ekspor Markdown & Paritas CLI/GUI | **PASS** | `Report/vti_report_standard_target.md` & `Report/vti_report_elevated_target.md` valid |

## Catatan Rekomendasi (Untuk Tahap Berikutnya jika Diotorisasi)
- Default `max_maps` di `vti-core` (`ScanConfig::default().max_maps = 512`) terlalu kecil untuk proses aplikasi Android modern yang memiliki >5.000 entri di `/proc/<pid>/maps`; menaikkan default ke `8192` atau `16384` akan membuat GUI (yang tidak memiliki slider `--max-maps`) juga langsung menangkap library aplikasi tanpa konfigurasi tambahan.
