# Hasil Uji Regresi Phase 2A (`PHASE_2A_REGRESSION_RESULTS.md`)

| Pengujian Regresi | Status | Bukti Teramati |
| :--- | :--- | :--- |
| Mode Standard (`uid=2000`, `127.0.0.1:6556`) | **PASS** | `PASS=4 WARN=1 FAIL=0`, `libsscronet.so`, `libttboringssl.so`, `libmetasec_ml.so` = `LOADED` |
| SELinux State | **PASS** | Tetap `Enforcing` (`getenforce`) |
| Integritas APK `com.worldance.drama` | **PASS** | SHA-256 `base.apk`, `split_config.arm64_v8a.apk`, `split_config.xxhdpi.apk` identik dengan baseline Phase 1D |
| Kompatibilitas API & Field Laporan Lama | **PASS** | Field `load_status`, `libraries`, `checks`, `summary` dipertahankan utuh; field Phase 2A bersifat aditif |
