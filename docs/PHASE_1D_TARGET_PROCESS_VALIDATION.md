# Validasi Penemuan Proses Target Phase 1D (`PHASE_1D_TARGET_PROCESS_VALIDATION.md`)

**Proyek:** VPhoneOS TLS Inspector  
**Target Paket:** `com.worldance.drama`  
**Perangkat Uji:** `127.0.0.1:6556` (Android 12 API 31, `arm64-v8a`, `Google Pixel 6 Pro`, SELinux `ENFORCING`)

---

## 1. Baseline Integritas APK Target (Preflight)
- `base.apk`: `72be560980b006a79a4a1cfa25bed6c286b225877e6dd94ba52fbef2d6afef23`
- `split_config.arm64_v8a.apk`: `4efba989972a958e7fb5e3b944dcf3b45f6400944bbebdcf1d233075af3a3599`
- `split_config.xxhdpi.apk`: `5966a9c3c5c0b35fc8d2d441d28fd5a68e7233a6c61cfad6e52e935ed74df636`

## 2. Peluncuran & Identifikasi Proses Target
- Aplikasi diluncurkan secara normal melalui Android launcher (`monkey -p com.worldance.drama -c android.intent.category.LAUNCHER 1`).
- Proses terobservasi aktif di sistem:
  - **Nama Proses**: `com.worldance.drama`
  - **PID**: `13718`
  - **UID**: `u0_a100`

## 3. Perbandingan Mode Standard vs Elevated (Penemuan Proses)
| Aspek | Mode Standard (CLI `uid=2000`) | Mode Elevated (CLI `uid=2000` + `--elevated`) | Mode Elevated (GUI `vti_report_root.md`) |
| :--- | :--- | :--- | :--- |
| Penemuan Proses Target | **PASS** (PID `13718` ditemukan) | **PASS** (PID `13718` ditemukan) | *Target tidak aktif saat tes sebelumnya* |
| Akses `/proc/13718/maps` | **PASS** (5.481 baris terbaca) | **PASS** (5.481 baris terbaca) | N/A |
| Status `su` | `WARN` (`su` tidak digunakan) | `WARN` (`su` ditolak untuk `uid=2000` shell) | `PASS` (GUI mendapat izin root Magisk) |
| Overall Verdict | `WARN` | `WARN` | `PASS` |
