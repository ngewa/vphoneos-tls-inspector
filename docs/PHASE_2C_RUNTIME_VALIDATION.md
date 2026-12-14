# Validasi Runtime VPhoneOS Phase 2C (`PHASE_2C_RUNTIME_VALIDATION.md`)

**Proyek:** `vphoneos-tls-inspector`  
**Fase:** Phase 2C — Diagnostic Coverage  
**Target Perangkat:** VPhoneOS Android 12 (API 31), `Google Pixel 6 Pro`, `arm64-v8a` (`aarch64`), via ADB `127.0.0.1:6556`  
**Target Aplikasi:** `com.worldance.drama` (PID aktif `18558`)  
**Biner CLI:** `/data/local/tmp/vti` (`614440` bytes)  
**Postur Keamanan:** Strictly Read-Only (`getenforce` tetap `Enforcing`, `com.worldance.drama` tetap aktif di PID `18558`).

---

## 1. Matriks Pengujian Runtime Langsung

| Skenario | Perintah di `127.0.0.1:6556` | Validasi Format | Hasil Observasi Utama |
| :--- | :--- | :--- | :--- |
| Audit Standard + Target Default (JSON) | `/data/local/tmp/vti audit --json --target-pkg com.worldance.drama` | JSON **VALID** (`36808` B) | `phase=PHASE_2C_READ_ONLY`, `libsscronet.so` (`LOADED`, `MAPPING_OBSERVED`, `count=3`, `abi=arm64-v8a`), `libttboringssl.so` (`LOADED`, `MAPPING_OBSERVED`, `count=4`, `abi=arm64-v8a`), `libmetasec_ml.so` (`LOADED`, `MAPPING_OBSERVED`, `count=3`, `abi=arm64-v8a`), `libpglarmor.so` & `libttmverify.so` (`NOT_LOADED`, `COMPLETE_SCAN_ABSENCE`, `count=0`). |
| Audit Elevated + Target Default (JSON) | `/data/local/tmp/vti audit --elevated --json --target-pkg com.worldance.drama` | JSON **VALID** (`37129` B) | Konsisten dengan mode Standard untuk inventaris library (`3 LOADED`, `2 NOT_LOADED`), `capability_status=ROOT_COMMAND_REJECTED`. |
| Audit Standard + Target Default (Markdown) | `/data/local/tmp/vti audit --markdown --target-pkg com.worldance.drama` | Markdown **VALID** (`2.6` KB) | Kolom `Kategori Bukti`, `ABI`, `Mapping`, `Path`, dan `PID Terobservasi` (`18558`) tampil lengkap dan terbaca. |
| Custom `--lib` pada `audit` | `/data/local/tmp/vti audit --json --target-pkg com.worldance.drama --lib libsscronet.so --lib libc.so --lib libmissing_probe.so` | JSON **VALID** (`35216` B) | Hanya 3 library kustom yang dievaluasi: `libsscronet.so` (`count=3`, `abi=arm64-v8a`), `libc.so` (`count=24`, `abi=64-bit`), `libmissing_probe.so` (`NOT_LOADED`, `COMPLETE_SCAN_ABSENCE`). |
| Custom `--lib` pada `libraries` | `/data/local/tmp/vti libraries --json --target-pkg com.worldance.drama --lib libsscronet.so --lib libc.so --lib libmissing_probe.so` | JSON **VALID** (`4218` B) | Hasil identik dengan subcommand `audit` untuk 3 library kustom. |
| Custom `--lib` pada `report` | `/data/local/tmp/vti report --format json --target-pkg com.worldance.drama --lib libttboringssl.so --lib libmissing_probe.so` | JSON **VALID** (`33589` B) | `libttboringssl.so` (`LOADED`, `count=4`, `abi=arm64-v8a`), `libmissing_probe.so` (`NOT_LOADED`, `COMPLETE_SCAN_ABSENCE`). |
| Inactive Target (JSON) | `/data/local/tmp/vti audit --json --target-pkg com.worldance.drama.inactive_probe` | JSON **VALID** (`34157` B) | Seluruh 5 library default berstatus `UNKNOWN` dengan `evidence_category=PROCESS_IDENTITY_UNVERIFIED` dan `confidence_explanation` eksplisit. |

---

## 2. Kesimpulan Validasi Runtime Phase 2C

Seluruh fitur Phase 2C (kategori bukti eksplisit, penghitungan segmen mapping, deteksi ABI dari path, atribusi per-proses, penjelasan keyakinan, dan flag `--lib` berulang pada `audit`/`libraries`/`report`) terverifikasi berjalan akurat di VPhoneOS Android 12 API 31 tanpa mengubah target atau postur read-only.
