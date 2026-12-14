# Hasil Inventaris Library Native Phase 1D (`PHASE_1D_LIBRARY_INVENTORY_RESULTS.md`)

**Target Proses:** `com.worldance.drama` (`PID 13718`, `u0_a100`)  
**Sumber Bukti:** Pembacaan read-only `/proc/13718/maps` (total `5.481` baris)

---

## 1. Temuan Teknis Penting (`--max-maps`)
- Pada pengujian awal dengan default `--max-maps 512`, `vti` berhenti membaca `/proc/13718/maps` pada baris 512 sehingga ke-5 library target dilaporkan `LoadStatusUnknown`.
- Pemeriksaan langsung `/proc/13718/maps` menunjukkan mapping aplikasi `com.worldance.drama` baru muncul mulai baris **1125** (`libmetasec_ml.so`), **1405** (`libsscronet.so`), dan **1432** (`libttboringssl.so`).
- Dengan `--max-maps 16384`, `vti` membaca seluruh `/proc/13718/maps` secara lengkap dan mengobservasi mapping nyata secara read-only bahkan dalam mode `Standard` (`uid=2000`).

## 2. Klasifikasi Independen 5 Library Target

| Library | Klasifikasi | Status `vti` | Bukti Path & Baris `/proc/13718/maps` |
| :--- | :--- | :--- | :--- |
| `libsscronet.so` | **LOADED** | `MappingObserved` | `/data/app/~~8Z_Stlkp8rQuw0yvzh6aTQ==/com.worldance.drama-PiyjOh3pUcsBV3I2w2cOkA==/lib/arm64/libsscronet.so` (baris 1405, PID `13718`) |
| `libttboringssl.so` | **LOADED** | `MappingObserved` | `/data/app/~~8Z_Stlkp8rQuw0yvzh6aTQ==/com.worldance.drama-PiyjOh3pUcsBV3I2w2cOkA==/lib/arm64/libttboringssl.so` (baris 1432, PID `13718`) |
| `libmetasec_ml.so` | **LOADED** | `MappingObserved` | `/data/app/~~8Z_Stlkp8rQuw0yvzh6aTQ==/com.worldance.drama-PiyjOh3pUcsBV3I2w2cOkA==/lib/arm64/libmetasec_ml.so` (baris 1125, PID `13718`) |
| `libpglarmor.so` | **NOT_LOADED** | `LoadStatusUnknown` *(tidak ditemukan di 5.481 baris maps lengkap PID 13718)* | Tidak ada mapping pada `/proc/13718/maps` saat observasi |
| `libttmverify.so` | **NOT_LOADED** | `LoadStatusUnknown` *(tidak ditemukan di 5.481 baris maps lengkap PID 13718)* | Tidak ada mapping pada `/proc/13718/maps` saat observasi |

## 3. Laporan Markdown Tereksport
- [Report/vti_report_standard_target.md](file:///storage/emulated/0/MT2/apks/vphoneos-tls-inspector/Report/vti_report_standard_target.md)
- [Report/vti_report_elevated_target.md](file:///storage/emulated/0/MT2/apks/vphoneos-tls-inspector/Report/vti_report_elevated_target.md)
