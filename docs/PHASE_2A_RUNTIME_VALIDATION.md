# Validasi Runtime GUI Phase 2A di VPhoneOS (`PHASE_2A_RUNTIME_VALIDATION.md`)

**Proyek:** `vphoneos-tls-inspector`  
**APK Terpasang:** `v0.2.0` (`versionCode = 2`, `com.vphoneos.tlsinspector`, `arm64-v8a`)  
**Lingkungan:** VPhoneOS Android 12 API 31 (`127.0.0.1:6556`)  
**Target:** `com.worldance.drama` (`PID 18558`, `u0_a100`)

---

## 1. Preflight & Launch
- `versionName = 0.2.0`, `versionCode = 2`, `primaryCpuAbi = arm64-v8a`: **PASS**
- `MainActivity` tampil (`Displayed ... +3s217ms`, `PID 20834`/`20930`) dan JNI `libvti_android.so` termuat tanpa error: **PASS**

## 2. Validasi GUI (`LibrariesScreen`)
Setelah mengatur **Filter Paket Target** = `com.worldance.drama` dan menjalankan pemindaian dari GUI (`Mulai Audit Read-Only Phase 1`), `uiautomator dump` pada `LibrariesScreen` mengonfirmasi:
- Header kelengkapan tampil: `Kelengkapan: EOF | Baris: 4771 | Batas: 8192`
- Seluruh 5 library target tampil dengan klasifikasi:
  - `libsscronet.so — LOADED` (`/data/app/.../lib/arm64/libsscronet.so`)
  - `libttboringssl.so — LOADED` (`/data/app/.../lib/arm64/libttboringssl.so`)
  - `libmetasec_ml.so — LOADED` (`/data/app/.../lib/arm64/libmetasec_ml.so`)
  - `libpglarmor.so — NOT_LOADED`
  - `libttmverify.so — NOT_LOADED`
- Catatan minor UI: pada item `NOT_LOADED`, nilai JSON `"path": null` ditampilkan sebagai teks `"null"` oleh `JSONObject.optString` (tidak memengaruhi akurasi klasifikasi).

## 3. Validasi Safety Limit (CLI)
- Perintah: `/data/local/tmp/vti libraries --target-pkg com.worldance.drama --max-maps 128`
- Hasil: `completion = SAFETY_LIMIT`, `baris = 384`, `batas = 128`, `terpotong = true`; seluruh 5 library diklasifikasikan **`UNKNOWN`** (tidak ada yang salah diklasifikasikan `NOT_LOADED`).

## 4. Paritas GUI vs CLI
| Parameter | GUI (`v0.2.0`) | CLI (`vti`) | Status |
| :--- | :--- | :--- | :--- |
| Target Paket / PID | `com.worldance.drama` (`PID 18558`) | `com.worldance.drama` (`PID 18558`) | **PARITAS** |
| `completion` | `EOF` | `EOF` | **PARITAS** |
| `scan_limit` | `8192` | `8192` | **PARITAS** |
| `scanned_lines` | `4771` | `5063` | **WAJAR** *(dinamika proses & helper antar jeda waktu)* |
| Klasifikasi 5 Library | 3 `LOADED`, 2 `NOT_LOADED` | 3 `LOADED`, 2 `NOT_LOADED` | **PARITAS 100%** |

## 5. Stabilitas Runtime & Invarian Keamanan
- `logcat`: **0** `FATAL EXCEPTION`, **0** `UnsatisfiedLinkError`, **0** `ANR`.
- `getenforce`: `Enforcing`.
- SHA-256 APK `com.worldance.drama` (`base.apk`, `split_config.arm64_v8a.apk`, `split_config.xxhdpi.apk`) identik dengan baseline Phase 1D.

## 6. Verdict Akhir
**PASS** — Seluruh validasi fungsional GUI, adaptive scanner, safety limit, paritas CLI/GUI, stabilitas runtime, dan invarian keamanan lulus di VPhoneOS.
