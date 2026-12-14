# Laporan Paritas GUI & CLI Phase 2D (`PHASE_2D_GUI_CLI_PARITY.md`)

**Proyek:** `vphoneos-tls-inspector`  
**Fase:** Phase 2D — Regression & GUI/CLI Parity  
**Lingkup:** `crates/vti-core`, `crates/vti-cli`, `crates/vti-android`, `android/app/src/main/java/com/vphoneos/tlsinspector/MainActivity.kt`

---

## 1. Perbaikan Bug JSON `null` di `MainActivity.kt`

- Menambahkan helper `private fun JSONObject.optNonNullString(key: String): String?` yang memeriksa `isNull(key)` dan memfilter nilai kosong atau literal `"null"`.
- Seluruh pemanggilan `optString(...)` pada komponen UI diganti dengan `optNonNullString(...)` (hanya tersisa 1 pemanggilan internal di dalam `optNonNullString` pada baris 446).
- Nilai `path: null` pada item `NOT_LOADED` atau `UNKNOWN` kini dirender sebagai `"—"` (bukan `"null"`).

---

## 2. Paritas Skema JSON (`vti-core` <-> `vti-android` <-> `MainActivity.kt`)

| Bagian Laporan | Key JSON `vti-core` | Penggunaan di `MainActivity.kt` | Status Paritas |
| :--- | :--- | :--- | :--- |
| Checks (`ScanScreen`) | `check_id`, `check_name`, `status`, `summary`, `confidence`, `error_details` | `ExpandableCheckCard` membaca seluruh key dengan `optNonNullString` | **PARITY OK** |
| Libraries (`LibrariesScreen`) | `name`, `classification`, `load_status`, `evidence_category`, `path`, `note`, `detected_abi` | Membedakan `LOADED`, `NOT_LOADED`, `UNKNOWN`; menampilkan `evidence_category`, `detected_abi`, `note`, dan fallback `"—"` | **PARITY OK** |
| Maps Metadata (`LibrariesScreen`) | `maps_scan_metadata.completion`, `maps_scan_metadata.pid_reused` | Ditampilkan dengan fallback `"Tidak tersedia"` bila `null` | **PARITY OK** |
| Processes (`ProcessesScreen`) | `accessible_count`, `permission_denied_count`, `disappeared_count`, `error_count`, `discovery_status`, `processes[].{pid,uid,name,access_status}` | Seluruh metrik, status penemuan, dan status akses per proses ditampilkan aman terhadap `null` | **PARITY OK** |
| Environment & Dashboard | `android_release`, `android_api_level`, `device_manufacturer`, `device_model`, `kernel_version`, `cpu_architecture`, `abi`, `selinux`, `overall_verdict` | Menggunakan `optNonNullString` dengan fallback `"Tidak tersedia"` / `"—"` | **PARITY OK** |

---

## 3. Batasan Verifikasi

- Paritas CLI JSON vs Markdown diverifikasi langsung pada VPhoneOS `127.0.0.1:6556`.
- Paritas GUI Android diverifikasi melalui inspeksi statis `MainActivity.kt` terhadap output JSON nyata dari `vti audit --json`; kompilasi APK Android belum dijalankan karena ketiadaan Android SDK / Gradle di lingkungan Termux.
