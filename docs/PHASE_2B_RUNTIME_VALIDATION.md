# Validasi Runtime VPhoneOS Phase 2B (`PHASE_2B_RUNTIME_VALIDATION.md`)

**Proyek:** `vphoneos-tls-inspector`  
**Fase:** Phase 2B — Process & Permission Reliability  
**Target Perangkat:** VPhoneOS Android 12 (API 31), `Google Pixel 6 Pro`, `arm64-v8a` (`aarch64`), kernel `4.14.180-android`, via ADB `127.0.0.1:6556`  
**Target Aplikasi:** `com.worldance.drama` (PID aktif `18558` selama pengujian)  
**Biner CLI:** `/data/local/tmp/vti` (`VPhoneOS TLS Inspector v0.1.0 (PHASE_1_READ_ONLY)`, `592600` bytes)  
**Postur Keamanan:** Strictly Read-Only (`getenforce` tetap `Enforcing`, `com.worldance.drama` tetap berjalan di PID `18558` tanpa modifikasi APK, data, SELinux, maupun konfigurasi root).

---

## 1. Matriks Pengujian Runtime Langsung

| Skenario | Perintah di `127.0.0.1:6556` | Validasi Format | Hasil Observasi Utama |
| :--- | :--- | :--- | :--- |
| Version | `/data/local/tmp/vti version` | Text **OK** | `VPhoneOS TLS Inspector v0.1.0 (PHASE_1_READ_ONLY)` |
| Environment | `/data/local/tmp/vti environment --json` | JSON **VALID** (`1650` B) | Perangkat `Pixel 6 Pro` terdeteksi bersih. |
| Processes | `/data/local/tmp/vti processes --json --max-procs 16` | JSON **VALID** (`4305` B) | Field `discovery_status`, `start_time_ticks`, dan `access_status` terisi. |
| Libraries (Active) | `/data/local/tmp/vti libraries --json --target-pkg com.worldance.drama` | JSON **VALID** (`3082` B) | `libsscronet.so`, `libttboringssl.so`, `libmetasec_ml.so` = `LOADED`; `libpglarmor.so`, `libttmverify.so` = `NOT_LOADED`; `completion=EOF`, `scanned_lines=4798`, `pid_reused=false`. |
| Audit Standard + Active Target (JSON) | `/data/local/tmp/vti audit --json --target-pkg com.worldance.drama` | JSON **VALID** (`33055` B) | `phase=PHASE_2B_READ_ONLY`, `permission_mode=STANDARD`, `capability_status=ROOT_BINARY_PRESENT`, `privileged_readonly_possible=false`, `discovery_status=PROCESS_FOUND` (`accessible_count=115`, `disappeared_count=0`, `error_count=0`), `maps_scan_metadata.completion=EOF` (`4803` baris, `process_identity_verified=true`, `pid_reused=false`). |
| Audit Standard + Active Target (Markdown) | `/data/local/tmp/vti audit --markdown --target-pkg com.worldance.drama` | Markdown **VALID** (`2.3` KB) | Menampilkan `Fase: PHASE_2B_READ_ONLY`, `Kapabilitas Root: ROOT_BINARY_PRESENT`, `Overall Verdict: WARN` (`4 PASS, 1 WARN`), serta tabel 5 library target dengan PID `18558`. |
| Audit Elevated + Active Target (JSON) | `/data/local/tmp/vti audit --elevated --json --target-pkg com.worldance.drama` | JSON **VALID** (`33376` B) | `phase=PHASE_2B_READ_ONLY`, `permission_mode=ELEVATED`, `capability_status=ROOT_COMMAND_REJECTED`, `privileged_readonly_possible=false`, `root_detection` = `WARN (MEDIUM)`, `discovery_status=PROCESS_FOUND` (`accessible_count=116`), `maps_scan_metadata.completion=EOF` (`4803` baris, `pid_reused=false`). |
| Audit Elevated + Active Target (Markdown) | `/data/local/tmp/vti audit --elevated --markdown --target-pkg com.worldance.drama` | Markdown **VALID** (`2.3` KB) | Menampilkan `Kapabilitas Root: ROOT_COMMAND_REJECTED` dan pesan bahwa eksekusi `su` read-only ditolak/tidak tersedia. |
| Audit Standard + Inactive Target (JSON) | `/data/local/tmp/vti audit --json --target-pkg com.worldance.drama.inactive_probe` | JSON **VALID** (`32553` B) | Seluruh 5 library berstatus `UNKNOWN` (`LOAD_STATUS_UNKNOWN`), `maps_scan_metadata=null`, check `native_library_inventory` = `UNKNOWN (LOW)` tanpa jatuh ke `ReadError`. |
| Audit Elevated + Inactive Target (JSON) | `/data/local/tmp/vti audit --elevated --json --target-pkg com.worldance.drama.inactive_probe` | JSON **VALID** (`32339` B) | Konsisten dengan mode Standard: 5 library `UNKNOWN`, `maps_scan_metadata=null`, `capability_status=ROOT_COMMAND_REJECTED`. |
| Report JSON & Markdown | `/data/local/tmp/vti report --format json/markdown --target-pkg com.worldance.drama` | JSON & MD **VALID** | `phase=PHASE_2B_READ_ONLY`, struktur laporan lengkap & valid. |

---

## 2. Verifikasi Perilaku Kunci Phase 2B di Perangkat Nyata

1. **Pemisahan Keberadaan `su` vs Kapabilitas Root Nyata:**
   - Pada mode `Standard`, `capability_status` bernilai `ROOT_BINARY_PRESENT` (2 path `su` terdeteksi, tidak dieksekusi).
   - Pada mode `Elevated`, `capability_status` bernilai `ROOT_COMMAND_REJECTED` dan `privileged_readonly_possible=false` (keberadaan biner `su` tidak dianggap root yang dapat dipakai).
2. **Observasi Proses & Penjagaan PID Reuse:**
   - Setiap `ProcessEntry` menyertakan `start_time_ticks` (mis. `30000` untuk PID `1`) dan `access_status: ACCESS_GRANTED`.
   - `ProcessObserverResult` mencatat `discovery_status: PROCESS_FOUND`, `disappeared_count: 0`, dan `error_count: 0`.
   - Pemindaian `/proc/18558/maps` mencatat `process_identity_verified: true` dan `pid_reused: false` dengan pembacaan lengkap hingga `EOF` (`4803` baris, `truncated: false`).
3. **Target Tidak Aktif:**
   - Saat `--target-pkg` mengarah ke paket yang tidak aktif (`com.worldance.drama.inactive_probe`), `vti` menghasilkan `UNKNOWN` (`LOAD_STATUS_UNKNOWN`) dan `maps_scan_metadata: null` tanpa kesalahan baca palsu.
