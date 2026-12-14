# Rencana & Matriks Pengujian Phase 1 (`TEST_PLAN.md`)

| ID | Pengujian | Status | Bukti Teramati |
| :--- | :--- | :--- | :--- |
| Unit | `cargo test --workspace` (8 unit test `vti-core`) | **PASS** | `8 passed; 0 failed` |
| T01 | Verifikasi build ARM64 (`vti` & `libvti_android.so`) | **PASS** | `file` menunjukkan ELF 64-bit ARM `aarch64`, Android 24, stripped |
| T02 | Install APK | **BLOCKED** | Android SDK & Gradle tidak tersedia di host Termux untuk build `.apk` |
| T03 | Launch GUI | **BLOCKED** | Bergantung pada T02 (APK belum dikompilasi) |
| T04 | Scan tanpa root (`vti audit`) | **PASS** | Berjalan di VPhoneOS `uid=2000`, `PASS=4 WARN=1 FAIL=0 OVERALL=WARN` |
| T05 | Scan saat root tidak tersedia (`vti audit --elevated`) | **PASS** | Fallback anggun tanpa crash, output JSON valid |
| T06 | Scan saat izin ditolak (`--out /system/denied_vti.json`) | **PASS** | Pesan error terstruktur (`Read-only file system (os error 30)`), exit `1` |
| T07 | Validasi eksekusi CLI (`version`, `environment`, `audit`, `libraries`, `report`) | **PASS** | Semua subcommand diuji di VPhoneOS `127.0.0.1:6556` |
| T08 | Validasi integrasi JNI di runtime APK | **BLOCKED** | `libvti_android.so` terkompilasi & ter-stage di `jniLibs`, namun APK belum ter-build |
| T09 | Validasi ekspor JSON | **PASS** | `python3 -m json.tool` pada `/data/local/tmp/vti_elevated.json` valid |
| T10 | Validasi ekspor Markdown | **PASS** | `/data/local/tmp/vti_report.md` ter-generate dengan tabel & verdict |
| T11 | Ekuivalensi hasil GUI & CLI | **BLOCKED** | Bergantung pada T02/T03; secara arsitektur keduanya memanggil `vti-core` |
| T12 | Verifikasi tidak ada modifikasi sistem/APK target | **PASS** | Timestamp APK `com.worldance.drama` tetap `2026-12-10 22:05` |
