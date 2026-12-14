# Hasil Pengujian Phase 1B (`PHASE_1B_TEST_RESULTS.md`)

**Target Perangkat:** `127.0.0.1:6556` (VPhoneOS, Android 12 API 31, non-root `uid=2000`)

| Test ID | Deskripsi | Status | Bukti Teramati |
| :--- | :--- | :--- | :--- |
| ABI Check | `readelf -h` & `readelf -d` `libvti_android.so` | **PASS** | `ELF64`, `DYN`, `Machine: AArch64`, `NEEDED: [libdl.so], [libc.so]` |
| JNI Symbols | `nm -D` simbol `Java_com_vphoneos_tlsinspector_jni_VtiBridge_*` | **PASS** | 5 simbol JNI terekspor (`nativeGetVersion`, `nativeRunEnvironment`, `nativeRunAudit`, `nativeExportMarkdown`, `nativeCancelScan`) |
| T02 | Install APK ke `127.0.0.1:6556` | **BLOCKED** | APK tidak dapat di-build tanpa Android SDK (`android.jar`) & Gradle |
| T03 | Launch GUI | **BLOCKED** | Bergantung pada T02 |
| T08 | Verifikasi load `libvti_android.so` di runtime APK | **BLOCKED** | Bergantung pada T02 |
| T11 | Eksekusi scan identik via CLI dan GUI | **BLOCKED** | Bergantung pada T02; sisi CLI telah terverifikasi di VPhoneOS |
| Integrity | Cek APK target `com.worldance.drama` | **PASS** | Tidak ada modifikasi pada sistem maupun APK target |
