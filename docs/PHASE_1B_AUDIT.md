# Laporan Audit Phase 1B (`PHASE_1B_AUDIT.md`)

**Proyek:** VPhoneOS TLS Inspector  
**Fase:** Phase 1B — Android Build & Runtime Closure  
**Verdict Akhir Phase 1B:** **PARTIAL**

## 1. Ringkasan Eksekutif
- **Rust Core, CLI (`vti`), dan JNI Shared Library (`libvti_android.so`)**: Sudah terkompilasi, terverifikasi ABI `AArch64`, dependensi hanya `libdl.so` dan `libc.so`, serta seluruh 5 simbol JNI `VtiBridge` terekspor dengan benar. Tidak ada modifikasi pada `vti-core`.
- **Android APK Build & Runtime GUI (Step 3 & Step 4)**: **TERBLOKIR** secara jujur karena lingkungan Termux tidak memiliki **Android SDK** (`platforms/android-34/android.jar`, `build-tools`, `d8`) dan **Gradle**. Tidak ada APK palsu yang dibuat dan tidak ada klaim PASS tanpa eksekusi.

## 2. Status Artefak Phase 1B
- **Release APK**: *Belum dihasilkan* (`BLOCKED: Missing Android SDK & Gradle`).
- **APK SHA-256**: *N/A* (belum ada APK).
- **CLI Binary (`dist/vti`)**: `b16720006b6c42a9325d55375d02701479a67d3355037643f557596acd54398c`
- **JNI Shared Library (`dist/libvti_android.so` & `jniLibs/arm64-v8a/libvti_android.so`)**: `6175e3f9919bdb8106544a38308fb9bcf01b35e4d8ba1a38958ce87fa32c4e0d`

## 3. Perbandingan GUI vs CLI
- Secara arsitektural, `VtiBridge.kt` -> `libvti_android.so` -> `vti-core` memanggil fungsi `run_audit`, `report_to_json`, dan `report_to_markdown` yang identik dengan `vti-cli`.
- Perbandingan runtime langsung antara output APK GUI dan CLI belum dapat dieksekusi (`T11: BLOCKED`) sampai APK dibangun pada lingkungan dengan Android SDK.

## 4. Keterbatasan yang Diketahui
1. Host Termux tidak memiliki Android SDK (`ANDROID_HOME`), `android.jar`, `d8`, dan Gradle.
2. Kompilasi APK memerlukan mesin Linux/PC dengan Android SDK 34 + Gradle (atau instalasi Android SDK + Gradle + `android.aapt2FromMavenOverride` di Termux).
