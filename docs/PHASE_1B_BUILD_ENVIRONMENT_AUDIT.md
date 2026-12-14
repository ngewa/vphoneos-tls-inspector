# Audit Lingkungan Build Phase 1B (`PHASE_1B_BUILD_ENVIRONMENT_AUDIT.md`)

**Proyek:** VPhoneOS TLS Inspector  
**Fase:** Phase 1B — Android Build & Runtime Closure  
**Host Audit:** Termux (`aarch64-linux-android`)

---

## 1. Hasil Penemuan Lingkungan Build (Step 1)

| Komponen | Status | Lokasi / Versi Teramati |
| :--- | :--- | :--- |
| `ANDROID_HOME` | **TIDAK ADA** | Variabel lingkungan kosong |
| `ANDROID_SDK_ROOT` | **TIDAK ADA** | Variabel lingkungan kosong |
| `android.jar` | **TIDAK DITEMUKAN** | Pencarian di `/data/data/com.termux`, `/storage/emulated/0` tidak menemukan `android.jar` |
| Android `build-tools` | **TIDAK LENGKAP** | `aapt2 16.0.0.4-4`, `apksigner 37.0.0`, `zipalign` ada; `d8`, `dx`, `sdkmanager` **tidak ada** |
| Gradle & Cache | **TIDAK ADA** | `gradle` tidak terpasang, `android/gradle/wrapper` tidak ada, `~/.gradle` tidak ada |
| Kotlin (`kotlinc`) | **TIDAK TERPASANG** | `kotlinc` tidak ditemukan di `PATH` |
| Java JDK | **TERSEDIA** | OpenJDK `21.0.13.1` (`JAVA_HOME=/data/data/com.termux/files/usr/lib/jvm/java-21-openjdk/`) |
| Android NDK | **PARSIAL (Sysroot)** | `ndk-sysroot` Termux tersedia untuk Rust/Clang ARM64; `ANDROID_NDK_HOME` & `ndk-build` tidak ada |

## 2. Kesiapan Konfigurasi Proyek Android (Step 2)

Konfigurasi pada [android/build.gradle.kts](file:///storage/emulated/0/MT2/apks/vphoneos-tls-inspector/android/build.gradle.kts) dan [android/app/build.gradle.kts](file:///storage/emulated/0/MT2/apks/vphoneos-tls-inspector/android/app/build.gradle.kts):
- `compileSdk`: `34`
- `targetSdk`: `34`
- `minSdk`: `24`
- `Kotlin`: `2.0.20`
- `Android Gradle Plugin (AGP)`: `8.5.2`
- `Gradle Wrapper`: Belum tersedia di `android/gradle/wrapper/`
- `ABI Packaging`: `abiFilters += listOf("arm64-v8a")`

## 3. Verifikasi Library JNI Rust (`libvti_android.so`)

Pemeriksaan `readelf -h`, `readelf -d`, dan `nm -D` pada `android/app/src/main/jniLibs/arm64-v8a/libvti_android.so`:
- **Format ELF**: `ELF64`, `DYN (Shared object file)`, `Machine: AArch64` (sesuai `arm64-v8a`).
- **Dependensi Dinamis (`NEEDED`)**: `libdl.so`, `libc.so` (murni library sistem Android Bionic; tanpa dependensi Termux).
- **Simbol JNI Terekspor (`T`)**:
  - `Java_com_vphoneos_tlsinspector_jni_VtiBridge_nativeCancelScan`
  - `Java_com_vphoneos_tlsinspector_jni_VtiBridge_nativeExportMarkdown`
  - `Java_com_vphoneos_tlsinspector_jni_VtiBridge_nativeGetVersion`
  - `Java_com_vphoneos_tlsinspector_jni_VtiBridge_nativeRunAudit`
  - `Java_com_vphoneos_tlsinspector_jni_VtiBridge_nativeRunEnvironment`

## 4. Kesimpulan Kesiapan Build APK (Step 3)

Build `.apk` **TERBLOKIR** pada host Termux ini karena dependensi berikut tidak tersedia:
1. **Android SDK** (`platforms/android-34/android.jar` dan `build-tools`).
2. **Gradle** (`gradle` / Gradle Wrapper) dan **DEX compiler (`d8`)**.
3. Selain itu, AGP pada host ARM64 memerlukan override `android.aapt2FromMavenOverride=/data/data/com.termux/files/usr/bin/aapt2`.
