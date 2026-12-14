# Audit Kesiapan Implementasi Phase 1 (`PHASE_1_READINESS_AUDIT.md`)

**Proyek:** VPhoneOS TLS Inspector  
**Fase:** Phase 1 ONLY (Read-Only Native Foundation + Environment Diagnostic + Android GUI)  
**Target Platform:** Android / VPhoneOS / ARM64-v8a (`aarch64-linux-android`)

---

## 1. Inventaris Workspace Saat Ini

- Lokasi workspace: `/storage/emulated/0/MT2/apks/vphoneos-tls-inspector/`
- Kondisi awal: Terdapat prototipe awal single-crate (`vphoneos-tls-inspector v0.1.0`) yang belum berbentuk Cargo workspace multi-crate dan belum memiliki `vti-android` (JNI) maupun proyek Android Jetpack Compose.
- Target perangkat uji VPhoneOS aktif via ADB: `127.0.0.1:6556` (Android 12 / API 31, `arm64-v8a`, non-root `uid=2000`, SELinux `Enforcing`).

## 2. Inventaris Toolchain

| Komponen | Status | Versi / Detail Teramati |
| :--- | :--- | :--- |
| Rust (`rustc`) | **Tersedia** | `rustc 1.100.1` (`host: aarch64-linux-android`, LLVM `21.1.8`) |
| Cargo (`cargo`) | **Tersedia** | `cargo 1.100.1`, akses `crates.io` aktif |
| Clang / NDK Linker | **Tersedia** | `clang`, `aarch64-linux-android-clang` di `/data/data/com.termux/files/usr/bin/` |
| Java (`java` / `javac`) | **Tersedia** | OpenJDK `21.0.13.1` |
| `aapt2`, `apksigner`, `zipalign` | **Tersedia** | `aapt2 16.0.0.4-4`, `apksigner 37.0.0` (Termux ARM64) |
| `gradle` & `kotlinc` | **Belum Terpasang** | Tersedia di Termux `pkg` (`gradle 9.9.3`, `kotlin 2.5.0`), belum terinstal |
| Android SDK (`ANDROID_HOME`) | **Tidak Tersedia** | `ANDROID_HOME` & `ANDROID_SDK_ROOT` kosong; tidak ada `platforms/android-*/android.jar` |
| Android NDK (`ANDROID_NDK_HOME`) | **Tidak Tersedia** | Tidak ada direktori NDK terpisah (kompilasi Rust ARM64 memakai toolchain Termux Bionic) |

## 3. Kesiapan Build & Kompatibilitas Dependensi

- **Rust Workspace (`vti-core`, `vti-cli`, `vti-android`)**: **SIAP 100%**. `rustc` + `cargo` + `crates.io` aktif, mendukung `serde`, `serde_json`, `clap`, `sha2`, dan `jni` untuk target `aarch64-linux-android` (menghasilkan biner ELF ARM64 dan `libvti_android.so` yang kompatibel dengan `/system/bin/linker64` Android 24+).
- **Android APK (Gradle + Jetpack Compose)**: **TERBLOKIR SEBAGIAN** di host Termux saat ini karena tidak adanya Android SDK (`android.jar`, `build-tools`, `platforms`). Selain itu, `aapt2` bawaan AGP dari Maven adalah biner `x86_64` yang tidak berjalan di host ARM64 tanpa override `android.aapt2FromMavenOverride`.

## 4. Kendala Penyimpanan & Izin

- `/storage/emulated/0/` adalah mount FUSE `noexec`: biner/test runner tidak bisa dieksekusi langsung di sana. Solusi: gunakan `CARGO_TARGET_DIR=/data/data/com.termux/files/home/.cache/vphoneos-tls-target` untuk kompilasi dan `cargo test`, lalu salin biner ke `/data/local/tmp/` di VPhoneOS untuk eksekusi.
- Pada VPhoneOS mode `STANDARD` (`uid=2000`), akses ke beberapa path sistem (`/data/misc/user/0/cacerts-added/`, `/proc/<pid>/maps` milik UID lain) dapat ditolak (`PermissionDenied`) dan harus ditangani secara anggun sebagai `UNKNOWN` / `ACCESS_DENIED` tanpa crash.

## 5. Risiko & Mitigasi

1. **APK tidak dapat dikompilasi tanpa Android SDK**: Proyek Android Jetpack Compose + Gradle tetap dibuat lengkap, terstruktur, dan dikaitkan dengan `libvti_android.so` hasil kompilasi nyata, sedangkan status kompilasi `.apk` dicatat jujur sebagai `BLOCKED (Missing Android SDK)` bila SDK tidak tersedia.
2. **Perilaku VPhoneOS non-standar**: Tidak ada asumsi hardcoded terhadap internal VPhoneOS; semua probe menangani `NotFound` dan `PermissionDenied`.

## 6. Rencana Implementasi Phase 1

1. Ubah `vphoneos-tls-inspector/` menjadi Cargo workspace (`crates/vti-core`, `crates/vti-cli`, `crates/vti-android`).
2. Implementasikan `vti-core` (model data, orkestrator, pembatalan/cancellation, verdict engine, serialisasi JSON & Markdown, SHA-256, dan seluruh probe read-only Phase 1).
3. Implementasikan `vti-cli` (`vti` executable dengan subcommand `version`, `environment`, `audit`, `processes`, `libraries`, `report`).
4. Implementasikan `vti-android` (JNI entry points `nativeRunAudit`, `nativeRunEnvironment`, `nativeGetVersion`, `nativeCancelScan`).
5. Buat proyek Android Jetpack Compose lengkap di `android/` dengan 8 layar Material 3 (tema biru SaaS, label Bahasa Indonesia) yang memanggil `VtiBridge` (JNI).
6. Kompilasi `vti-core`, `vti`, dan `libvti_android.so`, jalankan unit test, uji langsung di VPhoneOS (`127.0.0.1:6556`), dan susun laporan audit akhir.
