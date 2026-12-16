# Panduan Build & Instalasi (`BUILD.md`) — Phase 3 Dual-Mode

## 1. Build Lokal Workspace Rust di Termux (`vti` & `libvti_android.so`)

Karena `/storage/emulated/0` menggunakan FUSE `noexec`, gunakan `CARGO_TARGET_DIR` pada direktori Linux native:

```sh
# Unit test seluruh workspace
CARGO_TARGET_DIR=/data/data/com.termux/files/home/.cache/vphoneos-tls-target \
  cargo test --workspace --manifest-path /storage/emulated/0/MT2/apks/vphoneos-tls-inspector/Cargo.toml

# Build release ARM64 (CLI vti + libvti_android.so)
CARGO_TARGET_DIR=/data/data/com.termux/files/home/.cache/vphoneos-tls-target \
  cargo build --workspace --release --manifest-path /storage/emulated/0/MT2/apks/vphoneos-tls-inspector/Cargo.toml
```

## 2. Instalasi CLI ke VPhoneOS via ADB

```sh
adb -s 127.0.0.1:6556 push /storage/emulated/0/MT2/apks/vphoneos-tls-inspector/dist/vti /data/local/tmp/vti
adb -s 127.0.0.1:6556 shell "chmod 755 /data/local/tmp/vti"
adb -s 127.0.0.1:6556 shell "/data/local/tmp/vti version"
adb -s 127.0.0.1:6556 shell "/data/local/tmp/vti mode"
```

## 3. Build Android APK via GitHub Actions (Direkomendasikan)

Proyek ini menyediakan workflow CI di `.github/workflows/android-build.yml` yang mengompilasi `vti-android` (`libvti_android.so`), `vti-cli` (`vti`), serta `vti-inspector-debug.apk` secara otomatis di runner `ubuntu-latest`. Lihat `CI_BUILD_GUIDE.md` untuk detail pemicu dan pengambilan artefak.

## 4. Build Android APK Lokal (Jika Android SDK Tersedia)

Jika membangun di mesin dengan **Android SDK 34** dan **Gradle 8.7**:

```sh
cd android
gradle --no-daemon --stacktrace assembleDebug
```
