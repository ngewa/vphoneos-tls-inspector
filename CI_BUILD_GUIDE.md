# Panduan Build CI/CD GitHub Actions (`CI_BUILD_GUIDE.md`)

**Workflow:** `.github/workflows/android-build.yml`  
**Runner:** `ubuntu-latest`

## 1. Pemicu Workflow (Triggers)
- `workflow_dispatch` (pemicu manual dari tab **Actions** GitHub atau `gh workflow run`)
- `push` ke branch `main`
- `pull_request`

## 2. Rangkaian Tahapan Pipeline
1. **Java 17 (Temurin)** & **Android SDK** (`platforms;android-34`, `build-tools;34.0.0`, `ndk;26.3.11579264`) + **Gradle 8.7**.
2. **Rust Toolchain** dengan target `aarch64-linux-android` + caching Cargo & Gradle.
3. **Unit Test**: `cargo test --workspace`.
4. **Cross-Compile ARM64**:
   - `cargo build --release --target aarch64-linux-android -p vti-android`
   - `cargo build --release --target aarch64-linux-android -p vti-cli`
5. **Verifikasi JNI**: Menyalin `libvti_android.so` terbaru ke `android/app/src/main/jniLibs/arm64-v8a/libvti_android.so`, memverifikasi header ELF AArch64, `NEEDED` (`libdl.so`, `libc.so`), dan 5 simbol `Java_com_vphoneos_tlsinspector_jni_VtiBridge_*`.
6. **Build & Validasi APK**: Menjalankan `assembleDebug`, memastikan `lib/arm64-v8a/libvti_android.so` terkemas dalam APK, memeriksa metadata `aapt2 dump badging`, dan menghasilkan `SHA256SUMS.txt`.
7. **Upload Artefak** (`vphoneos-tls-inspector-phase1b`, retensi 14 hari):
   - `vti-inspector-debug.apk`
   - `vti`
   - `libvti_android.so`
   - `SHA256SUMS.txt`
   - `TEST_RESULTS.md`

## 3. Cara Mengunduh & Menguji APK di VPhoneOS
Setelah workflow selesai di GitHub Actions, unduh artefak `vphoneos-tls-inspector-phase1b`, lalu pasang ke VPhoneOS:

```sh
adb -s 127.0.0.1:6556 install -r vti-inspector-debug.apk
adb -s 127.0.0.1:6556 shell am start -n com.vphoneos.tlsinspector/.MainActivity
```
