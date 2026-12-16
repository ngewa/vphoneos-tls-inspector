# AGENTS.md — VPhoneOS TLS Inspector

Panduan wajib untuk setiap agent / kontributor yang memodifikasi repositori ini.

## 1. Aturan Update Versi (Wajib)

**Setiap perubahan kode yang memengaruhi build APK atau core Rust wajib menaikkan versi sebelum selesai:**

- **Perubahan Android (`android/`)**:
  Update `android/app/build.gradle.kts`:
  - Naikkan `versionCode` (+1 integer, mis. `3` → `4`).
  - Naikkan `versionName` sesuai SemVer (`MAJOR.MINOR.PATCH`, mis. `1.0.0` → `1.0.1` untuk perbaikan/fitur kecil, `1.1.0` untuk fitur baru besar).
- **Perubahan Core / CLI / JNI Rust (`crates/`)**:
  Update `Cargo.toml` (`[workspace.package] version`) sesuai SemVer, serta naikkan versi APK di `android/app/build.gradle.kts` jika library native (`libvti_android.so`) ikut diperbarui.

## 2. Prinsip Arsitektur

- **Mode Default `READ_ONLY`**: Aplikasi dan CLI selalu memulai dalam mode `READ_ONLY`. Mode `CONTROLLED_PATCH` hanya boleh aktif atas otorisasi dan konfirmasi eksplisit pengguna, dan hanya untuk konfigurasi/test fixture milik sendiri (bukan binary/APK pihak ketiga maupun modifikasi verifikasi TLS/pinning).
- **Root Opsional**: Eksekusi `su` / elevated mode hanya boleh berjalan jika diaktifkan secara eksplisit oleh pengguna melalui pengaturan.
- **Sinkronisasi**: Jalankan `git pull` sebelum memulai pekerjaan jika bekerja dari lingkungan lokal yang terhubung ke remote.
