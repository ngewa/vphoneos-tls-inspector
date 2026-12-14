# Desain Izin & Keamanan (`PERMISSIONS.md`)

## Prinsip Read-Only (Phase 1)

`VPhoneOS TLS Inspector` hanya mengumpulkan metadata sistem yang dapat diakses. Aplikasi **tidak pernah**:
- Memodifikasi berkas APK atau library `.so`.
- Mengubah perilaku verifikasi TLS atau menyuntikkan sertifikat.
- Mengubah konfigurasi root atau kebijakan SELinux.
- Melakukan injeksi proses, attach debugger, atau membaca data privat aplikasi.

## Dua Level Izin (`PermissionMode`)

1. **`STANDARD` (Default)**:
   - Tidak membutuhkan akses root.
   - Tidak pernah memanggil `su` secara otomatis saat startup.
   - Mengumpulkan informasi sistem, SELinux, proses yang dapat diakses, dan mapping `/proc/<pid>/maps` sesuai izin aplikasi/shell.
2. **`ELEVATED` (Opsional, Dipicu Pengguna)**:
   - Hanya aktif bila pengguna secara eksplisit memilih `--elevated` di CLI atau mengaktifkan saklar **Mode Elevated** di layar *Pengaturan* GUI.
   - Menjalankan verifikasi read-only (`su -c "id -u"`) dan jatuh anggun (`WARN`) ke metadata yang tersedia apabila `su` ditolak atau tidak tersedia.
