# Phase 3 Security Model — Controlled Patch Engine & Runtime Observer

## 1. Prinsip Isolasi Mode

1. **`READ_ONLY` sebagai Default Mutlak**:
   - `OperationMode::default()` mengembalikan `OperationMode::ReadOnly`.
   - Baik CLI (`vti`) maupun Android UI (`InspectorViewModel`) selalu memulai dalam mode `READ_ONLY`.
   - Tidak ada operasi modifikasi yang berjalan otomatis saat aplikasi dibuka.
2. **`CONTROLLED_PATCH` Memerlukan Otorisasi Berlapis**:
   - Mode harus diaktifkan secara eksplisit (`OperationMode::ControlledPatch`).
   - `PatchAuthorization.user_confirmed` wajib `true`, disertai `confirmed_by` dan `authorized_scope` yang tidak kosong.
   - Di Android UI, eksekusi patch memerlukan konfirmasi dialog eksplisit sebelum memanggil JNI.

---

## 2. Kebijakan Penolakan Target & Operasi

`validate_target_policy()` di `crates/vti-core/src/patch/validation.rs` menegakkan aturan berikut:

- **Ownership Terbatas**: Hanya `USER_OWNED_CONFIG` dan `AUTHORIZED_TEST_FIXTURE` yang diizinkan. `THIRD_PARTY_TARGET` selalu ditolak (`PolicyViolation`).
- **Larangan Biner & APK**: Ekstensi `.so`, `.apk`, `.dex`, `.jar`, `.oat`, `.vdex`, `.odex`, `.art`, `.bin`, `.elf`, `.exe`, `.dylib` ditolak.
- **Larangan Jalur Sistem**: Jalur yang diawali `/system/`, `/vendor/`, `/apex/`, `/product/`, `/odm/`, `/proc/`, `/sys/`, `/dev/` ditolak.
- **Larangan Target Pihak Ketiga**: Jalur atau nama berkas yang mengandung `melolo`, `com.worldance.drama`, `libsscronet`, `libttboringssl`, `libttcrypto`, `libmetasec`, `libpglarmor`, atau `libttmverify` ditolak.
- **Larangan Modifikasi Keamanan TLS**: Operasi yang menyebut `ssl_ctx_set_custom_verify`, `ssl_ctx_set_verify`, `ssl_set_verify`, `ssl_ctx_set_cert_verify_callback`, `x509_verify_cert`, `trustmanager`, `hostnameverifier`, `certificatepinning`, `cert_pinning`, `disable_tls_verify`, `disable_ssl_verify`, atau `bypass_pinning` ditolak.

---

## 3. Integritas Data, Konflik & Audit Trail

- **Deteksi Konflik Hash**: `PatchPlan` menyimpan `sha256_before`. Sebelum penulisan dilakukan, `validate_patch_plan()` menghitung ulang SHA-256 berkas target; jika berbeda, eksekusi dibatalkan dengan `VtiError::HashConflict`.
- **Atomic Write & Auto-Rollback**: Penulisan menggunakan berkas sementara di direktori yang sama, `sync_all()`, lalu `fs::rename()`. Jika verifikasi `sha256_after` gagal, engine otomatis memanggil `rollback_from_backup()`.
- **Sanitasi Audit Log**: `sanitize_audit_text()` menyensor entri yang mengandung `token`, `password`, `passwd`, `secret`, `api_key`, `apikey`, `authorization`, `bearer`, `cookie`, atau `private_key` menjadi `[REDACTED_SENSITIVE_DATA:<MARKER>]`.

---

## 4. Keamanan Runtime TLS Observer (Phase 2D)

- 100% read-only; hanya membaca `/proc/<pid>/maps`, `/proc/<pid>/net/{tcp,tcp6,udp,udp6}`, dan metadata ELF statis.
- Tidak melakukan injeksi, hooking, modifikasi argumen, callback, return value, atau sertifikat.
- Status pemanggilan runtime selalu dilaporkan `UNKNOWN` bila bukti runtime tidak tersedia.
