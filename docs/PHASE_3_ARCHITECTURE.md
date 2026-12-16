# Phase 3 Architecture — Dual-Mode & Runtime Diagnostic Extension

## 1. Gambaran Umum

Pada Phase 3 (`v0.3.0`, Android `versionCode = 8` / `versionName = "1.3.0"`), **VPhoneOS TLS Inspector** diperluas dari arsitektur Read-Only menjadi **Dual-Mode Terpisah**:

1. **`READ_ONLY` (Default)** — Seluruh probe diagnostik Phase 1 & Phase 2 (`environment`, `root`, `selinux`, `processes`, `libraries`, `frida`, `native_analysis`) serta **Runtime TLS Observer (Phase 2D)** berjalan tanpa mengubah berkas, proses, memory, APK, ELF, atau konfigurasi target.
2. **`CONTROLLED_PATCH`** — Mode modifikasi terbatas yang hanya aktif secara eksplisit dengan konfirmasi pengguna (`user_confirmed = true`) untuk berkas konfigurasi milik sendiri (`USER_OWNED_CONFIG`) atau test fixture terotorisasi (`AUTHORIZED_TEST_FIXTURE`).

Seluruh logika inti tetap terpusat di `crates/vti-core` dan dipakai bersama oleh `vti-cli` dan `vti-android` (`libvti_android.so` via JNI `VtiBridge`).

---

## 2. Struktur Modul Baru (`vti-core`)

### 2.1 Controlled Patch Engine (`crates/vti-core/src/patch/`)
- `mod.rs`: Konstanta kebijakan (`MAX_PATCH_FILE_BYTES = 2 MiB`), whitelist ekstensi konfigurasi (`.json`, `.toml`, `.yaml`, `.yml`, `.conf`, `.cfg`, `.ini`, `.txt`, `.properties`, `.xml`), blacklist biner/sistem, dan unit test Phase 3.
- `plan.rs`: `create_patch_plan()` — non-destruktif; menghitung ukuran dan `sha256_before` tanpa menulis ke disk.
- `validation.rs`: `validate_authorization()`, `validate_target_policy()`, `validate_patch_plan()` — memverifikasi mode, konfirmasi pengguna, ownership, kebijakan jalur/ekstensi, larangan modifikasi TLS/pinning, izin berkas, dan deteksi konflik SHA-256.
- `backup.rs`: `create_backup()`, `validate_backup()`, `list_backups()` — menyalin berkas asli ke `<backup_dir>/<backup_id>.bak` beserta `<backup_id>.meta.json` dan memverifikasi kecocokan SHA-256.
- `executor.rs`: `apply_patch_plan()` — melakukan validasi penuh, membuat backup, menghitung konten baru di memori, menulis secara atomik (temp file + `sync_all()` + `fs::rename()`), memverifikasi `sha256_after`, dan melakukan rollback otomatis bila verifikasi gagal.
- `rollback.rs`: `rollback_from_backup()` — memvalidasi integritas backup (`.bak` vs `sha256_original`), memulihkan secara atomik, memverifikasi hash hasil restore, dan mencatat audit log.
- `audit.rs`: `append_audit_entry()`, `read_audit_history()`, `sanitize_audit_text()` — menulis audit trail JSON Lines (`audit_log.jsonl`) dengan penyensoran otomatis terhadap kata kunci sensitif.

### 2.2 Runtime TLS Observer (`crates/vti-core/src/probes/runtime_tls.rs`)
- `observe_runtime_tls()`: Mengamati mapping modul (`/proc/<pid>/maps`), resolusi simbol ELF target (`libsscronet.so`, `libttboringssl.so`, `libttcrypto.so`) untuk simbol `SSL_do_handshake`, `SSL_CTX_set_custom_verify`, dan QUIC API (`SSL_CTX_set_quic_method`, `SSL_set_quic_use_legacy_codepoint`, `SSL_set_quic_transport_params`, `SSL_process_quic_post_handshake`, `SSL_provide_quic_data`), serta korelasi soket `/proc/<pid>/net/{tcp,tcp6,udp,udp6}`.
- Seluruh bukti pemanggilan runtime yang tidak tersedia dilaporkan secara jujur sebagai `UNKNOWN`.

---

## 3. Antarmuka CLI & Android UI

- **CLI (`crates/vti-cli`)**: Menambahkan `vti mode`, `vti patch {plan,validate,apply,rollback,history}`, dan `vti runtime observe` dengan keluaran JSON terstruktur.
- **JNI (`crates/vti-android` & `VtiBridge.kt`)**: Menambahkan 8 fungsi native untuk manajemen mode, Patch Engine, backup/rollback, audit log, dan Runtime TLS Observer.
- **Android UI (`Phase3Screens.kt` & `MainActivity.kt`)**: Menambahkan 8 layar Jetpack Compose Material 3 (`Operation Mode`, `Patch Authorization`, `Patch Plan Preview`, `Backup Manager`, `Patch Execution`, `Rollback History`, `Runtime TLS Observer`, `Audit Log Viewer`) tanpa merusak layar Phase 1.
