# Phase 3 Rollback Guide — Controlled Patch Engine

## 1. Mekanisme Backup & Validasi

Setiap eksekusi `apply_patch_plan()` secara otomatis membuat dua berkas di `backup_dir` (default CLI: `.vti_backups`, Android: `<filesDir>/vti_backups`):
1. `<backup_id>.bak` — salinan biner utuh dari berkas target sebelum dimodifikasi.
2. `<backup_id>.meta.json` — metadata JSON (`PatchBackup`) yang menyimpan `backup_id`, `plan_id`, `original_path`, `backup_path`, `sha256_original`, `size_bytes`, dan `created_at_epoch_secs`.

---

## 2. Rollback via CLI (`vti`)

1. Cek riwayat operasi atau ID backup dari audit log:
   ```sh
   vti patch history --audit-log .vti_audit/audit_log.jsonl
   ```
2. Jalankan rollback menggunakan `backup_id`:
   ```sh
   vti patch rollback \
     --backup-id <BACKUP_ID> \
     --backup-dir .vti_backups \
     --audit-log .vti_audit/audit_log.jsonl
   ```
3. Verifikasi output JSON:
   - Pastikan `"success": true` dan `"verified": true`.
   - `restored_sha256` harus identik dengan `sha256_before` sebelum patch diterapkan.

---

## 3. Rollback via Android UI

1. Buka tab **Backup** (`Backup Manager`).
2. Tekan **Muat Ulang Daftar Backup** untuk melihat daftar backup beserta `sha256_original`.
3. Tekan **Rollback dari Backup Ini** pada backup yang diinginkan.
4. Periksa hasil di tab **Rollback** (`Rollback History`) atau **Audit Log** (`Audit Log Viewer`).

---

## 4. Penanganan Kegagalan Rollback

- Jika `.bak` telah berubah/korup sehingga SHA-256 tidak cocok dengan `sha256_original`, engine akan **menolak rollback** (`ROLLBACK_FAILED`) demi mencegah penulisan data korup ke berkas target.
- Jika verifikasi pasca-tulis saat `apply_patch_plan()` gagal, engine memanggil `rollback_from_backup()` secara otomatis.
