# VTI Test Fixture

Target uji **`AUTHORIZED_TEST_FIXTURE`** untuk VPhoneOS TLS Inspector — bukan aplikasi
pihak ketiga, bukan tiruan/clone app apa pun, dan tidak berelasi dengan paket yang masuk
daftar tolak `THIRD_PARTY_TARGET` di `docs/PHASE_3_SECURITY_MODEL.md` (`com.worldance.drama`
dkk.).

## Apa isinya

Satu Activity Compose minimal (`com.vphoneos.vtitestfixture`) dengan satu tombol: "Jalankan
Uji Handshake TLS". Saat ditekan, app melakukan **request HTTPS biasa** (GET, tanpa modifikasi
atau bypass validasi sertifikat apa pun) ke endpoint yang bisa diisi bebas — defaultnya
`https://pinning-test.badssl.com/`, domain publik yang memang disediakan industri (badssl.com)
khusus untuk menguji perilaku klien TLS/certificate pinning.

Hasilnya menampilkan: status HTTP, cipher suite, panjang rantai sertifikat, subject/issuer
sertifikat leaf, masa berlaku, dan SPKI SHA-256 pin (`sha256/...`) yang dihitung di perangkat
dari public key sertifikat leaf — berguna kalau nanti mau eksperimen pinning versi kamu
sendiri.

## Kenapa app ini ada

Supaya VPhoneOS TLS Inspector punya **proses nyata** yang benar-benar melakukan handshake
TLS untuk diamati oleh probe read-only-nya (`runtime_tls`, `frida_environment`, `libraries`,
`native_analysis`) — tanpa harus menunjuk ke aplikasi produksi siapa pun yang tidak berwenang
kamu analisis. Ganti field endpoint ke server/API milikmu sendiri kalau mau menguji skenario
lain.

## Build (Termux / Android Studio)

```sh
cd test-fixture
gradle assembleDebug
# APK: app/build/outputs/apk/debug/app-debug.apk
```

Butuh Android SDK + NDK (untuk compileSdk 34 / minSdk 26) yang sudah terpasang di environment
build kamu — modul ini murni Kotlin/Compose, tidak ada komponen native, jadi tidak butuh NDK
sama sekali sebenarnya (NDK cuma dipakai `vti-android` di proyek utama).
