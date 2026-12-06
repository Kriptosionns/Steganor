# Steganor

Aplikasi Android untuk menyembunyikan teks di dalam gambar (steganografi) dengan enkripsi.
Engine ditulis dalam **C++17** (NDK/JNI), antarmuka dalam **Kotlin + Jetpack Compose**.

```
Steganor/
├─ app/
│  ├─ build.gradle.kts
│  └─ src/main/
│     ├─ cpp/                     Engine C++ (dikompilasi lewat CMake)
│     │  ├─ CMakeLists.txt
│     │  ├─ jni_bridge.cpp        Jembatan JNI (akses piksel Bitmap langsung, tanpa salinan)
│     │  └─ engine/
│     │     ├─ steganor.h         API C publik
│     │     ├─ stego.cpp          Inti: Stable Adaptive Matrix Embedding
│     │     ├─ sha_kdf.cpp        SHA-256, HMAC, HKDF, scrypt
│     │     ├─ chacha_poly.cpp    ChaCha20, Poly1305, AEAD, CSPRNG
│     │     ├─ aes_gcm.cpp        AES-256-GCM
│     │     ├─ selftest.cpp       Uji vektor + roundtrip (tombol "Uji mandiri" di tab Info)
│     │     └─ util.*             Wipe memori, RNG OS, byte order
│     ├─ java/com/steganor/app/
│     │  ├─ MainActivity.kt, MainViewModel.kt
│     │  ├─ engine/               NativeEngine (JNI), Steganor (fasad), ImageIo
│     │  └─ ui/                   Tema, komponen, layar Sembunyikan / Ekstrak / Info
│     └─ res/                     Ikon adaptif (vektor), tema, FileProvider
├─ engine-tests/                  Uji engine di PC (silang dengan OpenSSL)
├─ branding/                      Ikon 512 px dan pratinjau
└─ .github/workflows/build-apk.yml
```

## Membangun APK

**A. GitHub Actions (tanpa PC, cocok dari HP)**
1. Buat repositori GitHub baru dan unggah seluruh isi folder ini.
2. Buka tab *Actions*, jalankan *Build APK* (otomatis berjalan tiap push).
3. Unduh artefak `Steganor-apk` setelah selesai. APK ditandatangani dengan kunci debug sehingga langsung bisa dipasang.

Untuk kunci tanda tangan sendiri, simpan *secrets*: `STEGANOR_KEYSTORE_BASE64` (keystore dalam base64),
`STEGANOR_KEYSTORE_PASSWORD`, `STEGANOR_KEY_ALIAS`, `STEGANOR_KEY_PASSWORD`.

**B. Android Studio** (Ladybug atau lebih baru, JDK 17): *Open* folder ini, tunggu sinkronisasi (NDK 26.1 dan CMake 3.22.1
akan diminta otomatis), lalu *Build > Build APK(s)*.

**C. Terminal**: `./gradlew :app:assembleRelease` (hasil di `app/build/outputs/apk/release/`).

Persyaratan perangkat: Android 8.0 (API 26) ke atas. Aplikasi tidak meminta izin apa pun.

## Cara kerja engine

| Tahap | Teknik |
|---|---|
| Peta tekstur | Biaya per sampel warna dari selisih 6 bit atas terhadap 8 tetangga. Penyisipan tidak pernah melewati batas 4 tingkat, sehingga decoder membangun peta yang identik. Area mulus (biaya < 6) tidak dipakai. |
| Penyisipan | LSB matching (plus/minus 1), bukan penggantian LSB. Pengkodean matriks Hamming `(2^k - 1, k)` mengubah paling banyak 1 sampel per kelompok. `k` (1..10) dipilih per pesan untuk meminimalkan distorsi yang diharapkan. |
| Sebaran posisi | Kandidat teratas diacak parsial dengan ChaCha20 dari kunci turunan. |
| Kunci | `scrypt(sandi, salt = hash 6-bit-atas gambar, N=2^15, r=8, p=1)` lalu HKDF-SHA256 untuk kunci pemutih, MAC, pengacak, dan enkripsi. Salt terikat gambar, jadi pola berbeda di setiap gambar. |
| Enkripsi | Pilihan: ChaCha20-Poly1305 (default), AES-256-GCM, atau tanpa enkripsi. Kunci dan nonce unik per pesan (salt acak 16 byte). Header menjadi AAD. |
| Kemasan | Header 8 byte (cipher, kompresi, k, panjang, MAC 3 byte) dan seluruh isi diputihkan (XOR aliran ChaCha20), jadi tidak ada tanda pengenal tetap. Pesan dideflate lebih dulu bila lebih kecil. |

Hasil selalu PNG tanpa metadata (EXIF dibuang). Pesan maksimal 512 KB, gambar maksimal 12 MP.

Perbandingan jumlah sampel yang berubah dengan skema asli (penggantian LSB di sampel terkasar), gambar 12 MP:

| Pesan | Skema asli | Steganor |
|---|---|---|
| 200 B | sekitar 816 | 224 (termasuk overhead enkripsi) |
| 20 KB | sekitar 80.000 | 19.996 |

## Pengujian

```
cd engine-tests && bash run_tests.sh
```
Butuh `g++`, zlib, dan Python dengan `cryptography numpy scikit-learn pillow`. Uji mencakup:
SHA-256, HMAC, HKDF, scrypt, Poly1305, ChaCha20-Poly1305, AES-256-GCM (silang dengan OpenSSL/hashlib),
roundtrip tiga mode enkripsi pada foto nyata, perubahan maksimal 1 tingkat, kestabilan 6 bit atas,
password salah, data rusak, gambar mulus/kecil, dan stride baris tidak rapat. Seluruhnya juga lolos di bawah ASan/UBSan.

## Batasan yang perlu diketahui

- Implementasi kripto ditulis dari spesifikasi RFC/NIST dan diverifikasi dengan vektor uji serta OpenSSL, tetapi **belum diaudit pihak ketiga**. AES-GCM memakai tabel S-box perangkat lunak (tidak constant-time sempurna); ChaCha20-Poly1305 adalah pilihan yang direkomendasikan.
- Steganografi menyamarkan keberadaan pesan, tidak menjamin lolos dari analisis forensik yang kuat. Jangan membagikan gambar sampul asli bersama hasilnya.
- Gambar hasil **tidak boleh** dikompres ulang (JPEG, WhatsApp/Telegram mode foto, dsb.). Kirim sebagai file/dokumen.
- Pada layar Info tersedia sakelar "Blokir tangkapan layar" (aktif secara default).
