# 🛡️ Stego-Cyber: Interactive Image Steganography & Robustness Lab

[![Python](https://img.shields.io/badge/Python-3.10%20%7C%203.11%20%7C%203.12%20%7C%203.13-blue?logo=python&logoColor=white)](https://www.python.org/)
[![Flask](https://img.shields.io/badge/Backend-Flask-black?logo=flask&logoColor=white)](https://flask.palletsprojects.com/)
[![OpenCV](https://img.shields.io/badge/Image%20Processing-OpenCV-green?logo=opencv&logoColor=white)](https://opencv.org/)
[![Cryptography](https://img.shields.io/badge/Security-AES--256--GCM%20%7C%20PBKDF2-red?logo=gnupg&logoColor=white)](https://pycryptodome.readthedocs.io/)
[![ECC](https://img.shields.io/badge/Error%20Correction-Reed--Solomon-orange)](https://github.com/tomerfiliba/reedsolo)
[![License](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

> **Aplikasi Web Interaktif untuk Eksplorasi, Simulasi, dan Pengujian Ketahanan Steganografi Gambar Digital (Mode LSB vs. Mode Robust).**  
> Didesain untuk tugas mata kuliah **Keamanan Siber**, pembelajaran interaktif, dan riset perbandingan ketahanan pesan rahasia di balik gambar.

---

## 📌 Daftar Isi
- [Latar Belakang & Gambaran Umum](#-latar-belakang--gambaran-umum)
- [Fitur Utama](#-fitur-utama)
- [Arsitektur Sistem & Alur Kerja](#-arsitektur-sistem--alur-kerja)
- [Tech Stack & Dependensi](#-tech-stack--dependensi)
- [Struktur Folder](#-struktur-folder)
- [Panduan Instalasi & Penggunaan](#-panduan-instalasi--penggunaan)
- [Spesifikasi Kontrak API](#-spesifikasi-kontrak-api)
- [Metrik Ilmiah & Evaluasi Kualitas](#-metrik-ilmiah--evaluasi-kualitas)
- [Robustness Lab (Simulasi Serangan Citra)](#-robustness-lab-simulasi-serangan-citra)
- [Prinsip Keamanan](#-prinsip-keamanan)
- [Kontribusi & Lisensi](#-kontribusi--lisensi)

---

## 💡 Latar Belakang & Gambaran Umum

Dalam ranah keamanan informasi (*information security*), **Steganografi** adalah seni dan ilmu menyembunyikan keberadaan suatu pesan rahasia di dalam media pembawa (*cover media*) sedemikian rupa sehingga pihak ketiga tidak menyadari adanya pesan tersebut.

Proyek **Stego-Cyber** dibangun sebagai laboratorium eksperimen interaktif yang menyajikan:
1. **Perbandingan Langsung Dua Paradigma:**
   * **Domain Spasial (Spatial Domain) — LSB:** Menyisipkan bit ke *Least Significant Bit* kanal warna RGB. Memiliki kapasitas besar namun sangat rentan (*fragile*) terhadap kompresi atau gangguan citra sekecil apa pun.
   * **Domain Transformasi (Transform Domain) — DCT 8×8 + Reed-Solomon ECC:** Memanfaatkan koefisien frekuensi menengah *Discrete Cosine Transform* dipadukan dengan *Forward Error Correction*. Mampu bertahan (*robust*) dari kompresi lossy JPEG, penambahan derau (*noise*), dan pemfilteran citra.
2. **Kriptografi Bertingkat (Defense-in-Depth):** Plaintext tidak pernah disisipkan mentah-mentah jika kata sandi (*stego-key*) disediakan; pesan diamankan dengan **AES-256** dan *key stretching* **PBKDF2**.
3. **Eksplorasi Edukatif Transparan:** Seluruh proses dari konversi karakter ke biner, modulasi piksel, visualisasi 8 bitplane, hingga uji ketahanan (*stress testing*) dapat diamati secara visual melalui antarmuka web modern bernuansa *cybersecurity dark-mode*.

---

## ✨ Fitur Utama

### 1. Dual-Mode Steganography (Fragile vs. Robust)
* **Mode LSB (Spatial):** Kapasitas maksimal hingga $\approx \frac{W \times H \times 3}{8}$ byte, ideal untuk *payload* besar pada saluran transmisi *lossless*.
* **Mode Robust (DCT + ECC):** Menyisipkan bit ke dalam frekuensi menengah blok DCT $8 \times 8$ dan dilindungi kode paritas **Reed-Solomon**, menjamin pesan dapat diekstrak kembali meskipun gambar mengalami penurunan kualitas.

### 2. Lapisan Kriptografi (Stego-Key Berbasis AES)
* Input password opsional.
* Jika diisi, teks rahasia dienkripsi terlebih dahulu menjadi ciphertext sebelum diubah menjadi bitstream biner.
* Mengintegrasikan verifikasi integritas data (*anti-tamper*) sehingga kegagalan dekripsi atau manipulasi data dapat dideteksi secara presisi.

### 3. Step-by-Step Bit Animator (Visualizer Proses)
* Panel kontrol interaktif berbahasa Indonesia: **Play / Jeda / Tahap Sebelumnya / Tahap Berikutnya** serta klik langsung tab tahap 1–4.
* Memvisualisasikan 4 tahapan riil lengkap dengan penjelasan edukatif:
  1. **Pesan → Bit:** Plaintext $\to$ (opsional AES-256-GCM + DEFLATE) $\to$ Deretan bit biner (`0` dan `1`), lengkap dengan pemecahan byte per karakter.
  2. **Sampel Media:** Inspeksi koordinat/indeks piksel PRNG-LSB (nilai desimal & biner 8-bit dengan sorotan bit LSB) atau pratinjau koefisien frekuensi menengah blok **DCT 8×8**.
  3. **Modulasi Bit:** Perbandingan bit sebelum vs sesudah (`MATCHED` vs `FLIPPED ±1`) pada LSB, atau langkah kuantisasi **QIM** + proteksi paritas **Reed-Solomon** pada mode Robust.
  4. **Stego Canvas:** Penyusunan stego-image akhir berformat *lossless* PNG beserta ringkasan persentase piksel yang dimodifikasi.

### 3a. Validasi Kapasitas, Resize 1-Klik & Peringatan Proaktif
* **Validasi Pra-Unggah (Client & Server):** Menolak otomatis file yang melebihi **32 MB**, dimensi gambar di atas **8 MP (8.000.000 piksel)**, format non-gambar, atau pesan di atas **256 KB** sebelum membebani memori.
* **Perkecil Otomatis ke ≤ 8 MP (Lokal di Browser):** Jika pengguna mengunggah foto kamera beresolusi tinggi (`> 8 MP`) di tab **Sisipkan**, **Bitplane**, atau **Arena Adu Langsung**, muncul tombol 1-klik yang mengecilkan foto secara proporsional di `<canvas>` lokal browser (hingga `≤ 7,5 MP`) tanpa mengirim file mentah ke server atau internet.
* **Peringatan Khusus Mode Robust DCT+ECC:** Menampilkan perbandingan langsung kapasitas **PRNG-LSB vs Robust DCT+ECC** untuk gambar yang diunggah, memperingatkan jika payload melebihi kuota Robust (termasuk tambahan *envelope* `+49B AES-256-GCM`), menolak gambar berwarna polos/seragam (*uniform color*), memberi notifikasi jika mengunggah file *lossy* (`.jpg`/`.webp`) pada tab Decode, serta catatan edukatif risiko *clipping* tepi putih/hitam mentok (`255`/`0`).

### 4. Bitplane Viewer (8 Lapisan Citra Biner)
* Memecah citra menjadi 8 bidang biner dari **Bitplane 0 (LSB)** hingga **Bitplane 7 (MSB)**.
* Membuktikan secara visual bahwa Bitplane 0 memiliki karakteristik menyerupai derau acak (*random noise*), alasan mendasar mengapa LSB cocok untuk menyembunyikan data.

### 5. Robustness Lab (Arena Pengujian Serangan)
* Pengguna dapat memilih stego-image dan mengaplikasikan berbagai manipulasi visual:
  * **Kompresi JPEG** (Quality Factor $10 \le Q \le 95$).
  * **Additive Noise** (Gaussian Noise & Salt-and-Pepper).
  * **Filtering / Blur** (Gaussian Blur & Median Filter).
  * **Radiometrik** (Penyesuaian Brightness dan Contrast).
  * **Geometrik** (Cropping dan Rotasi).
* **Head-to-Head Comparison:** Menampilkan secara otomatis apakah Mode LSB dan Mode Robust berhasil diekstrak setelah diserang, lengkap dengan log pemulihan byte dari Reed-Solomon.
* **Auto Stress-Test (Uji Otomatis):** Menjalankan rangkaian serangan secara berurutan dengan **3 paket preset**: **Cepat (6 tes inti)**, **Uji Titik Patah (15 poin bertingkat)**, atau **Lengkap (12 tes lintas Kompresi, Pencahayaan, Filtering, Derau, dan Geometris)** — lengkap dengan validasi baseline pra-serangan, *progress bar*, tombol **Hentikan**, **Survivability Scorecard** (persentase & predikat ketahanan), tabel matriks (`Rusak Bit %`, `Rusak Visual %`, `ECC`, `PSNR`), serta panel penjelasan teknis otomatis.

### 6. Metrik Kualitas Citra Otomatis
* Menghitung nilai **MSE** (*Mean Squared Error*), **PSNR** (*Peak Signal-to-Noise Ratio* dalam satuan dB), dan **SSIM** (*Structural Similarity Index Measure*) secara otomatis antara cover-image dan stego-image.
* Dilengkapi *interactive image comparison slider* untuk membandingkan perbedaan visual secara langsung.

### 7. Privasi Tanpa Simpan (Zero Storage) & Tanpa CDN
* Gambar, pesan rahasia, dan password diproses sementara di memori RAM tanpa disimpan permanen ke database maupun disk.
* Seluruh aset antarmuka (Tailwind & Lucide) dimuat mandiri (*self-hosted*, tanpa CDN pihak ketiga), dilengkapi *Content-Security-Policy* ketat dan validasi batas 32 MB / 8 MP.

---

## 🏗️ Arsitektur Sistem & Alur Kerja

```
[ USER INTERFACE (Web Browser) ]
               │
      HTTP POST / JSON / Base64
               ▼
[ FLASK APPLICATION SERVER (app.py) ]
  ├── Routing & Input Sanitization
  ├── Capacity Calculator
  └── Orchestrator
               │
               ▼
[ STEGANOGRAPHY CORE ENGINE (stego_engine.py) ]
  ├── 1. Cryptography Layer   : PBKDF2 + AES (Encryption / Decryption)
  ├── 2. Error Correction     : Reed-Solomon (Codec & Parity Check)
  ├── 3. Spatial Domain       : LSB Embedding / Extraction
  ├── 4. Transform Domain     : 8x8 DCT Block Zigzag Mid-Frequency Quantization
  ├── 5. Attack Simulator     : JPEG re-encode, Noise, Blur, Cropping
  ├── 6. Metrics Evaluator    : MSE, PSNR, SSIM, BER
  └── 7. Bitplane Decomposer  : Slicing Bitplane 0 - 7
```

### Alur Siklus Lengkap (Encode & Decode)

#### Proses Penyisipan (Encoding):
$$\text{Plaintext} \xrightarrow{\text{AES Key}} \text{Ciphertext} \xrightarrow{\text{Header \& RS ECC}} \text{Bitstream} \xrightarrow{\text{LSB / DCT}} \text{Stego Image (PNG)}$$

#### Proses Pengambilan Kembali (Decoding):
$$\text{Stego Image} \xrightarrow{\text{LSB / DCT Extract}} \text{Raw Bitstream} \xrightarrow{\text{RS Correction}} \text{Ciphertext} \xrightarrow{\text{AES Decrypt}} \text{Plaintext Asli}$$

---

## 🧰 Tech Stack & Dependensi

| Kategori | Teknologi / Pustaka | Versi | Peran |
|---|---|---|---|
| **Platform** | Python | 3.10+ | Bahasa pemrograman utama backend |
| **Web Server** | Flask | $\ge 3.0.0$ | HTTP REST API & penyaji antarmuka web |
| **Pengolahan Matriks** | NumPy | $\ge 1.26.0$ | Manipulasi array n-dimensi piksel citra |
| **Transformasi Sinyal**| SciPy | $\ge 1.11.0$ | Komputasi Discrete Cosine Transform (DCT) |
| **Computer Vision** | OpenCV (`opencv-python`) | $\ge 4.9.0$ | Pemrosesan citra dan simulasi serangan |
| **Citra Digital** | Pillow (PIL) | $\ge 10.0.0$ | Manipulasi format I/O citra lossless |
| **Evaluasi Kualitas** | scikit-image | $\ge 0.22.0$ | Komputasi Structural Similarity Index (SSIM) |
| **Error Correction** | reedsolo | $\ge 1.7.0$ | Reed-Solomon Codec untuk toleransi kerusakan |
| **Kriptografi** | pycryptodome | $\ge 3.20.0$ | Implementasi standar enkripsi AES |
| **Frontend** | HTML5, Tailwind CSS, Vanilla JS | ES6+ | Antarmuka pengguna interaktif responsif |

---

## 📁 Struktur Folder

```text
stego-cyber/
├── .gitignore                                 # Filter file temporary & cache Python
├── AGENTS.md                                  # Panduan arsitektur & batas kompatibilitas
├── Dokumentasi_Presentasi_StegoLab_Lengkap.docx # Dokumen presentasi tim, fungsi file & analogi
├── README.md                                  # Dokumentasi komprehensif proyek
├── project_brief_steganografi_web_app.md      # Dokumen spesifikasi teknis awal (v3.0)
├── requirements.txt                           # Daftar dependensi pustaka Python
├── app.py                                     # Server Flask, strict CSP headers, anti-CSRF & API
├── security.py                                # Kriptografi AES-256-GCM v2 (AAD, 600k PBKDF2, zlib)
├── stego_engine.py                            # PRNG-LSB, DCT-QIM + RS-ECC, DC shift & attack engine
├── test_phase1.py                             # 18 unit tests inti (crypto, LSB, DCT, attacks)
├── test_qa_suite.py                           # 27 QA & boundary tests (API, MIME, 13 attacks, edge)
├── test_security_and_ux.py                    # 19 security, CSP, crypto v2 & Node DOM/XSS tests
├── templates/
│   └── index.html                             # Web UI 5-Tab 100% CSP-clean & ramah pemula
└── static/
    └── js/
        ├── vendor/                            # Tailwind & Lucide mandiri (tanpa CDN)
        ├── tailwind-config.js                 # Konfigurasi tema eksternal (CSP script-src 'self')
        └── app.js                             # Controller frontend, resize ≤8 MP, stress-test & visualizer
```

---

## 🚀 Panduan Instalasi & Penggunaan

### 1. Prasyarat Sistem
* Terinstal **Python 3.10, 3.11, 3.12, atau 3.13**.
* Peramban web modern (*Google Chrome, Mozilla Firefox, Microsoft Edge, atau Brave*).
* Git terpasang di sistem.

### 2. Kloning Repositori
```bash
git clone https://github.com/Luthfi1006/stego-cyber.git
cd stego-cyber
```

### 3. Buat dan Aktifkan Virtual Environment
* **Windows (PowerShell):**
  ```powershell
  python -m venv .venv
  .\.venv\Scripts\Activate.ps1
  ```
* **Linux / macOS:**
  ```bash
  python3 -m venv .venv
  source .venv/bin/activate
  ```

### 4. Pasang Dependensi
```bash
pip install --upgrade pip
pip install -r requirements.txt
```

### 5. Jalankan Aplikasi
```bash
python app.py
```

Setelah server aktif, buka peramban dan akses:
```
http://127.0.0.1:5000
```

### 6. Jalankan Seluruh Suite Pengujian
```bash
python test_phase1.py
python test_qa_suite.py
python test_security_and_ux.py
```
Jika seluruh pengujian lolos, ketiga suite (**64 test cases** = 18 unit test + 27 QA/boundary test + 19 security & JS DOM/XSS test) akan melaporkan status `OK`.

---

## 📖 Panduan Penggunaan Fitur (Untuk Anggota Tim)

Setelah server berjalan di `http://127.0.0.1:5000`, antarmuka web akan menampilkan **Dashboard** beranda beserta **4 tab laboratorium utama** yang dapat diklik:

### Beranda: Dashboard Edukatif & Navigasi Cepat
- Menjelaskan **apa itu steganografi**, perbedaannya dengan kriptografi (*proteksi ganda*), alur kerja 4 tahap, cara kerja algoritma web (**PRNG-LSB**, **Robust DCT+QIM+RS**, dan keamanan **AES-256-GCM**), panduan memilih mode, serta tombol pintas menuju masing-masing modul.

### Tab 1: Sisipkan (Encode)
1. **Unggah Cover Image** (*drag-and-drop* atau klik area unggah). Format: PNG, JPG, BMP, WebP (maksimal 32 MB / 8 MP — tersedia tombol 1-klik **Perkecil Otomatis ke ≤ 8 MP (Di Browser)** jika resolusi foto terlalu besar).
2. **Pilih Domain Penyisipan:**
   - **PRNG-LSB** — kapasitas sangat besar, namun rapuh terhadap kompresi/editing.
   - **Robust DCT+ECC** — kapasitas jauh lebih kecil (~1/80 dari LSB karena memakai blok DCT $8\times 8$, pengulangan header $7\times$, dan paritas Reed-Solomon), namun tahan serangan JPEG/blur/noise.
   - Panel kapasitas akan langsung membandingkan kuota **LSB vs Robust** dan menampilkan kotak peringatan jika gambar polos atau payload terlalu besar untuk mode Robust.
3. **Ketik pesan rahasia** dan **isi Stego-Key / Password** (opsional; mengaktifkan enkripsi AES-256-GCM + pengacakan posisi LSB).
4. Klik **Sisipkan Pesan & Buat Stego-PNG**.
5. Setelah selesai, amati metrik kualitas (MSE, PSNR, SSIM), slider perbandingan Cover vs Stego, **Peta Selisih 25×**, **Step-by-Step Bit Animator**, serta tombol **Uji Langsung Hasil Stego** ke tab lain dalam 1 klik.

### Tab 2: Ekstrak (Decode)
1. **Unggah gambar Stego-PNG** (hindari file hasil kompresi ulang JPEG/WhatsApp).
2. **Pilih mode** (atau biarkan sistem melakukan *Auto-Detect* antara LSB dan Robust) dan **masukkan Stego-Key** yang sama persis jika pesan terenkripsi.
3. Klik **Ekstrak Pesan Rahasia** untuk menampilkan plaintext, status autentikasi AES-GCM, dan statistik koreksi Reed-Solomon.

> **Penting:** Jika mode yang dipilih keliru, sistem otomatis mencoba mode lainnya (*auto-fallback*) dan menandai hasilnya lewat flag `auto_switched`. Namun **password harus tetap sama persis** dengan saat Encode: untuk payload terenkripsi, AES-256-GCM menolak dekripsi bila kuncinya salah; untuk payload *keyed-scatter*, kunci yang salah membaca bit pada posisi yang salah.

### Tab 3: Bitplane Viewer
1. **Upload gambar** (cover atau stego).
2. Otomatis menampilkan **8 lapisan bitplane** (Bitplane 0 s/d 7).
3. Bitplane 0 (LSB) terlihat seperti noise acak — inilah tempat data tersembunyi disembunyikan.
4. Bitplane 7 (MSB) terlihat seperti kontur gambar asli — menunjukkan informasi visual utama.

### Tab 4: Robustness Lab (Simulasi Serangan)
Tab ini menyediakan **3 mode pengujian**:
1. **Uji 1 Gambar Stego (Single Target):** Pilih 1 jenis serangan dari 13 opsi, atur slider intensitas, lalu amati gambar pasca-serangan, metrik kerusakan (`MSE`, `PSNR`, `SSIM`, `Pre-ECC BER`, `Post-ECC BER`), dan status pemulihan pesan.
2. **Auto Stress-Test (Uji Otomatis):** Pilih paket **Cepat (6 Serangan Inti)**, **Uji Titik Patah (15 Poin Bertingkat)**, atau **Lengkap (12 Serangan Lintas Kategori)**. Sistem memverifikasi baseline Stego-PNG terlebih dahulu, menguji serangan satu per satu secara *real-time*, lalu menampilkan **Rapor Ketahanan Pesan** (*scorecard* skor `X/N`, predikat ketahanan, rata-rata PSNR, **Rusak Bit %** vs **Rusak Visual %**), tabel matriks setiap serangan, dan penjelasan otomatis mengapa kategori tertentu lolos atau gagal (termasuk kontribusi Reed-Solomon dan efek *clipping* tepi `0`/`255`).
3. **Arena Adu Langsung (LSB vs Robust):** Unggah 1 *Cover Image* dan pesan uji untuk menyisipkan ke kedua mode sekaligus dengan *seed* serangan identik dan membandingkan hasilnya secara berdampingan.
   - **Statistik ECC** (jika mode Robust) — jumlah byte yang terdeteksi dan dipulihkan oleh Reed-Solomon.

---

## 📡 Spesifikasi Kontrak API

Aplikasi menyediakan RESTful API berbasis JSON dan Multipart Form:

| Endpoint | Method | Parameter Input | Output Utama |
|---|---|---|---|
| `/` | `GET` | — | Halaman Web UI (`index.html`) |
| `/api/capacity` | `POST` | `image` (File), `mode` (`lsb`/`robust`) | Resolusi citra, `capacity_bytes`, `lsb_capacity_bytes`, `robust_capacity_bytes`, `is_uniform_color`, dan `crypto_overhead_bytes` (49 B) |
| `/api/encode` | `POST` | `image` (File), `message` (Str), `key` (Str, opsional), `mode` (`lsb`/`robust`) | `stego_image_base64`, `heatmap_image_base64`, metrik, dan `animation_trace` |
| `/api/decode` | `POST` | `image` (File), `key` (Str, opsional), `mode` (`lsb`/`robust`) | `extracted_message`, `mode_used`, `auto_switched`, status ECC & auth |
| `/api/bitplanes` | `POST` | `image` (File), `channel` (`luma`/`r`/`g`/`b`) | Array 8 gambar base64 (*bitplane* 0 sampai 7) pada kanal terpilih |
| `/api/attack` | `POST` | `image` (File), `attack_type`, `intensity`, `mode`, `key` | `attacked_image_base64`, metrik, `channel_ber`, `ber`, `bit_damage_pct`, `image_damage_pct`, `pre_attack_valid`, `pre_attack_status` |
| `/api/attack/benchmark` | `POST` | `image` (File cover), `message`, `attack_type`, `intensity`, `key` | Komparasi head-to-head tersinkron antara **PRNG-LSB** vs **Robust DCT+QIM+RS** |

---

## 📊 Metrik Ilmiah & Evaluasi Kualitas

Aplikasi ini mengintegrasikan tiga standar metrik matematis utama untuk mengukur imperseptibilitas (*imperceptibility*) stego-image terhadap cover-image:

### 1. Mean Squared Error (MSE)
Mengukur rata-rata kuadrat selisih antara nilai piksel cover-image $I$ dan stego-image $K$ berukuran $M \times N$:
$$\text{MSE} = \frac{1}{M \cdot N \cdot C} \sum_{i=1}^{M} \sum_{j=1}^{N} \sum_{c=1}^{C} [I(i, j, c) - K(i, j, c)]^2$$

### 2. Peak Signal-to-Noise Ratio (PSNR)
Dinyatakan dalam satuan desibel (dB). Semakin tinggi nilai PSNR, semakin tidak terlihat perubahan steganografi oleh mata manusia:
$$\text{PSNR} = 10 \cdot \log_{10} \left( \frac{\text{MAX}_I^2}{\text{MSE}} \right) = 20 \cdot \log_{10} \left( \frac{255}{\sqrt{\text{MSE}}} \right)$$
* *Kriteria Kualitas:* Nilai PSNR $> 40\text{ dB}$ menunjukkan bahwa citra stego secara visual identik dengan citra asli (*imperceptible*).

### 3. Structural Similarity Index Measure (SSIM)
Mengukur kemiripan perseptual struktural manusia dengan rentang nilai $-1$ hingga $1$:
$$\text{SSIM}(x, y) = \frac{(2\mu_x\mu_y + c_1)(2\sigma_{xy} + c_2)}{(\mu_x^2 + \mu_y^2 + c_1)(\sigma_x^2 + \sigma_y^2 + c_2)}$$
* Nilai mendekati $1.0$ (misal $> 0.99$) mengindikasikan struktur visual terjaga sangat tinggi.

---

## 🧪 Robustness Lab (Simulasi Serangan Citra)

Robustness Lab memfasilitasi pengujian empiris ketahanan metode steganografi terhadap berbagai manipulasi saluran:

```
[ Stego Image ] ──▶ [ Modul Serangan (Noise / JPEG / Blur / Crop) ] ──▶ [ Attacked Image ]
                                                                               │
                                         ┌─────────────────────────────────────┴─────────────────────────────────────┐
                                         ▼                                                                           ▼
                              [ Ekstraksi Mode LSB ]                                                     [ Ekstraksi Mode Robust ]
                                         │                                                                           │
                                         ▼                                                                           ▼
                             ❌ Pesan Rusak / Gagal                                                      ✅ Pesan Utuh (ECC Corrected)
```

### Tabel Komparasi Hasil Tipikal

| Skenario Pengujian | Mode LSB (Spatial) | Mode Robust (DCT + ECC) |
|---|:---:|:---:|
| **Tanpa Serangan** | ✅ Berhasil ($100\%$) | ✅ Berhasil ($100\%$) |
| **Kompresi JPEG ($Q=75$)** | ❌ Gagal / Karakter Acak | ✅ **Berhasil (Pulih Sempurna)** |
| **Gaussian Blur ($3\times3$)** | ❌ Gagal Total | ✅ **Berhasil (Pulih Sempurna)** |
| **Salt & Pepper ($p=0.01$)** | ❌ Gagal / Korupsi Bit | ✅ **Berhasil (Dibersihkan ECC)** |
| **Kapasitas Penyisipan** | **Tinggi** ($\approx 100\%\text{ bit budget}$) | **Moderat** (Tergantung blok $8\times8$) |

---

## 🔒 Prinsip Keamanan

1. **Principle of Least Privilege & Zero Storage:** Mode debug Flask nonaktif secara default, aset frontend dimuat mandiri (tanpa CDN eksternal), dan tidak ada penyimpanan gambar/pesan permanen di disk maupun database.
2. **Kriptografi Authenticated v2 (AES-256-GCM + 600k PBKDF2 + AAD):** Kunci diturunkan dengan PBKDF2-HMAC-SHA256 600.000 iterasi (standar OWASP), terikat ke domain mode via AAD (`stegolab:{mode}:v2`), kompresi Deflate adaptif dengan guard anti-*zip-bomb* (16 MB), dan kompatibel mundur dengan payload v1.
3. **Strict Web Hardening & Zero XSS:** Header `Content-Security-Policy` (`script-src 'self'`), `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store` pada `/api/*`, serta sanitasi penuh DOM tanpa inline `<script>` maupun `on*=` handler.
4. **Anti-DoS & Magic-Bytes Validation:** Validasi signature & batas 8 MP sebelum dekode piksel penuh, pembatasan ukuran request 32 MB, serta *clamping* seluruh parameter serangan citra.

---

## 👥 Tim Pengembang & Pembagian Tugas

Proyek ini dikembangkan secara kolaboratif oleh **3 anggota tim** untuk mata kuliah **Keamanan Siber (*Cyber Security*)**:

| Anggota Tim | Peran Utama | Fokus Tanggung Jawab & Modul |
|---|---|---|
| **[Luthfi Abdullah](https://github.com/Luthfi1006)** | *Lead Architect & Core Engine* | Algoritma dual-domain (`PRNG-LSB` & `Robust DCT+QIM+Reed-Solomon`), *DC headroom shift*, metrik (`MSE/PSNR/SSIM/BER`), serta integrasi backend API (`stego_engine.py`, `app.py`). |
| **Zaky** | *Cybersecurity, Attacks & QA* | Kriptografi terautentikasi `AES-256-GCM + PBKDF2 600k` (`security.py`), web hardening (`Strict CSP`, anti-CSRF, validasi batas/magic-byte), 13 simulator serangan, serta 64 skenario uji otomatis (`test_*.py`). |
| **Frendi** | *Frontend UI/UX & Visualizer* | Antarmuka 5-Tab CSP-clean (`templates/index.html`, Tailwind & Lucide tanpa CDN), logika DOM interaktif (`static/js/app.js`), *Bit Animator*, tombol 1-klik resize `≤ 8 MP`, *Auto Stress-Test UI*, dan dokumentasi (`README.md`). |

* **Lisensi:** Proyek ini didistribusikan di bawah lisensi [MIT License](LICENSE) — bebas digunakan untuk keperluan akademis, pembelajaran, dan pengembangan lebih lanjut.

---
*Dikembangkan dengan dedikasi untuk edukasi dan riset keamanan siber.* 🛡️
