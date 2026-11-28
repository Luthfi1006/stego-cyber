# 🛡️ Stego-Cyber: Interactive Image Steganography & Robustness Lab

[![Python](https://img.shields.io/badge/Python-3.10%20%7C%203.11%20%7C%203.12%20%7C%203.13-blue?logo=python&logoColor=white)](https://www.python.org/)
[![Flask](https://img.shields.io/badge/Backend-Flask-black?logo=flask&logoColor=white)](https://flask.palletsprojects.com/)
[![OpenCV](https://img.shields.io/badge/Image%20Processing-OpenCV-green?logo=opencv&logoColor=white)](https://opencv.org/)
[![Cryptography](https://img.shields.io/badge/Security-AES--256--GCM%20%7C%20PBKDF2-red?logo=gnupg&logoColor=white)](https://pycryptodome.readthedocs.io/)
[![ECC](https://img.shields.io/badge/Error%20Correction-Reed--Solomon-orange)](https://github.com/tomerfiliba/reedsolo)
[![License](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

> **Aplikasi Web Lokal Interaktif untuk Eksplorasi, Simulasi, dan Pengujian Ketahanan Steganografi Citra Digital (Spatial vs. Transform Domain).**  
> Didesain khusus untuk tugas mata kuliah **Keamanan Siber**, riset komparatif, dan demonstrasi offline interaktif di `localhost`.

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
* Panel kontrol interaktif: **Play / Pause / Step Forward / Speed Control**.
* Memvisualisasikan 4 tahapan riil:
  1. Plaintext $\to$ AES Ciphertext $\to$ Deretan bit biner (`0` dan `1`).
  2. Inspeksi nilai piksel asli cover-image (nilai desimal RGB dan representasi biner 8-bit).
  3. Modulasi bit pesan ke piksel target beserta visual swatch warna (*before vs after*).
  4. Penyusunan stego-image akhir berformat lossless PNG.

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

### 6. Metrik Kualitas Citra Otomatis
* Menghitung nilai **MSE** (*Mean Squared Error*), **PSNR** (*Peak Signal-to-Noise Ratio* dalam satuan dB), dan **SSIM** (*Structural Similarity Index Measure*) secara otomatis antara cover-image dan stego-image.
* Dilengkapi *interactive image comparison slider* untuk membandingkan perbedaan visual secara langsung.

### 7. 100% Offline-Ready & Bebas Cloud
* Seluruh operasi pemrosesan citra, enkripsi, dan ekstraksi dijalankan secara lokal di CPU mesin pengguna.
* Data rahasia dan gambar tidak pernah meninggalkan *localhost*, menjamin kerahasiaan (*data privacy*) penuh.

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
| **Web Server** | Flask | $\ge 3.0.0$ | HTTP REST API & Web routing lokal |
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
├── .gitignore                          # Filter file temporary & cache Python
├── README.md                           # Dokumentasi komprehensif proyek
├── project_brief_steganografi_web_app.md# Dokumen spesifikasi teknis (v2.0)
├── requirements.txt                    # Daftar dependensi pustaka Python
├── app.py                              # Server Flask & routing API
├── stego_engine.py                     # Inti algoritma steganografi & kriptografi
├── templates/
│   └── index.html                      # Tampilan utama web UI (Single-Page App)
└── static/
    └── js/
        └── app.js                      # Controller frontend & visualizer engine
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

---

## 📡 Spesifikasi Kontrak API

Aplikasi menyediakan RESTful API berbasis JSON dan Multipart Form:

| Endpoint | Method | Parameter Input | Output Utama |
|---|---|---|---|
| `/` | `GET` | — | Halaman Web UI (`index.html`) |
| `/api/capacity` | `POST` | `image` (File) | Resolusi citra, kapasitas byte & karakter untuk LSB dan Robust |
| `/api/encode` | `POST` | `image` (File), `message` (Str), `key` (Str, opsional), `mode` (`lsb`/`robust`) | `stego_image_base64`, metrik (`mse`, `psnr`, `ssim`), data `animation_trace` |
| `/api/decode` | `POST` | `image` (File), `key` (Str, opsional), `mode` (`lsb`/`robust`) | `extracted_message`, status verifikasi, log status ECC |
| `/api/bitplanes` | `POST` | `image` (File) | Array 8 gambar base64 (*bitplane* 0 sampai 7) |
| `/api/attack` | `POST` | `image` (File), `attack_type`, `intensity`, `mode`, `key` | `attacked_image_base64`, metrik kerusakan, dan `recovered_message` |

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

1. **Principle of Least Privilege & Local-Only:** Aplikasi berjalan pada antarmuka *loopback* (`127.0.0.1`), tidak membuka port keluar secara publik, meminimalisir *attack surface*.
2. **Kriptografi Standar Terbuka:** Tidak mengandalkan metode pengacakan buatan sendiri; menggunakan standar industri NIST (AES) dan KDF standar PKCS#5.
3. **Lossless File Export:** Citra stego selalu diekspor dalam format PNG (*Portable Network Graphics*) untuk mencegah artefak kompresi merusak bit informasi.

---

## 👥 Pengembang & Lisensi

* **Pengembang:** [Luthfi Abdullah](https://github.com/Luthfi1006)
* **Mata Kuliah:** Keamanan Siber (*Cyber Security*)
* **Lisensi:** Proyek ini didistribusikan di bawah lisensi [MIT License](LICENSE) — bebas digunakan untuk keperluan akademis, pembelajaran, dan pengembangan lebih lanjut.

---
*Dikembangkan dengan dedikasi untuk edukasi dan riset keamanan siber.* 🛡️
