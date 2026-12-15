# Project Brief: Interactive Image Steganography & Robustness Lab (Local Web App)

**Versi:** 3.0  
**Tanggal:** 2026-11-28  
**Scope:** **Image-Only** (Gambar Digital) — Fokus Kedalaman, Bukan Lebar Media  
**Target:** Tugas Mata Kuliah Keamanan Siber — Demo Offline di `localhost`

---

## 1. Konteks & Tujuan Proyek

Bangun aplikasi web **lokal (localhost)** bertema **Steganografi Citra Digital** yang:
- Mendemonstrasikan **siklus penuh (Encode → Decode)** dengan pembuktian *round-trip* otomatis.
- Mengimplementasikan **dua domain** kontras: **LSB Spatial (fragile)** vs **DCT Transform + ECC (robust)**.
- Menerapkan **kriptografi modern militer**: **AES-256-GCM + PBKDF2** (authenticated encryption + key stretching).
- Menyediakan **Robustness Lab** interaktif dengan metrik kuantitatif (PSNR, SSIM, BER, ECC Recovery Rate).
- Menampilkan **visualisasi proses bit-level** (step-by-step animator, bitplane viewer, residual heatmap).
- **100% Offline-Ready** — tanpa CDN, tanpa internet saat presentasi/demo.

---

## 2. Tech Stack & Arsitektur

| Lapisan | Teknologi | Alasan Pemilihan |
|---------|-----------|------------------|
| **Backend API** | **Flask** (Python 3.10+) | Ringan, matang, mudah deploy lokal, CPU-bound image processing. |
| **Validasi Input** | Flask/Werkzeug multipart + verifikasi signature `Pillow` | Whitelist MIME, magic number header, guard 8 MP, max 32 MB. |
| **Kriptografi** | `pycryptodome` → **AES-256-GCM** + **PBKDF2-HMAC-SHA256** (600k iterasi, salt 16 B; legacy v1 = 100k) | GCM = confidentiality + integrity (anti-tamper). PBKDF2 = tahan brute-force GPU. |
| **Error Correction** | `reedsolo` (Reed-Solomon, GF(2⁸)) | Koreksi burst-error hingga ~25% payload; RS(50). |
| **Transform Domain** | `scipy.fft.dctn/idctn` (DCT 8×8) + zigzag mid-frequency | Standar JPEG, koefisien [3:18], Delta=50.0. |
| **Spatial Domain** | `numpy` + `opencv-python` / `Pillow` | LSB-RGB cepat, kapasitas besar, baseline pembanding. |
| **Metrik Kualitas** | `scikit-image` (SSIM), manual MSE, PSNR, BER | Standar industri objektif. |
| **Frontend** | **HTML5 + Tailwind CSS (offline) + Vanilla JS ES6** | Zero build step, offline, ringan, tanpa Node.js runtime. |

> **Format Output Wajib:** **PNG Lossless** saja — menjamin bit pesan tidak rusak oleh kompresi internal.

---

## 3. Alur Proses End-to-End (Encode & Decode)

```text
[Encode] Plaintext + Password → PBKDF2 (600k) → AES-256-GCM → Bitstream
         ├─▶ LSB Mode: Sisipkan 1-bit ke tiap kanal RGB
         └─▶ Robust Mode: DCT 8×8 Y-Channel → QIM Delta=50 → Reed-Solomon RS(50) → IDCT
         → Output: Stego PNG Lossless

[Decode] Stego PNG + Password → Extract Bitstream (Auto-Detect / Mode Selected)
         ├─▶ LSB: Baca LSB RGB → Header 64-bit (magic + CRC) → Payload
         └─▶ Robust: DCT → QIM Demod → Header 64-bit (magic + CRC, 7× repetisi interleaved) → Reed-Solomon Decode
         → AES-256-GCM Decrypt & Tag Verify → Plaintext / Error
```

---

## 4. Roadmap Pengerjaan: 3 FASE UTAMA + 1 FASE TEST

### 🔹 FASE 1: Core Steganography Engine & Cryptography
**Fokus:** Fondasi algoritma steganografi, keamanan kriptografi, dan koreksi error.
- **1.1 Kriptografi:** AES-256-GCM + PBKDF2 (600.000 iterasi, salt 16 B, nonce 12 B, auth tag 16 B) di `security.py`.
- **1.2 Domain Spasial (LSB):** Modulasi 1-bit per kanal RGB, kapasitas tinggi, fragile.
- **1.3 Domain Transformasi (DCT+QIM):** DCT 8×8 pada luma Y, QIM quantization step Delta=50.0 pada mid-frequency zigzag [3:18].
- **1.4 Forward Error Correction (FEC):** Reed-Solomon RS(50) mampu memulihkan kerusakan data hingga 25 byte per blok.
- **1.5 Bitplane Slicing:** Dekomposisi 8 lapisan biner bitplane (0–7) base64.
- **1.6 Header Protection & Anti-Freeze:** framing header **magic + CRC-8** (LSB & Robust) + **7× repetisi interleaved** majority-vote pada Robust, serta strict length bounds checking untuk mencegah terminal/browser freeze. Payload Robust dengan Stego-Key disebar via *keyed-scatter* (permutasi turunan kunci).
- **Status: SELESAI (100% COMPLETE)**

### 🔹 FASE 2: Backend REST API, Frontend SPA & Robustness Lab
**Fokus:** Interface web lokal, interaktivitas, dan visualisasi komparasi serangan.
- **2.1 Flask Application Server:** Routing API (`/api/capacity`, `/api/encode`, `/api/decode`, `/api/bitplanes`, `/api/attack`).
- **2.2 Responsive Dark-Mode UI:** Glassmorphism cybersecurity theme di `templates/index.html` dengan Tailwind CSS & Lucide Icons (100% offline).
- **2.3 Client Controller:** `static/js/app.js` menangani drag-drop file, state, auto-fallback decode, dan error feedback.
- **2.4 Step-by-Step Bit Animator:** Visualisasi alur biner interaktif 4-tahap (Text → Bits → AES → Stego).
- **2.5 Bitplane Viewer Grid:** Inspeksi visual 8-layer bitplane untuk analisis stego-analisis visual.
- **2.6 Robustness Lab Arena:** 14 jenis simulasi serangan digital (Blur, Noise, JPEG, Brightness, dll.) dengan metrik real-time (MSE, PSNR, SSIM, BER).
- **2.7 Slider Calibration:** `ATTACK_CONFIGS` memastikan rentang slider UI akurat memetakan ke fungsi backend.
- **Status: SELESAI (100% COMPLETE)**

### 🔹 FASE 3: Final Polish, Security Audit & User Documentation
**Fokus:** Finalisasi sistem, verifikasi keamanan, dan dokumentasi operasional pengguna.
- **3.1 Security Audit:** Verifikasi constant-time comparison, proteksi memory bomb (>8 MP reject), sanitasi payload.
- **3.2 UI/UX Polish:** Ambient background grid, live metrics comparison cards, slider before/after.
- **3.3 Panduan Pengguna (README.md):** Manual instalasi, panduan setiap tab, troubleshooting, dan tata cara stop server.
- **3.4 Kesiapan Presentasi Offline:** Beroperasi mulus tanpa internet pada `http://127.0.0.1:5000`.
- **Status: SELESAI (100% COMPLETE)**

---

### 🧪 FASE TEST: Quality Assurance & Standarisasi Pengujian (MANDATORY)
**Fokus:** Standarisasi pengujian menyeluruh (Unit Test, Integration Test, Robustness Attack Test, Anti-Freeze Audit).
- **T.1 Unit Tests (Crypto & Engine):** `test_phase1.py` (18 test case) mencakup AES-256-GCM roundtrip, wrong password rejection, tampered tag detection, LSB roundtrip, DCT roundtrip, PSNR/SSIM.
- **T.2 QA & Integration Suite:** `test_qa_suite.py` (21 test case) mencakup edge cases, unkeyed decode, robust attack survival, auto-fallback, dan anti-freeze header corruption.
- **T.3 Security & UX Suite:** `test_security_and_ux.py` (19 test case) mencakup hardening CSP/header, proteksi CSRF/cross-origin, crypto v2, serta XSS & DOM state frontend via Node.js.
- **T.4 Hasil Eksekusi:** **58 dari 58 test case LULUS 100%**.
- **Status: SELESAI (100% PASSING)**

---

## 5. Ringkasan Kriteria Penerimaan (Acceptance Criteria)

| ID | Kriteria | Hasil |
|:---|:---|:---:|
| AT-01 | LSB Encode & Decode tanpa enkripsi | ✅ PASS |
| AT-02 | LSB Encode & Decode dengan AES-256-GCM | ✅ PASS |
| AT-03 | DCT+QIM Encode & Decode tanpa enkripsi | ✅ PASS |
| AT-04 | DCT+QIM Encode & Decode dengan AES-256-GCM | ✅ PASS |
| AT-05 | Wrong Password menghasilkan error eksplisit | ✅ PASS |
| AT-06 | Tampered Image menghasilkan peringatan integritas | ✅ PASS |
| AT-07 | Robust lolos uji kompresi JPEG Q≥70 | ✅ PASS |
| AT-08 | Robust lolos uji Gaussian Blur σ≤0.6 | ✅ PASS |
| AT-09 | Robust lolos uji Brightness change ±15 | ✅ PASS |
| AT-10 | LSB gagal pada distorsi (fragile baseline) | ✅ PASS |
| AT-11 | Auto-fallback mode aktif saat pemilihan domain keliru | ✅ PASS |
| AT-12 | Seluruh test suite (58/58) passing 100% | ✅ PASS |

---

## 6. Cara Menjalankan & Menghentikan Server

```bash
# Jalankan Server
python app.py
# Buka di browser: http://127.0.0.1:5000

# Hentikan Server
Tekan Ctrl + C di terminal tempat server berjalan

# Menjalankan Test Suite
python test_phase1.py
python test_qa_suite.py
python test_security_and_ux.py
```
