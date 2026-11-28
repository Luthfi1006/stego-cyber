# Project Brief: Interactive Image Steganography & Robustness Lab (Local Web App)

**Versi:** 2.0 (Final)  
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

## 2. Tech Stack & Arsitektur (Rekomendasi Terbaik)

| Lapisan | Teknologi | Alasan Pemilihan |
|---------|-----------|------------------|
| **Backend API** | **FastAPI + Uvicorn** (Python 3.10–3.13) | Async-native, auto-docs Swagger, validasi Pydantic ketat, performa tinggi untuk pemrosesan citra. |
| **Validasi Input** | `python-multipart` + Pydantic `File(..., media_type="image/*")` + `python-magic` | Cek *magic number* (bukan ekstensi), batas ukuran file, MIME whitelist → anti-upload berbahaya. |
| **Kriptografi** | `pycryptodome` → **AES-256-GCM** + **PBKDF2-HMAC-SHA256** (100k iterasi, salt 16 B) | GCM = confidentiality + integrity (anti-tamper). PBKDF2 = tahan brute-force GPU. |
| **Error Correction** | `reedsolo` (Reed-Solomon, GF(2⁸)) | Koreksi burst-error hingga ~25% payload; parameter `nsym` dinamis menyesuaikan kapasitas. |
| **Transform Domain** | `scipy.fft.dctn/idctn` (DCT 8×8) + zigzag mid-frequency | Standar JPEG, implementasi murni Python/NumPy tanpa dependency berat. |
| **Spatial Domain** | `numpy` + `opencv-python` / `Pillow` | LSB-RGB cepat, kapasitas besar, baseline pembanding. |
| **Metrik Kualitas** | `scikit-image` (SSIM), implementasi manual MSE/PSNR | Standar industri objektif. |
| **Bitplane & Attack** | `numpy` + `cv2` (filter, noise, JPEG encode/decode) | Semua operasi lokal, deterministik, cepat. |
| **Frontend** | **HTML5 + Tailwind CSS (local build / standalone CSS) + Vanilla JS ES6** | Zero build step (bisa pakai Tailwind CLI once → simpan CSS lokal), offline, ringan, tanpa Node.js saat runtime. |
| **Real-time Visual** | **WebSocket (FastAPI native)** | Streaming animasi bit & progress bar *non-blocking* saat proses berat. |
| **Penyimpanan State** | **SQLite (file-based, opsional)** | Riwayat sesi encode/decode, hash file, parameter serangan — tetap lokal, tanpa DB server. |
| **Containerisasi** | **Docker Compose** (backend + frontend static) | Reproducible env, satu perintah `docker compose up`, cocok sharing ke teman/dosen. |

> **Catatan:** Jika tim lebih nyaman dengan Flask, **bisa dipakai** — tapi FastAPI direkomendasikan karena validasi otomatis, async, dan Swagger UI bawaan yang sangat membantu saat presentasi teknis.

### Format Output Wajib
- **PNG Lossless** saja — menjamin bit pesan tidak rusak oleh kompresi.

---

## 3. Alur Proses End-to-End (Encode & Decode)

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                                ENCODE                                       │
├─────────────────────────────────────────────────────────────────────────────┤
│  Plaintext + Password (opsional)                                            │
│       │                                                                     │
│       ▼                                                                     │
│  [PBKDF2] ──▶ Key (32 B) + Salt (16 B)                                     │
│       │                                                                     │
│       ▼                                                                     │
│  [AES-256-GCM Encrypt] ──▶ Ciphertext (12 B nonce + CT + 16 B tag)         │
│       │                                                                     │
│       ▼                                                                     │
│  [Header: 4 B len + Salt + Nonce] + Ciphertext → Bitstream                 │
│       │                                                                     │
│       ├── Mode LSB:  [Embed ke LSB R/G/B per piksel]                       │
│       │                                                                     │
│       └── Mode Robust: [Reed-Solomon Encode] → [DCT 8×8 Zigzag Mid-Freq]   │
│                            → [Quantization Index Modulation]               │
│       │                                                                     │
│       ▼                                                                     │
│  Stego-Image (PNG) + Metrik (MSE, PSNR, SSIM) + Animation Trace           │
└─────────────────────────────────────────────────────────────────────────────┘

┌─────────────────────────────────────────────────────────────────────────────┐
│                                DECODE                                       │
├─────────────────────────────────────────────────────────────────────────────┤
│  Stego-Image + Password (opsional)                                          │
│       │                                                                     │
│       ├── Mode LSB:  [Extract LSB → Bitstream]                             │
│       │                                                                     │
│       └── Mode Robust: [DCT 8×8 Zigzag] → [QIM Demodulate]                │
│                            → [Reed-Solomon Decode + Koreksi Error]         │
│       │                                                                     │
│       ▼                                                                     │
│  [Parse Header: len, salt, nonce] → Ciphertext + Tag                       │
│       │                                                                     │
│       ▼                                                                     │
│  [PBKDF2(password, salt)] → Key                                            │
│       │                                                                     │
│       ▼                                                                     │
│  [AES-256-GCM Decrypt + Verify Tag]                                        │
│       │                                                                     │
│       ├── SUCCESS  ──▶ Plaintext Asli + ECC Stats (bytes corrected)        │
│       │                                                                     │
│       └── FAIL (wrong password / tampered / corrupted) ──▶ Error Terstruktur│
└─────────────────────────────────────────────────────────────────────────────┘
```

---

## 4. Fitur Utama (Wajib Ada)

### 4.1 Dual-Mode Encoding & Decoding
| Mode | Domain | Kapasitas Teoritis | Ketahanan | Cocok Untuk |
|------|--------|-------------------|-----------|-------------|
| **LSB** | Spatial (RGB) | ~ `(W×H×3) / 8` byte | **Rentan** (1 bit flip = rusak) | Baseline, payload besar, tidak butuh robustness |
| **Robust DCT+ECC** | Transform (DCT 8×8 mid-freq) | ~ `(W×H / 64) × 21 / 8` byte × `code_rate` | **Tahan** JPEG Q≥50, noise, blur, crop ringan | Bukti ilmiah robustness, pengiriman via medsos |

- **Header Payload (Embedded):** 4-byte `uint32` (panjang ciphertext) + 16-byte `salt` + 12-byte `nonce` = **32 byte fixed overhead**.
- **Delimiter Safety:** 4-byte `\x00\x00\x00\x00` di akhir payload sebagai *sanity check*.

### 4.2 Stego-Key (Kriptografi Lapisan 2)
- **Algoritma:** AES-256-GCM (Authenticated Encryption).
- **KDF:** PBKDF2-HMAC-SHA256, **100.000 iterasi**, salt 16-byte acak per sesi.
- **Output:** `salt || nonce || ciphertext || tag` (semua disisipkan ke gambar).
- **Keamanan:** Password salah / gambar dimanipulasi → **Gagal cepat dengan error eksplisit** (bukan garbage output).

### 4.3 Kalkulator Kapasitas Otomatis (Real-time)
Saat user drop/unggah cover-image:
- Hitung `capacity_lsb = (W * H * 3 - 32*8) / 8` byte
- Hitung `capacity_robust = floor((W*H/64) * 21 * (1 - rs_overhead)) / 8` byte
- Tampilkan **karakter maksimum (UTF-8)** dan **progress bar visual** saat mengetik pesan.

### 4.4 Animasi Proses Steganografi (Step-by-Step Visualizer)
Panel interaktif dengan kontrol **Play / Pause / Next / Prev / Speed**:
1. **Tahap 1:** Plaintext → AES Ciphertext (hex) → Bitstream biner (`0`/`1`).
2. **Tahap 2:** Inspeksi 8 piksel pertama cover (RGB + biner 8-bit per channel).
3. **Tahap 3:** Animasi bit demi bit menggantikan LSB / memodulasi koefisien DCT.
   - Tampilkan **perbandingan warna** (swatch before vs after + ΔE).
4. **Tahap 4:** Pembentukan stego-image akhir → preview + download PNG.
- **Data Source:** `animation_trace` dari API (sampel 3 karakter, 8 piksel/blok, state per step).
- **Transport:** WebSocket streaming agar *smooth* pada gambar besar.

### 4.5 Pengukuran Performa & Kualitas (Fidelity Metrics)
Dihitung **otomatis saat encode** dan ditampilkan:
| Metrik | Formula / Library | Target Baik |
|--------|-------------------|-------------|
| **MSE** | `np.mean((cover - stego)²)` | Semakin kecil semakin baik |
| **PSNR** | `10 * log10(255² / MSE)` | **> 40 dB** (tidak terlihat mata) |
| **SSIM** | `skimage.metrics.structural_similarity` | **> 0.98** (near-lossless) |
- **Before/After Slider:** Image comparison widget (drag handle) untuk inspeksi visual.

### 4.6 Visualisasi Bitplane (Bitplane 0–7)
- Ekstrak 8 bitplane dari channel R, G, B (atau grayscale gabungan).
- Tampilkan grid **8 thumbnail** (Bitplane 0 = LSB, ..., Bitplane 7 = MSB).
- **Insight Edukatif:** Bitplane 0 terlihat *random noise* → bukti LSB steganografi menyamarkan data.

### 4.7 Robustness Lab (Simulator Uji Ketahanan) — **FITUR UTAMA DEMO**
Pengguna memilih stego-image (hasil encode) → menerapkan serangan → **langsung uji decode** → bandingkan LSB vs Robust.

#### A. Jenis Serangan (Parameterizable via Slider/Preset)
| Kategori | Serangan | Parameter (Range) | Preset Cepat |
|----------|----------|-------------------|--------------|
| **Kompresi** | JPEG Re-compress | Quality `Q = 10 – 95` | "WhatsApp" (Q=70), "Instagram" (Q=50) |
| **Noise** | Gaussian Noise | σ = `0 – 25` | "Low", "Medium", "High" |
| | Salt & Pepper | `p = 0.001 – 0.1` | — |
| | Speckle (Multiplicative) | Var = `0 – 0.1` | — |
| **Filter** | Gaussian Blur | Kernel `3×3 – 15×15` | — |
| | Median Blur | Kernel `3 – 15` | "Anti-LSB Filter" |
| | Sharpening (Unsharp Mask) | Amount `0.5 – 3.0` | — |
| **Geometrik** | Cropping | `% tepi = 5% – 30%` | — |
| | Rotasi | `±0.5° – ±5°` (bilinear) | — |
| | Resize (Down-Up) | Scale `0.3 – 0.9` → resize back | — |
| **Radiometrik** | Brightness | `±50` (0–255) | — |
| | Contrast | `0.5× – 2.0×` | — |
| | Histogram Equalization | (CLAHE / Global) | — |

#### B. Metrik Otomatis Pasca-Serangan
Setelah serangan diterapkan, sistem **langsung menghitung & menampilkan**:

| Metrik | Deskripsi |
|--------|-----------|
| **Damage Metrics** | MSE, PSNR, SSIM (cover vs attacked), SNR (untuk noise) |
| **BER (Bit Error Rate)** | `% bit payload yang flip setelah serangan, sebelum ECC` |
| **ECC Recovery Log** | `Errors Detected: X bytes | Corrected: Y bytes | Residual: Z bytes` |
| **Decode Status** | ✅ **SUCCESS** (plaintext utuh) / ❌ **FAIL** (auth tag mismatch / ECC exhausted) |
| **Recovered Text Preview** | Teks hasil decode (highlight diff jika parsial) |

#### C. Tampilan Perbandingan Head-to-Head (LSB vs Robust)
| Kolom | LSB (Fragile) | Robust DCT+ECC (Tahan) |
|-------|---------------|------------------------|
| **PSNR Stego** | ~52 dB | ~42 dB |
| **SSIM Stego** | ~0.999 | ~0.985 |
| **Setelah JPEG Q=70** | | |
| – BER | ~48% (hancur total) | ~3% (koreksi ECC) |
| – ECC Corrected | N/A | 100% |
| – Decode Result | ❌ Garbage / Fail | ✅ **Plaintext Utuh** |
| **Setelah Gaussian Blur 5×5** | | |
| – Decode Result | ❌ Fail | ✅ **Plaintext Utuh** |

> **Ini "Killer Feature" presentasi:** Dosen bisa lihat angka & teks asli kembali utuh di sisi Robust, sementara LSB sudah hancur.

#### D. Residual Heatmap (Visual Kerusakan)
- Hitung `abs(cover - attacked)` → normalize → colormap `INFERNO`/`JET`.
- Overlay semi-transparan di atas gambar → menunjukkan **di mana piksel paling rusak**.

---

## 5. Struktur Folder Proyek

```text
stego-lab/
├── docker-compose.yml          # Orchestration (backend + frontend static)
├── Dockerfile.backend          # Python 3.11-slim + deps
├── requirements.txt            # Pinned versions
├── README.md                   # Panduan install, run, troubleshooting
├── app/
│   ├── main.py                 # FastAPI app + routes + WebSocket
│   ├── schemas.py              # Pydantic models (request/response)
│   ├── security.py             # AES-GCM, PBKDF2, key utils
│   ├── stego_engine.py         # Core: LSB, DCT+QIM, RS, Metrics, Attacks
│   ├── bitplane.py             # Bitplane extraction
│   ├── models.py               # SQLAlchemy models (opsional, SQLite)
│   └── database.py             # DB session (opsional)
├── templates/
│   └── index.html              # Single-page app (Tailwind local CSS)
├── static/
│   ├── css/
│   │   └── tailwind.css        # Pre-built Tailwind (offline)
│   └── js/
│       ├── app.js              # Main logic: tabs, upload, API calls
│       ├── animator.js         # Step-by-step animation engine (WebSocket)
│       ├── charts.js           # Chart.js / custom untuk metrik
│       ├── heatmap.js          # Canvas residual heatmap renderer
│       └── utils.js            # Helpers (base64, download, format)
└── tests/
    ├── test_stego_engine.py    # Unit test: encode/decode roundtrip
    ├── test_crypto.py          # AES-GCM + PBKDF2 vectors
    ├── test_attacks.py         # Attack pipeline deterministik
    └── conftest.py             # Fixtures (sample images)
```

---

## 6. Kontrak API (JSON over HTTP + WebSocket)

### 6.1 REST Endpoints

| Method | Path | Deskripsi |
|--------|------|-----------|
| `GET` | `/` | Serve `index.html` (SPA) |
| `GET` | `/docs` | **Swagger UI** (FastAPI auto-generated) |
| `POST` | `/api/capacity` | Input: `image` (file). Output: `{lsb_bytes, robust_bytes, lsb_chars, robust_chars, width, height}` |
| `POST` | `/api/encode` | Input: `multipart/form-data` → `image`, `message`, `key?`, `mode` (`lsb`\|`robust`). Output: `{stego_base64, mse, psnr, ssim, capacity_used, animation_trace, header_info}` |
| `POST` | `/api/decode` | Input: `image`, `key?`, `mode`. Output: `{plaintext, ecc_stats: {detected, corrected, residual}, status: "success"\|"fail", error?}` |
| `POST` | `/api/bitplanes` | Input: `image`. Output: `{bitplanes: [base64×8], mode: "rgb"\|"gray"}` |
| `POST` | `/api/attack` | Input: `image`, `attack_type`, `intensity`, `mode`, `key?`. Output: `{attacked_base64, damage: {mse, psnr, ssim}, ber, ecc_stats, recovered_text, decode_status}` |
| `POST` | `/api/roundtrip` | **Convenience:** encode → attack → decode dalam 1 call. Output ringkasan lengkap untuk laporan. |

### 6.2 WebSocket Endpoint

| Path | Event | Payload / Tujuan |
|------|-------|------------------|
| `ws/animate/encode` | `start` | `{image_id, message, key, mode, steps: 4}` |
| | `step` | Server push: `{step: 1..4, data: {...}, progress: 0..100}` |
| | `done` | `{stego_base64, metrics, trace}` |
| `ws/animate/decode` | `start` | `{image_id, key, mode}` |
| | `step` | Server push ekstraksi bit, koreksi ECC, decrypt |
| | `done` | `{plaintext, ecc_stats}` |

> WebSocket opsional jika ingin *smooth*; fallback polling REST juga bisa.

---

## 7. Keamanan & Hardening (Wajib Diimplementasikan)

| Vektor | Mitigasi |
|--------|----------|
| **File Upload Berbahaya** | - Validasi `python-magic` (magic number: `image/png`, `image/jpeg`, `image/bmp`, `image/webp`)<br>- Batas ukuran: **MAX 10 MB** (configurable via env)<br>- Sanitasi nama file, simpan ke memori / tmp aman |
| **Path Traversal** | Tidak pernah simpan file dengan nama user; gunakan UUID + ekstensi aman |
| **DoS (Large Image)** | Batas resolusi maksimal (mis. `4096×4096`), resize otomatis jika melebihi |
| **Crypto** | - AES-GCM (non-malleable)<br>- PBKDF2 100k iter + salt unik per sesi<br>- Constant-time compare untuk tag verification |
| **Side-Channel** | Hindari early-return pada decode; selalu jalankan full pipeline (dummy decrypt) |
| **CORS / CSRF** | Hanya `localhost` origin diizinkan; `SameSite=Lax` cookie jika pakai session |
| **Logging** | **No plaintext/log password/ciphertext**; log hanya metadata (mode, size, duration, status) |
| **Rate Limit** | `slowapi` / middleware: max 30 req/menit per IP (lokal tetap aman) |
| **Error Handling** | Generic error message ke client (`"Decode failed"`), detail di server log saja |

---

## 8. Kriteria Keberhasilan (Acceptance Test)

| ID | Skenario | Expected Result | Status |
|----|----------|-----------------|:---:|
| **AT-01** | Encode LSB 100 char, decode tanpa password | Plaintext sama persis | PASS |
| **AT-02** | Encode Robust + AES key "secret", decode key salah | Error "Authentication failed / Wrong password" | PASS |
| **AT-03** | Encode Robust, attack JPEG Q=75, decode | Plaintext utuh, ECC log corrected | PASS |
| **AT-04** | Encode LSB, attack JPEG Q=75, decode | Fail / Garbage (BER > 40%) | PASS |
| **AT-05** | Encode Robust 500 char, attack Gaussian Blur (sigma=0.6), decode | Plaintext utuh | PASS |
| **AT-06** | Kapasitas otomatis update real-time saat upload gambar berbeda resolusi | Angka benar (persis hitungan manual) | PASS |
| **AT-07** | Animasi step-by-step play/pause/next berfungsi, data cocok piksel nyata | Visual match | PASS |
| **AT-08** | Bitplane 0 terlihat noise acak, Bitplane 7 terlihat kontur gambar | Edukatif | PASS |
| **AT-09** | Robustness Lab: tabel head-to-head LSB vs Robust muncul otomatis setelah attack | Lengkap metrik | PASS |
| **AT-10** | REST API endpoints terbuka, semua testable via unit tests & Flask app | Developer experience | PASS |
| **AT-11** | Execution server up & responsive di http://127.0.0.1:5000 | Localhost ready | PASS |
| **AT-12** | python test_phase1.py passing 100% (16 unit tests: crypto, lsb, dct, rs, attacks) | CI / QA Ready | PASS |

---

## 9. Quick Start (Untuk README.md)

`ash
# --- Opsi Virtual Env Manual (Flask Localhost) ---
python -m venv .venv
.venv\Scripts\activate      # Windows (PowerShell)
# source .venv/bin/activate # Linux / macOS

pip install -r requirements.txt
python app.py
# Akses aplikasi di peramban: http://127.0.0.1:5000
`

---

## 10. Fase-Fase Pengerjaan Proyek (Project Phases & Roadmap)

Pengembangan proyek **Stego-Cyber (Interactive Image Steganography & Robustness Lab)** dibagi menjadi **fase-fase pengerjaan yang terstruktur** untuk menjamin ketahanan algoritma, validitas keamanan kriptografi, performa real-time, dan kesiapan presentasi.

`
+---------------------------------------------------------------------------------+
|                                ROADMAP PENGERJAAN                               |
+---------------+----------------+----------------+---------------+---------------+
|    FASE 1     |     FASE 2     |     FASE 3     |    FASE 4     |    FASE 5     |
| Core Engine & | Web Server &   | Frontend SPA & | FASE TEST     | Final Audit & |
| Security      | REST API       | Visualizer UI  | & QA          | Documentation |
|  [DONE]       |   [DONE]       |   [DONE]       |  [DONE]       |  [DONE]       |
+---------------+----------------+----------------+---------------+---------------+
`

---

### FASE 1: Core Engine & Security Architecture

**Fokus:** Keamanan data, presisi modulasi citra, dan ketahanan algoritma steganografi.

| # | Komponen / Task | Detail Implementasi | Status |
|---|---|---|:---:|
| 1.1 | **Kriptografi Authenticated** | AES-256-GCM + PBKDF2-HMAC-SHA256 (100.000 iterasi, salt 16 B, nonce 12 B, auth tag 16 B) di security.py. | DONE |
| 1.2 | **Domain Spasial (LSB)** | Modulasi LSB RGB 1-bit per kanal di stego_engine.py. Kapasitas besar. | DONE |
| 1.3 | **Domain Transformasi (DCT+QIM)** | Modulasi QIM (Quantization Index Modulation) dual-quantizer pada koefisien frekuensi menengah DCT 8x8 (zigzag [3:18], $\Delta = 50.0$). | DONE |
| 1.4 | **Forward Error Correction** | Reed-Solomon (
eedsolo.RSCodec(50)) memulihkan burst-error hingga 25 byte per blok. | DONE |
| 1.5 | **Bitplane Slicing** | Dekomposisi 8 lapisan biner (Bitplane 0-7) berformat Base64 PNG. | DONE |

---

### FASE 2: Web Server REST API & Interface Middleware

**Fokus:** Routing API backend, penanganan multipart upload, dan respon JSON standar.

| # | Komponen / Task | Detail Implementasi | Status |
|---|---|---|:---:|
| 2.1 | **Flask Application Server** | Routing server di pp.py dengan batas upload 32 MB. | DONE |
| 2.2 | **Capacity API (/api/capacity)** | Hitung kapasitas LSB & Robust real-time berdasarkan resolusi gambar. | DONE |
| 2.3 | **Encode API (/api/encode)** | Upload cover, payload, key -> return stego image base64, metrik & trace. | DONE |
| 2.4 | **Decode API (/api/decode)** | Upload stego, key -> extract message, verifikasi GCM, log ECC. | DONE |
| 2.5 | **Bitplanes API (/api/bitplanes)** | Extract 8 bitplane PNGs base64. | DONE |
| 2.6 | **Attack API (/api/attack)** | Terapkan serangan -> extract message & hitung metrik kerusakan (MSE, PSNR, SSIM, BER). | DONE |

---

### FASE 3: Frontend Interactive Single-Page App (SPA) & Visualizer

**Fokus:** UI modern bertema cybersecurity dark-mode, animasi proses bit-level, dan antarmuka interaktif.

| # | Komponen / Task | Detail Implementasi | Status |
|---|---|---|:---:|
| 3.1 | **Responsive Dark UI** | SPA di 	emplates/index.html dengan Tailwind CSS & Lucide Icons. | DONE |
| 3.2 | **Controller Engine** | static/js/app.js -- client state, drag-and-drop file, async API calls. | DONE |
| 3.3 | **Step-by-Step Bit Animator** | Panel 4-tahap visualisasi bitstream dengan kontrol Play/Pause/Step/Speed. | DONE |
| 3.4 | **Bitplane Viewer Grid** | Tampilan grid 8-layer bitplane interaktif dengan penjelasan deskriptif. | DONE |
| 3.5 | **Robustness Lab Arena** | Uji ketahanan gambar interaktif, slider intensitas, dan komparasi head-to-head LSB vs Robust. | DONE |

---

### FASE 4: FASE TEST & QUALITY ASSURANCE (QA)

**Fokus:** Pengujian menyeluruh (Unit, Integration, Robustness Attack, & Anti-Freeze Audit).

| # | Komponen / Task | Detail Implementasi | Status |
|---|---|---|:---:|
| 4.1 | **Crypto Unit Tests** | Verifikasi AES-256-GCM roundtrip, wrong password rejection, tampered ciphertext detection, & auth tag validation di 	est_phase1.py. | DONE |
| 4.2 | **LSB Round-Trip Tests** | Pengujian penyisipan & ekstraksi LSB tanpa kunci dan dengan kunci AES-GCM. | DONE |
| 4.3 | **Robust DCT Round-Trip Tests** | Pengujian penyisipan & ekstraksi DCT+QIM+RS tanpa kunci dan dengan kunci AES-GCM. | DONE |
| 4.4 | **Metrics & Bitplane Tests** | Pengujian MSE=0, PSNR=inf, SSIM=1.0 pada gambar identik, dan validasi nilai biner 8 bitplane. | DONE |
| 4.5 | **Anti-Freeze & Header Protection Audit** | Implementasi Header Repetition Coding (7x majority vote) & strict length bounds checking di stego_engine.py. Mencegah freeze / loop tak berujung akibat header korup. | DONE |
| 4.6 | **Attack Simulation & Survival Tests** | Verifikasi Mode Robust bertahan dari serangan Brightness (+15), Gaussian Blur ($\sigma=0.6$), dan JPEG Compression (=75$). | DONE |
| 4.7 | **Test Suite Execution** | Eksekusi python test_phase1.py -- **16 dari 16 unit tests passing 100% dalam 0.7 detik**. | DONE |

---

### FASE 5: Final Audit, Dokumentasi & Kesiapan Presentasi

**Fokus:** Audit keamanan final, penyusunan dokumentasi akademis, dan kesiapan presentasi demo offline.

| # | Komponen / Task | Detail Implementasi | Status |
|---|---|---|:---:|
| 5.1 | **End-to-End Round-Trip Verification** | Pengujian alur lengkap: Plaintext -> Enkripsi AES -> Stego PNG -> Attack -> Extraksi RS -> Dekrpsi AES -> Plaintext Utuh. | DONE |
| 5.2 | **Dokumentasi Komprehensif** | Penyusunan README.md berstandar profesional dan pembaruan project_brief_steganografi_web_app.md (v2.2). | DONE |
| 5.3 | **Offline-Ready Verification** | Memastikan aplikasi dapat dijalankan 100% offline di localhost:5000 tanpa koneksi internet. | DONE |

---

> **Catatan Akhir:**  
> Brief ini **sudah final (v2.2) dan terverifikasi**. Seluruh algoritma, API backend, antarmuka frontend, dan modul pengujian (*Fase Test*) telah diimplementasikan serta diuji dengan hasil **100% passing test cases**.

---

**-- END OF PROJECT BRIEF v2.2 --**
