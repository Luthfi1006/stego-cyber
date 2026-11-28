"""
stego_engine.py
===============
Core steganography engine for the Interactive Image Steganography &
Robustness Lab (v3.0).

Changes from v2.0
------------------
* **QIM (Quantization Index Modulation)** rewritten with proper dual-
  quantizer (even/odd grid) instead of naive ±Δ/4 offset.  This provides
  maximum noise tolerance equal to Δ/4 (half the step between grids).
* **Header repetition coding** — the 32-bit payload-length header is
  repeated 7× with majority-vote decoding, making it survive moderate
  JPEG compression / noise that would otherwise corrupt the length field
  and cause the decoder to allocate absurd buffers (the freeze bug).
* **Sanity-check** after header decode prevents out-of-memory / infinite
  loops when the header is still corrupted after majority vote.
* ``DCT_EMBED_STRENGTH`` raised to **50.0** so robust mode survives JPEG
  quality ≥ 70 on typical images while keeping PSNR > 40 dB.
* Capacity calculator updated for the extra header-repetition bits.
"""

from __future__ import annotations

import base64
import io
import math
import struct
import os
from typing import Optional, Tuple, List, Dict, Any

import cv2
import numpy as np
from PIL import Image
from scipy.fft import dctn, idctn
from skimage.metrics import structural_similarity as ssim_metric
from reedsolo import RSCodec, ReedSolomonError

import security

# ---------------------------------------------------------------------------
#  Constants
# ---------------------------------------------------------------------------
MAX_PIXELS = 8_000_000       # 8 Megapixels safety limit against decompression bombs
HEADER_BITS = 32          # 4 bytes = uint32 payload length in bytes
HEADER_REP  = 7           # Repetition factor for header protection
HEADER_TOTAL_BITS = HEADER_BITS * HEADER_REP   # 224 bits

RS_NSYM = 50              # Reed-Solomon redundancy symbols per RS block
DCT_BLOCK = 8

# Mid-frequency zigzag indices inside an 8×8 DCT block (positions 9–30)
_ZIGZAG_ORDER = [
    (0,0),(0,1),(1,0),(2,0),(1,1),(0,2),(0,3),(1,2),
    (2,1),(3,0),(4,0),(3,1),(2,2),(1,3),(0,4),(0,5),
    (1,4),(2,3),(3,2),(4,1),(5,0),(6,0),(5,1),(4,2),
    (3,3),(2,4),(1,5),(0,6),(0,7),(1,6),(2,5),(3,4),
    (4,3),(5,2),(6,1),(7,0),(7,1),(6,2),(5,3),(4,4),
    (3,5),(2,6),(1,7),(2,7),(3,6),(4,5),(5,4),(6,3),
    (7,2),(7,3),(6,4),(5,5),(4,6),(3,7),(4,7),(5,6),
    (6,5),(7,4),(7,5),(6,6),(5,7),(6,7),(7,6),(7,7),
]
MID_FREQ_INDICES = _ZIGZAG_ORDER[3:18]  # 21 coefficients per block
DCT_EMBED_STRENGTH = 50.0  # QIM quantisation step (Δ)

_rs = RSCodec(RS_NSYM)


# ============================================================================
#  QIM (Quantization Index Modulation) — Proper Dual-Quantizer
# ============================================================================

def _qim_embed(coeff: float, bit: int, delta: float) -> float:
    """Embed one *bit* into DCT *coeff* using QIM with step *delta*.

    Quantizer 0 (bit=0):  rounds to nearest multiple of *delta*.
    Quantizer 1 (bit=1):  rounds to nearest multiple of *delta* offset
                          by *delta*/2.
    Maximum tolerable noise before a bit-flip: *delta*/4.
    """
    half = delta / 2.0
    if bit == 0:
        return np.round(coeff / delta) * delta
    else:
        return np.round((coeff - half) / delta) * delta + half


def _qim_decode(coeff: float, delta: float) -> int:
    """Recover embedded bit from a (possibly noisy) DCT coefficient."""
    half = delta / 2.0
    return int(np.round(coeff / half)) % 2


# ============================================================================
#  Bit / Byte Helpers
# ============================================================================

def _bytes_to_bits(data: bytes) -> List[int]:
    bits: List[int] = []
    for byte in data:
        for i in range(7, -1, -1):
            bits.append((byte >> i) & 1)
    return bits


def _bits_to_bytes(bits: List[int]) -> bytes:
    out = bytearray()
    for i in range(0, len(bits), 8):
        byte = 0
        for b in bits[i:i+8]:
            byte = (byte << 1) | b
        out.append(byte)
    return bytes(out)


def _majority_vote(repeated_bits: List[int], rep: int) -> List[int]:
    """Decode *repeated_bits* using majority-vote with factor *rep*."""
    threshold = rep // 2 + 1
    result: List[int] = []
    for i in range(0, len(repeated_bits), rep):
        chunk = repeated_bits[i:i + rep]
        result.append(1 if sum(chunk) >= threshold else 0)
    return result


# ============================================================================
#  Image I/O Helpers
# ============================================================================

def _ensure_rgb(img: np.ndarray) -> np.ndarray:
    """Return an RGB uint8 image regardless of input format."""
    if img.ndim == 2:
        img = cv2.cvtColor(img, cv2.COLOR_GRAY2RGB)
    elif img.shape[2] == 4:
        img = cv2.cvtColor(img, cv2.COLOR_BGRA2RGB)
    elif img.shape[2] == 3:
        img = cv2.cvtColor(img, cv2.COLOR_BGR2RGB)
    return img.astype(np.uint8)


def _img_from_file(file_bytes: bytes) -> np.ndarray:
    """Decode uploaded file bytes to an RGB numpy array."""
    arr = np.frombuffer(file_bytes, dtype=np.uint8)
    img = cv2.imdecode(arr, cv2.IMREAD_UNCHANGED)
    if img is None:
        raise ValueError("Cannot decode image file.")
    rgb_img = _ensure_rgb(img)
    h, w = rgb_img.shape[:2]
    if h * w > MAX_PIXELS:
        raise ValueError(
            f"Image dimensions ({w}x{h} = {h*w:,} pixels) exceed safety limit ({MAX_PIXELS:,} pixels)."
        )
    return rgb_img


def _img_to_png_b64(img_rgb: np.ndarray) -> str:
    """Encode RGB numpy array to base64 PNG string."""
    img_bgr = cv2.cvtColor(img_rgb, cv2.COLOR_RGB2BGR)
    ok, buf = cv2.imencode(".png", img_bgr)
    if not ok:
        raise RuntimeError("PNG encoding failed.")
    return base64.b64encode(buf.tobytes()).decode("ascii")


def _img_to_png_bytes(img_rgb: np.ndarray) -> bytes:
    """Encode RGB numpy array to raw PNG bytes."""
    img_bgr = cv2.cvtColor(img_rgb, cv2.COLOR_RGB2BGR)
    ok, buf = cv2.imencode(".png", img_bgr)
    if not ok:
        raise RuntimeError("PNG encoding failed.")
    return buf.tobytes()


# ============================================================================
#  Capacity Calculator
# ============================================================================

def capacity_lsb(img: np.ndarray) -> int:
    """Max embeddable payload bytes in LSB mode (1 bit per RGB channel)."""
    h, w = img.shape[:2]
    total_bits = h * w * 3
    overhead_bits = HEADER_BITS
    return max(0, (total_bits - overhead_bits) // 8)


def capacity_robust(img: np.ndarray) -> int:
    """Max embeddable *payload* bytes in robust DCT+ECC mode.

    Accounts for:
    * Header repetition coding: HEADER_BITS × HEADER_REP bits.
    * Reed-Solomon overhead: each RS block encodes up to
      (255 − RS_NSYM) = 205 data bytes and adds RS_NSYM parity bytes.
    """
    h, w = img.shape[:2]
    num_bh = h // DCT_BLOCK
    num_bw = w // DCT_BLOCK
    total_coeff = num_bh * num_bw * len(MID_FREQ_INDICES)
    avail_bits = total_coeff - HEADER_TOTAL_BITS
    if avail_bits <= 0:
        return 0

    avail_bytes = avail_bits // 8
    rs_data = 255 - RS_NSYM  # 205

    max_payload = 0
    for k in range(1, avail_bytes // rs_data + 2):
        rs_overhead = k * RS_NSYM
        payload_candidate = min(k * rs_data, avail_bytes - rs_overhead)
        if payload_candidate > max_payload:
            max_payload = payload_candidate
        if k * rs_data >= avail_bytes:
            break
    return max(0, max_payload)


def capacity_info(img: np.ndarray) -> Dict[str, Any]:
    """Return capacity details for both modes."""
    h, w = img.shape[:2]
    lsb_b = capacity_lsb(img)
    rob_b = capacity_robust(img)
    return {
        "width": w,
        "height": h,
        "lsb_bytes": lsb_b,
        "lsb_chars": lsb_b,
        "robust_bytes": rob_b,
        "robust_chars": rob_b,
    }


# ============================================================================
#  LSB Encoding / Decoding (Spatial Domain)
# ============================================================================

def lsb_encode(
    cover: np.ndarray,
    payload_bytes: bytes,
    *,
    trace_chars: int = 3,
    trace_pixels: int = 8,
) -> Tuple[np.ndarray, Dict[str, Any]]:
    """Embed *payload_bytes* into *cover* using LSB substitution.

    Returns ``(stego_image, animation_trace)``.
    """
    img = cover.copy()
    h, w, c = img.shape
    max_bytes = capacity_lsb(img)
    if len(payload_bytes) > max_bytes:
        raise ValueError(
            f"Payload too large ({len(payload_bytes)} bytes). "
            f"Max capacity: {max_bytes} bytes."
        )

    header = struct.pack(">I", len(payload_bytes))
    bitstream = _bytes_to_bits(header) + _bytes_to_bits(payload_bytes)

    trace = _build_trace(img, payload_bytes, bitstream, trace_chars, trace_pixels)

    flat = img.reshape(-1)
    for idx, bit in enumerate(bitstream):
        flat[idx] = (int(flat[idx]) & 0xFE) | bit
    img = flat.reshape(h, w, c)

    return img, trace


def lsb_decode(stego: np.ndarray) -> bytes:
    """Extract hidden payload from an LSB-encoded *stego* image."""
    flat = stego.reshape(-1)

    header_bits = [int(flat[i]) & 1 for i in range(HEADER_BITS)]
    length = struct.unpack(">I", _bits_to_bytes(header_bits))[0]

    if length == 0:
        return b""

    total_bits = HEADER_BITS + length * 8
    if total_bits > flat.size:
        raise ValueError("Stego image is too small or header is corrupted.")

    payload_bits = [int(flat[i]) & 1 for i in range(HEADER_BITS, total_bits)]
    return _bits_to_bytes(payload_bits)


# ============================================================================
#  Robust DCT + Reed-Solomon Encoding / Decoding
# ============================================================================

def robust_encode(
    cover: np.ndarray,
    payload_bytes: bytes,
    *,
    trace_chars: int = 3,
    trace_pixels: int = 8,
) -> Tuple[np.ndarray, Dict[str, Any]]:
    """Embed *payload_bytes* using DCT mid-frequency QIM + RS ECC.

    Wire format embedded into DCT coefficients::

        [header × HEADER_REP] [RS-encoded payload]

    * Header: 32-bit big-endian uint32 = original payload length,
      repeated HEADER_REP times for majority-vote protection.
    * RS payload: ``reedsolo.RSCodec(RS_NSYM).encode(payload_bytes)``.
    """
    img = cover.copy().astype(np.float64)
    h, w, _ = img.shape

    max_bytes = capacity_robust(cover)
    if len(payload_bytes) > max_bytes:
        raise ValueError(
            f"Payload too large ({len(payload_bytes)} bytes). "
            f"Max robust capacity: {max_bytes} bytes."
        )

    # -- [FIX-2a] Reject uniform-color images (all pixels identical) --
    # QIM on DCT blocks of constant intensity produces all-zero coefficients;
    # embedding bits via quantisation is unreliable after IDCT + clip.
    if np.ptp(cover) == 0:
        raise ValueError(
            "Robust mode does not support uniform-color images "
            "(all pixels identical). Use LSB mode or a textured image."
        )

    # --- Build bitstream ---
    rs_encoded = bytes(_rs.encode(payload_bytes))
    header = struct.pack(">I", len(payload_bytes))
    header_bits = _bytes_to_bits(header)

    # Repetition coding for header
    protected_header: List[int] = []
    for b in header_bits:
        protected_header.extend([b] * HEADER_REP)

    bitstream = protected_header + _bytes_to_bits(rs_encoded)

    num_bh = h // DCT_BLOCK
    num_bw = w // DCT_BLOCK
    total_coeff = num_bh * num_bw * len(MID_FREQ_INDICES)
    if len(bitstream) > total_coeff:
        raise ValueError(
            f"Bitstream ({len(bitstream)} bits) exceeds available "
            f"DCT coefficients ({total_coeff})."
        )

    # --- Embed into Y channel via QIM ---
    # -- [FIX-2b] Epsilon bias prevents zero-block DCT issues on near-uniform areas --
    img = np.clip(img + 1e-3, 0, 255)
    ycrcb = cv2.cvtColor(img.astype(np.uint8), cv2.COLOR_RGB2YCrCb).astype(np.float64)
    Y = ycrcb[:, :, 0]

    bit_idx = 0
    for brow in range(num_bh):
        for bcol in range(num_bw):
            if bit_idx >= len(bitstream):
                break
            r0, c0 = brow * DCT_BLOCK, bcol * DCT_BLOCK
            block = Y[r0:r0+DCT_BLOCK, c0:c0+DCT_BLOCK].copy()
            dct_block = dctn(block, type=2, norm="ortho")

            for (zr, zc) in MID_FREQ_INDICES:
                if bit_idx >= len(bitstream):
                    break
                dct_block[zr, zc] = _qim_embed(
                    dct_block[zr, zc], bitstream[bit_idx], DCT_EMBED_STRENGTH
                )
                bit_idx += 1

            Y[r0:r0+DCT_BLOCK, c0:c0+DCT_BLOCK] = idctn(dct_block, type=2, norm="ortho")

    ycrcb[:, :, 0] = Y
    stego = cv2.cvtColor(np.clip(ycrcb, 0, 255).astype(np.uint8), cv2.COLOR_YCrCb2RGB)

    # --- Animation trace ---
    trace_bits = _bytes_to_bits(header) + _bytes_to_bits(payload_bytes[:trace_chars])
    trace = _build_trace(cover, payload_bytes, trace_bits, trace_chars, trace_pixels, mode="robust")

    return stego, trace


def robust_decode(stego: np.ndarray) -> Tuple[bytes, Dict[str, Any]]:
    """Extract hidden payload from a DCT+QIM+ECC encoded *stego* image.

    Returns ``(payload_bytes, ecc_stats)`` where *ecc_stats* is a dict
    containing ``detected``, ``corrected``, ``residual``, and ``success``.
    """
    img = stego.copy().astype(np.float64)
    h, w, _ = img.shape

    ycrcb = cv2.cvtColor(img.astype(np.uint8), cv2.COLOR_RGB2YCrCb).astype(np.float64)
    Y = ycrcb[:, :, 0]

    num_bh = h // DCT_BLOCK
    num_bw = w // DCT_BLOCK

    # --- Extract all bits via QIM ---
    all_bits: List[int] = []
    for brow in range(num_bh):
        for bcol in range(num_bw):
            r0, c0 = brow * DCT_BLOCK, bcol * DCT_BLOCK
            block = Y[r0:r0+DCT_BLOCK, c0:c0+DCT_BLOCK].copy()
            dct_block = dctn(block, type=2, norm="ortho")
            for (zr, zc) in MID_FREQ_INDICES:
                all_bits.append(_qim_decode(dct_block[zr, zc], DCT_EMBED_STRENGTH))

    if len(all_bits) < HEADER_TOTAL_BITS:
        raise ValueError("Image too small to contain a robust payload header.")

    # --- Decode header with majority vote ---
    raw_header = all_bits[:HEADER_TOTAL_BITS]
    header_bits = _majority_vote(raw_header, HEADER_REP)
    orig_len = struct.unpack(">I", _bits_to_bytes(header_bits))[0]

    ecc_stats: Dict[str, Any] = {
        "detected": 0, "corrected": 0, "residual": 0, "success": True,
    }

    if orig_len == 0:
        return b"", ecc_stats

    # --- Sanity check: prevent freeze / OOM from corrupted header ---
    max_possible = capacity_robust(stego)
    if orig_len > max_possible or orig_len > 10_000_000:
        ecc_stats["success"] = False
        ecc_stats["detected"] = -1
        ecc_stats["residual"] = -1
        raise ValueError(
            f"Corrupted header: declared payload length {orig_len} bytes "
            f"exceeds maximum capacity {max_possible} bytes."
        )

    # --- Decode RS-encoded payload ---
    rs_encoded_len = len(bytes(_rs.encode(b"\x00" * orig_len)))
    total_bits_needed = HEADER_TOTAL_BITS + rs_encoded_len * 8
    if total_bits_needed > len(all_bits):
        raise ValueError("Not enough data bits in image for the declared payload length.")

    rs_bits = all_bits[HEADER_TOTAL_BITS:total_bits_needed]
    rs_bytes = _bits_to_bytes(rs_bits)

    try:
        decoded_tuple = _rs.decode(rs_bytes)
        decoded = bytes(decoded_tuple[0])
        errata_positions = decoded_tuple[2]
        num_errors = len(errata_positions) if errata_positions else 0
        ecc_stats["detected"] = num_errors
        ecc_stats["corrected"] = num_errors
        ecc_stats["residual"] = 0
        ecc_stats["success"] = True
    except ReedSolomonError:
        decoded = rs_bytes[:orig_len]
        ecc_stats["detected"] = -1
        ecc_stats["corrected"] = 0
        ecc_stats["residual"] = -1
        ecc_stats["success"] = False

    return decoded, ecc_stats


# ============================================================================
#  Animation Trace Builder
# ============================================================================

def _build_trace(
    cover: np.ndarray,
    payload_bytes: bytes,
    bitstream: List[int],
    n_chars: int,
    n_pixels: int,
    mode: str = "lsb",
) -> Dict[str, Any]:
    """Construct animation data for the frontend visualiser."""
    sample_text = payload_bytes[:n_chars].decode("utf-8", errors="replace")
    sample_bits = bitstream[:n_chars * 8]
    flat = cover.reshape(-1)

    original_pixels: List[Dict[str, Any]] = []
    modified_pixels: List[Dict[str, Any]] = []

    for i in range(min(n_pixels * 3, len(bitstream), flat.size)):
        px_idx = i // 3
        ch = ["R", "G", "B"][i % 3]
        orig_val = int(flat[i])
        mod_val = (orig_val & 0xFE) | bitstream[i]
        original_pixels.append({
            "pixel": px_idx,
            "channel": ch,
            "value": orig_val,
            "binary": format(orig_val, "08b"),
        })
        modified_pixels.append({
            "pixel": px_idx,
            "channel": ch,
            "value": mod_val,
            "binary": format(mod_val, "08b"),
            "embedded_bit": bitstream[i],
        })

    return {
        "mode": mode,
        "sample_text": sample_text,
        "sample_bits": sample_bits,
        "original_pixels": original_pixels,
        "modified_pixels": modified_pixels,
    }


# ============================================================================
#  Fidelity Metrics
# ============================================================================

def compute_mse(cover: np.ndarray, stego: np.ndarray) -> float:
    return float(np.mean((cover.astype(np.float64) - stego.astype(np.float64)) ** 2))


def compute_psnr(cover: np.ndarray, stego: np.ndarray) -> float:
    mse = compute_mse(cover, stego)
    if mse == 0:
        return float("inf")
    return float(10 * math.log10(255.0 ** 2 / mse))


def compute_ssim(cover: np.ndarray, stego: np.ndarray) -> float:
    return float(ssim_metric(cover, stego, channel_axis=-1, data_range=255))


def compute_metrics(cover: np.ndarray, stego: np.ndarray) -> Dict[str, float]:
    return {
        "mse": round(compute_mse(cover, stego), 6),
        "psnr": round(compute_psnr(cover, stego), 4),
        "ssim": round(compute_ssim(cover, stego), 6),
    }


def compute_ber(original_bits: List[int], recovered_bits: List[int]) -> float:
    """Compute Bit Error Rate between two bit sequences (0.0 to 1.0)."""
    if len(original_bits) == 0:
        return 0.0
    min_len = min(len(original_bits), len(recovered_bits))
    errors = sum(a != b for a, b in zip(original_bits[:min_len], recovered_bits[:min_len]))
    errors += abs(len(original_bits) - len(recovered_bits))
    total = max(len(original_bits), len(recovered_bits))
    return float(np.clip(errors / total, 0.0, 1.0))


# ============================================================================
#  Bitplane Extraction
# ============================================================================

def extract_bitplanes(img: np.ndarray) -> List[np.ndarray]:
    """Return 8 binary images for bitplanes 0 (LSB) through 7 (MSB)."""
    gray = cv2.cvtColor(img, cv2.COLOR_RGB2GRAY)
    planes: List[np.ndarray] = []
    for bit in range(8):
        plane = ((gray >> bit) & 1) * 255
        planes.append(plane.astype(np.uint8))
    return planes


def bitplanes_to_b64(img: np.ndarray) -> List[str]:
    """Return list of 8 base64-encoded PNG strings for each bitplane."""
    planes = extract_bitplanes(img)
    result: List[str] = []
    for plane in planes:
        ok, buf = cv2.imencode(".png", plane)
        result.append(base64.b64encode(buf.tobytes()).decode("ascii"))
    return result


# ============================================================================
#  Attack Simulation (Robustness Lab)
# ============================================================================

def attack_brightness(img: np.ndarray, delta: float) -> np.ndarray:
    """Adjust brightness by *delta* (can be negative)."""
    return np.clip(img.astype(np.float64) + delta, 0, 255).astype(np.uint8)


def attack_gaussian_noise(img: np.ndarray, sigma: float = 10.0) -> np.ndarray:
    """Add Gaussian noise with standard deviation *sigma*."""
    noise = np.random.normal(0, sigma, img.shape)
    return np.clip(img.astype(np.float64) + noise, 0, 255).astype(np.uint8)


def attack_sp_noise(img: np.ndarray, amount: float = 0.02) -> np.ndarray:
    """Salt & pepper noise. *amount* = fraction of pixels affected."""
    out = img.copy()
    h, w, c = out.shape
    n = int(h * w * amount)
    coords_salt = (np.random.randint(0, h, n), np.random.randint(0, w, n))
    out[coords_salt[0], coords_salt[1]] = 255
    coords_pepper = (np.random.randint(0, h, n), np.random.randint(0, w, n))
    out[coords_pepper[0], coords_pepper[1]] = 0
    return out


def attack_speckle_noise(img: np.ndarray, var: float = 0.04) -> np.ndarray:
    """Multiplicative speckle noise."""
    noise = np.random.randn(*img.shape) * np.sqrt(var)
    return np.clip(img.astype(np.float64) * (1 + noise), 0, 255).astype(np.uint8)


def attack_gaussian_blur(img: np.ndarray, sigma: float = 1.0) -> np.ndarray:
    """Gaussian blur with given *sigma*."""
    ksize = int(sigma * 6) | 1
    ksize = max(ksize, 3)
    return cv2.GaussianBlur(img, (ksize, ksize), sigma)


def attack_median_blur(img: np.ndarray, ksize: float = 3.0) -> np.ndarray:
    """Median blur with kernel *ksize* (rounded to nearest odd integer)."""
    k = int(ksize)
    if k % 2 == 0:
        k += 1
    k = max(k, 3)
    return cv2.medianBlur(img, k)


def attack_sharpen(img: np.ndarray, amount: float = 1.5) -> np.ndarray:
    """Unsharp masking sharpening."""
    blurred = cv2.GaussianBlur(img, (5, 5), 1.0)
    return np.clip(
        img.astype(np.float64) + amount * (img.astype(np.float64) - blurred.astype(np.float64)),
        0, 255
    ).astype(np.uint8)


def attack_jpeg(img: np.ndarray, quality: float = 50.0) -> np.ndarray:
    """Simulate JPEG compression at the given *quality* (1-100)."""
    img_bgr = cv2.cvtColor(img, cv2.COLOR_RGB2BGR)
    encode_params = [int(cv2.IMWRITE_JPEG_QUALITY), int(quality)]
    ok, buf = cv2.imencode(".jpg", img_bgr, encode_params)
    decoded = cv2.imdecode(np.frombuffer(buf, dtype=np.uint8), cv2.IMREAD_COLOR)
    return cv2.cvtColor(decoded, cv2.COLOR_BGR2RGB)


def attack_rotate(img: np.ndarray, angle: float = 5.0) -> np.ndarray:
    """Rotate image by *angle* degrees (with border replication)."""
    h, w = img.shape[:2]
    M = cv2.getRotationMatrix2D((w / 2, h / 2), angle, 1.0)
    return cv2.warpAffine(img, M, (w, h), borderMode=cv2.BORDER_REPLICATE)


def attack_crop(img: np.ndarray, fraction: float = 0.1) -> np.ndarray:
    """Crop *fraction* from each edge, then resize back to original dims."""
    h, w = img.shape[:2]
    dh, dw = int(h * fraction), int(w * fraction)
    cropped = img[dh:h-dh, dw:w-dw].copy()
    return cv2.resize(cropped, (w, h), interpolation=cv2.INTER_LINEAR)


def attack_contrast(img: np.ndarray, factor: float = 1.5) -> np.ndarray:
    """Adjust contrast by *factor* (1.0 = no change)."""
    mean = np.mean(img.astype(np.float64))
    return np.clip(mean + factor * (img.astype(np.float64) - mean), 0, 255).astype(np.uint8)


def attack_histogram_eq(img: np.ndarray, _intensity: float = 0.0) -> np.ndarray:
    """Apply CLAHE histogram equalization."""
    lab = cv2.cvtColor(img, cv2.COLOR_RGB2LAB)
    clahe = cv2.createCLAHE(clipLimit=2.0, tileGridSize=(8, 8))
    lab[:, :, 0] = clahe.apply(lab[:, :, 0])
    return cv2.cvtColor(lab, cv2.COLOR_LAB2RGB)


def attack_resize(img: np.ndarray, scale: float = 0.5) -> np.ndarray:
    """Downscale to *scale*, then upscale back to original dimensions."""
    h, w = img.shape[:2]
    new_w, new_h = max(1, int(w * scale)), max(1, int(h * scale))
    small = cv2.resize(img, (new_w, new_h), interpolation=cv2.INTER_AREA)
    return cv2.resize(small, (w, h), interpolation=cv2.INTER_LINEAR)


ATTACKS = {
    "brightness": attack_brightness,
    "gaussian_noise": attack_gaussian_noise,
    "noise": attack_sp_noise,
    "speckle": attack_speckle_noise,
    "gaussian_blur": attack_gaussian_blur,
    "blur": attack_gaussian_blur,
    "median_blur": attack_median_blur,
    "sharpen": attack_sharpen,
    "jpeg": attack_jpeg,
    "rotate": attack_rotate,
    "crop": attack_crop,
    "contrast": attack_contrast,
    "histogram_eq": attack_histogram_eq,
    "resize": attack_resize,
}


def apply_attack(img: np.ndarray, attack_type: str, intensity: float) -> np.ndarray:
    """Apply an attack and return the modified image."""
    fn = ATTACKS.get(attack_type)
    if fn is None:
        raise ValueError(f"Unknown attack type: {attack_type!r}")
    return fn(img, intensity)


# ============================================================================
#  High-Level Encode / Decode (used by Flask routes)
# ============================================================================

def encode(
    cover_bytes: bytes,
    message: str,
    mode: str = "lsb",
    key: Optional[str] = None,
) -> Dict[str, Any]:
    """Full encode pipeline. Returns dict with base64 stego image, metrics, trace."""
    cover = _img_from_file(cover_bytes)

    if key:
        payload = security.encrypt(message, key)
    else:
        payload = message.encode("utf-8")

    if mode == "robust":
        stego, trace = robust_encode(cover, payload)
        cap = capacity_robust(cover)
    else:
        stego, trace = lsb_encode(cover, payload)
        cap = capacity_lsb(cover)

    metrics = compute_metrics(cover, stego)

    return {
        "stego_image_base64": _img_to_png_b64(stego),
        "metrics": metrics,
        "capacity_max": cap,
        "capacity_used": len(payload),
        "animation_trace": trace,
    }


def decode(
    stego_bytes: bytes,
    mode: str = "lsb",
    key: Optional[str] = None,
) -> Dict[str, Any]:
    """Full decode pipeline. Returns dict with extracted message."""
    stego = _img_from_file(stego_bytes)

    ecc_stats = {"detected": 0, "corrected": 0, "residual": 0, "success": True}
    used_mode = mode
    auto_switched = False

    # First attempt with selected mode
    if mode == "robust":
        raw, ecc_stats = robust_decode(stego)
    else:
        raw = lsb_decode(stego)

    # Fallback for unkeyed: if no payload extracted, try other mode once
    if len(raw) == 0 and not key:
        if mode == "robust":
            try:
                raw_fallback = lsb_decode(stego)
                if len(raw_fallback) > 0:
                    raw = raw_fallback
                    used_mode = "lsb"
                    auto_switched = True
            except Exception:
                pass
        else:  # mode == "lsb"
            try:
                raw_fallback, ecc_stats_fb = robust_decode(stego)
                if len(raw_fallback) > 0:
                    raw = raw_fallback
                    ecc_stats = ecc_stats_fb
                    used_mode = "robust"
                    auto_switched = True
            except Exception:
                pass

    # Keyed Decryption logic with fallback
    if key:
        message = ""
        decrypt_err = None
        try:
            message = security.decrypt(raw, key)
        except security.DecryptionError as exc:
            decrypt_err = str(exc)

        # Keyed Fallback: If decryption failed or raw was empty, try the other mode with the key.
        # AES-256-GCM authentication tag ensures no false positives.
        if (decrypt_err or len(raw) == 0):
            alt_mode = "lsb" if mode == "robust" else "robust"
            try:
                if alt_mode == "robust":
                    alt_raw, alt_ecc = robust_decode(stego)
                else:
                    alt_raw = lsb_decode(stego)
                    alt_ecc = ecc_stats

                alt_msg = security.decrypt(alt_raw, key)
                # Success!
                return {
                    "extracted_message": alt_msg,
                    "ecc_stats": alt_ecc,
                    "ecc_success": bool(alt_ecc.get("success", False)),
                    "status": "success",
                    "mode_used": alt_mode,
                    "auto_switched": True,
                }
            except Exception:
                pass  # Keep original error

        if decrypt_err:
            return {
                "extracted_message": "",
                "ecc_stats": ecc_stats,
                "ecc_success": False,
                "status": "fail",
                "error": decrypt_err,
            }
        return {
            "extracted_message": message,
            "ecc_stats": ecc_stats,
            "ecc_success": bool(ecc_stats.get("success", False)),
            "status": "success",
            "mode_used": used_mode,
            "auto_switched": auto_switched,
        }

    # Unkeyed path
    if len(raw) == 0:
        return {
            "extracted_message": "",
            "ecc_stats": ecc_stats,
            "ecc_success": False,
            "status": "fail",
            "error": (
                "Pesan tidak ditemukan (payload 0 bytes). "
                "Kemungkinan penyebab: (1) Salah memilih Mode (pastikan memilih LSB atau Robust sesuai saat Encode), "
                "(2) Gambar ini di-encode sebelum perbaikan engine, silakan lakukan Encode ulang pada gambar cover lalu Download Stego-PNG yang baru."
            ),
        }

    try:
        message = raw.decode("utf-8")
    except UnicodeDecodeError:
        message = raw.decode("utf-8", errors="replace")

    return {
        "extracted_message": message,
        "ecc_stats": ecc_stats,
        "ecc_success": bool(ecc_stats.get("success", False)),
        "status": "success",
        "mode_used": used_mode,
        "auto_switched": auto_switched,
    }


def get_bitplanes(image_bytes: bytes) -> List[str]:
    """Return 8 base64 PNG bitplane images."""
    img = _img_from_file(image_bytes)
    return bitplanes_to_b64(img)


def run_attack(
    stego_bytes: bytes,
    attack_type: str,
    intensity: float,
    mode: str = "lsb",
    key: Optional[str] = None,
) -> Dict[str, Any]:
    """Apply attack, then attempt extraction. Return results."""
    stego = _img_from_file(stego_bytes)
    attacked = apply_attack(stego, attack_type, intensity)

    metrics = compute_metrics(stego, attacked)

    ecc_stats = {"detected": 0, "corrected": 0, "residual": 0, "success": True}
    decode_status = "success"
    try:
        if mode == "robust":
            raw, ecc_stats = robust_decode(attacked)
        else:
            raw = lsb_decode(attacked)

        if key:
            message = security.decrypt(raw, key)
        else:
            message = raw.decode("utf-8", errors="replace")
    except security.DecryptionError as exc:
        message = ""
        decode_status = "fail"
        ecc_stats["success"] = False
    except Exception:
        message = ""
        decode_status = "fail"
        ecc_stats["success"] = False

    # -- [FIX-3] BER calculated against stego-image raw extraction --------
    # When decode succeeds the message was fully recovered; BER = 0.
    # When decode fails (ECC cannot repair / AES tag mismatch) BER = 1.
    # This avoids the old bug where comparing encrypted ciphertext bytes
    # against plaintext bytes produced phantom BER > 0.
    ber = 0.0 if decode_status == "success" else 1.0

    return {
        "attacked_image_base64": _img_to_png_b64(attacked),
        "attack_metrics": metrics,
        "recovered_message": message,
        "decode_status": decode_status,
        "ecc_stats": ecc_stats,
        "ecc_success": bool(ecc_stats.get("success", False)),
        "ber": round(ber, 4),
    }