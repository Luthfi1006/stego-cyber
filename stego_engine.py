"""
stego_engine.py
===============
Core steganography engine for the Interactive Steganography & Robustness Lab.

Provides:
- LSB (Spatial Domain) encoding / decoding
- Robust DCT + ECC encoding / decoding
- AES-256-CBC encryption / decryption (optional stego-key)
- Fidelity metrics: MSE, PSNR, SSIM
- Bitplane extraction (planes 0-7)
- Attack simulation (brightness, noise, blur, jpeg, rotate, crop)
- Animation trace generation for frontend visualiser
"""

from __future__ import annotations
import base64, hashlib, io, math, struct, os
from typing import Optional, Tuple, List, Dict, Any

import cv2
import numpy as np
from PIL import Image
from scipy.fft import dctn, idctn
from skimage.metrics import structural_similarity as ssim_metric
from reedsolo import RSCodec

from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad

# ---------------------------------------------------------------------------
#  Constants
# ---------------------------------------------------------------------------
HEADER_BITS = 32          # 4 bytes = uint32 message length in bytes
DELIMITER = b"\x00\x00\x00\x00"   # safety delimiter after payload
RS_NSYM = 50              # Reed-Solomon redundancy symbols (robust mode)
DCT_BLOCK = 8
# Mid-frequency zigzag indices inside an 8x8 DCT block (positions 9-30)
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
MID_FREQ_INDICES = _ZIGZAG_ORDER[9:30]  # 21 coefficients per block
DCT_EMBED_STRENGTH = 25.0  # quantisation step for robust embedding


# ============================================================================
#  AES Encryption Helpers
# ============================================================================

def _derive_key(password: str) -> bytes:
    """Derive a 32-byte AES key from a user password via SHA-256."""
    return hashlib.sha256(password.encode("utf-8")).digest()


def aes_encrypt(plaintext: str, password: str) -> bytes:
    """Encrypt *plaintext* with AES-256-CBC using *password*.

    Returns ``iv (16 bytes) || ciphertext``.
    """
    key = _derive_key(password)
    iv = os.urandom(16)
    cipher = AES.new(key, AES.MODE_CBC, iv)
    ct = cipher.encrypt(pad(plaintext.encode("utf-8"), AES.block_size))
    return iv + ct


def aes_decrypt(data: bytes, password: str) -> str:
    """Decrypt data produced by :func:`aes_encrypt`."""
    key = _derive_key(password)
    iv, ct = data[:16], data[16:]
    cipher = AES.new(key, AES.MODE_CBC, iv)
    return unpad(cipher.decrypt(ct), AES.block_size).decode("utf-8")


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
    return _ensure_rgb(img)


def _img_to_png_b64(img_rgb: np.ndarray) -> str:
    """Encode RGB numpy array to base64 PNG string."""
    img_bgr = cv2.cvtColor(img_rgb, cv2.COLOR_RGB2BGR)
    ok, buf = cv2.imencode(".png", img_bgr)
    if not ok:
        raise RuntimeError("PNG encoding failed.")
    return base64.b64encode(buf.tobytes()).decode("ascii")


# ============================================================================
#  Capacity Calculator
# ============================================================================

def capacity_lsb(img: np.ndarray) -> int:
    """Max embeddable bytes in LSB mode (1 bit per channel, 3 channels)."""
    h, w = img.shape[:2]
    total_bits = h * w * 3  # 1 bit per channel
    overhead_bits = HEADER_BITS + len(DELIMITER) * 8
    return max(0, (total_bits - overhead_bits) // 8)


def capacity_robust(img: np.ndarray) -> int:
    """Max embeddable *payload* bytes in robust DCT+ECC mode.

    Accounts for exact Reed-Solomon overhead (ceil(payload/rs_data)*nsym)."""
    h, w = img.shape[:2]
    num_blocks_h = h // DCT_BLOCK
    num_blocks_w = w // DCT_BLOCK
    total_coeff = num_blocks_h * num_blocks_w * len(MID_FREQ_INDICES)
    avail_bytes_for_rs = (total_coeff - HEADER_BITS) // 8
    if avail_bytes_for_rs <= 0:
        return 0

    rs_data = 255 - RS_NSYM
    max_payload = 0
    # k = number of RS chunks
    for k in range(1, avail_bytes_for_rs // rs_data + 2):
        # max payload bytes that fit in k chunks
        max_in_k_chunks = k * rs_data
        rs_overhead = k * RS_NSYM
        # payload + overhead <= avail_bytes_for_rs
        # => payload <= avail_bytes_for_rs - rs_overhead
        payload_candidate = min(max_in_k_chunks, avail_bytes_for_rs - rs_overhead)
        if payload_candidate > max_payload:
            max_payload = payload_candidate
    return max_payload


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

    # Build bitstream: [32-bit length header] + [payload bits] + [delimiter bits]
    header = struct.pack(">I", len(payload_bytes))
    bitstream = _bytes_to_bits(header) + _bytes_to_bits(payload_bytes) + _bytes_to_bits(DELIMITER)

    # --- Animation Trace (sample first few pixels) ---
    trace = _build_trace(img, payload_bytes, bitstream, trace_chars, trace_pixels)

    # Embed
    flat = img.reshape(-1)  # flatten to 1-D (R0, G0, B0, R1, G1, B1, ...)
    for idx, bit in enumerate(bitstream):
        flat[idx] = (int(flat[idx]) & 0xFE) | bit
    img = flat.reshape(h, w, c)

    return img, trace


def lsb_decode(stego: np.ndarray) -> bytes:
    """Extract hidden payload from an LSB-encoded *stego* image."""
    flat = stego.reshape(-1)

    # Read 32-bit header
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

_rs = RSCodec(RS_NSYM)


def robust_encode(
    cover: np.ndarray,
    payload_bytes: bytes,
    *,
    trace_chars: int = 3,
    trace_pixels: int = 8,
) -> Tuple[np.ndarray, Dict[str, Any]]:
    """Embed *payload_bytes* using DCT mid-frequency coefficients + RS ECC."""
    img = cover.copy().astype(np.float64)
    h, w, _ = img.shape

    max_bytes = capacity_robust(cover)
    if len(payload_bytes) > max_bytes:
        raise ValueError(
            f"Payload too large ({len(payload_bytes)} bytes). "
            f"Max robust capacity: {max_bytes} bytes."
        )

    # RS-encode payload
    rs_encoded = bytes(_rs.encode(payload_bytes))

    # Build bitstream with 32-bit length header (of original payload length)
    header = struct.pack(">I", len(payload_bytes))
    bitstream = _bytes_to_bits(header) + _bytes_to_bits(rs_encoded)

    # Guard: ensure bitstream fits in available coefficients
    num_bh = h // DCT_BLOCK
    num_bw = w // DCT_BLOCK
    total_coeff = num_bh * num_bw * len(MID_FREQ_INDICES)
    if len(bitstream) > total_coeff:
        raise ValueError(
            f"Bitstream ({len(bitstream)} bits) exceeds available DCT coefficients ({total_coeff})."
        )

    # Convert to YCrCb
    ycrcb = cv2.cvtColor(img.astype(np.uint8), cv2.COLOR_RGB2YCrCb).astype(np.float64)
    Y = ycrcb[:, :, 0]

    bit_idx = 0

    for brow in range(num_bh):
        for bcol in range(num_bw):
            if bit_idx >= len(bitstream):
                break
            r0 = brow * DCT_BLOCK
            c0 = bcol * DCT_BLOCK
            block = Y[r0:r0+DCT_BLOCK, c0:c0+DCT_BLOCK].copy()
            dct_block = dctn(block, type=2, norm="ortho")

            for (zr, zc) in MID_FREQ_INDICES:
                if bit_idx >= len(bitstream):
                    break
                coeff = dct_block[zr, zc]
                bit = bitstream[bit_idx]
                # Quantisation-based embedding
                quantised = DCT_EMBED_STRENGTH * (round(coeff / DCT_EMBED_STRENGTH))
                if bit == 1:
                    dct_block[zr, zc] = quantised + DCT_EMBED_STRENGTH / 4
                else:
                    dct_block[zr, zc] = quantised - DCT_EMBED_STRENGTH / 4
                bit_idx += 1

            Y[r0:r0+DCT_BLOCK, c0:c0+DCT_BLOCK] = idctn(dct_block, type=2, norm="ortho")

    ycrcb[:, :, 0] = Y
    stego = cv2.cvtColor(np.clip(ycrcb, 0, 255).astype(np.uint8), cv2.COLOR_YCrCb2RGB)

    # Trace (use spatial view for animation purposes)
    trace_bits = _bytes_to_bits(header) + _bytes_to_bits(payload_bytes[:trace_chars])
    trace = _build_trace(cover, payload_bytes, trace_bits, trace_chars, trace_pixels, mode="robust")

    return stego, trace


def robust_decode(stego: np.ndarray) -> Tuple[bytes, bool]:
    """Extract hidden payload from a DCT+ECC encoded *stego* image.

    Returns ``(payload_bytes, ecc_success)``.
    """
    img = stego.copy().astype(np.float64)
    h, w, _ = img.shape

    ycrcb = cv2.cvtColor(img.astype(np.uint8), cv2.COLOR_RGB2YCrCb).astype(np.float64)
    Y = ycrcb[:, :, 0]

    num_bh = h // DCT_BLOCK
    num_bw = w // DCT_BLOCK

    # First pass: extract all available bits
    all_bits: List[int] = []
    for brow in range(num_bh):
        for bcol in range(num_bw):
            r0 = brow * DCT_BLOCK
            c0 = bcol * DCT_BLOCK
            block = Y[r0:r0+DCT_BLOCK, c0:c0+DCT_BLOCK].copy()
            dct_block = dctn(block, type=2, norm="ortho")
            for (zr, zc) in MID_FREQ_INDICES:
                coeff = dct_block[zr, zc]
                quantised = DCT_EMBED_STRENGTH * round(coeff / DCT_EMBED_STRENGTH)
                diff = coeff - quantised
                all_bits.append(1 if diff >= 0 else 0)

    if len(all_bits) < HEADER_BITS:
        raise ValueError("Image too small to contain a robust payload header.")

    # Read header
    header_bits = all_bits[:HEADER_BITS]
    orig_len = struct.unpack(">I", _bits_to_bytes(header_bits))[0]

    if orig_len == 0:
        return b"", True

    rs_encoded_len = orig_len + RS_NSYM  # RS adds nsym bytes
    total_bits_needed = HEADER_BITS + rs_encoded_len * 8
    if total_bits_needed > len(all_bits):
        raise ValueError("Not enough data bits in image for the declared payload length.")

    rs_bits = all_bits[HEADER_BITS:total_bits_needed]
    rs_bytes = _bits_to_bytes(rs_bits)

    # RS decode
    ecc_ok = True
    try:
        decoded = bytes(_rs.decode(rs_bytes))
    except Exception:
        # ECC failed — return raw data (strip RS symbols) and flag failure
        decoded = rs_bytes[:orig_len]
        ecc_ok = False

    return decoded, ecc_ok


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

    for i in range(min(n_pixels * 3, len(bitstream))):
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
    # channel_axis=-1 for multi-channel
    return float(
        ssim_metric(cover, stego, channel_axis=-1, data_range=255)
    )


def compute_metrics(cover: np.ndarray, stego: np.ndarray) -> Dict[str, float]:
    return {
        "mse": round(compute_mse(cover, stego), 6),
        "psnr": round(compute_psnr(cover, stego), 4),
        "ssim": round(compute_ssim(cover, stego), 6),
    }


# ============================================================================
#  Bitplane Extraction
# ============================================================================

def extract_bitplanes(img: np.ndarray) -> List[np.ndarray]:
    """Return 8 binary images for bitplanes 0 (LSB) through 7 (MSB).

    Each returned array has shape (H, W) with values 0 or 255.
    """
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


def attack_noise(img: np.ndarray, amount: float = 0.02) -> np.ndarray:
    """Salt & pepper noise. *amount* = fraction of pixels affected."""
    out = img.copy()
    h, w, c = out.shape
    n = int(h * w * amount)
    # Salt
    coords = (np.random.randint(0, h, n), np.random.randint(0, w, n))
    out[coords[0], coords[1]] = 255
    # Pepper
    coords = (np.random.randint(0, h, n), np.random.randint(0, w, n))
    out[coords[0], coords[1]] = 0
    return out


def attack_blur(img: np.ndarray, sigma: float = 1.0) -> np.ndarray:
    """Gaussian blur with given *sigma*."""
    ksize = int(sigma * 6) | 1  # ensure odd
    ksize = max(ksize, 3)
    return cv2.GaussianBlur(img, (ksize, ksize), sigma)


def attack_jpeg(img: np.ndarray, quality: int = 50) -> np.ndarray:
    """Simulate JPEG compression at the given *quality* (1-100)."""
    img_bgr = cv2.cvtColor(img, cv2.COLOR_RGB2BGR)
    encode_params = [int(cv2.IMWRITE_JPEG_QUALITY), quality]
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


ATTACKS = {
    "brightness": attack_brightness,
    "noise": attack_noise,
    "blur": attack_blur,
    "jpeg": attack_jpeg,
    "rotate": attack_rotate,
    "crop": attack_crop,
}


def apply_attack(
    img: np.ndarray,
    attack_type: str,
    intensity: float,
) -> np.ndarray:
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

    # Optional AES encryption
    if key:
        payload = aes_encrypt(message, key)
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

    ecc_ok = True
    if mode == "robust":
        raw, ecc_ok = robust_decode(stego)
    else:
        raw = lsb_decode(stego)

    if key:
        try:
            message = aes_decrypt(raw, key)
        except Exception as exc:
            return {
                "extracted_message": "",
                "ecc_success": ecc_ok,
                "error": f"Decryption failed: {exc}",
            }
    else:
        message = raw.decode("utf-8", errors="replace")

    return {
        "extracted_message": message,
        "ecc_success": ecc_ok,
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

    # Metrics between original stego and attacked version
    metrics = compute_metrics(stego, attacked)

    # Attempt extraction
    ecc_ok = True
    try:
        if mode == "robust":
            raw, ecc_ok = robust_decode(attacked)
        else:
            raw = lsb_decode(attacked)

        if key:
            message = aes_decrypt(raw, key)
        else:
            message = raw.decode("utf-8", errors="replace")
    except Exception as exc:
        message = ""
        ecc_ok = False

    return {
        "attacked_image_base64": _img_to_png_b64(attacked),
        "attack_metrics": metrics,
        "recovered_message": message,
        "ecc_success": ecc_ok,
    }
