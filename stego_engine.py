"""
stego_engine.py
===============
Core steganography engine for the Interactive Image Steganography &
Robustness Lab (v3.0).

Changes from v2.0
------------------
* **Robust wire-format v2** — the DCT header is now a framed
  ``magic 'RB' | flags | uint32 length | crc8`` block (repeated HEADER_REP×),
  mirroring the LSB header so that "no robust payload" is detected by a magic
  + CRC check rather than only the length sanity bound.  Robust payloads
  embedded with a Stego-Key are now *keyed-scattered* (key-derived permutation
  of the coefficient pool), making the key a real embedding secret in both
  domains.  Old (v1) robust payloads — header without magic/CRC — are no
  longer extractable; re-encode them.  LSB payloads are unchanged.
* **8-bit normalization** — 16-bit PNG/WEBP covers are safely rescaled to
  8-bit instead of being bit-truncated; other non-8-bit depths are rejected.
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
import logging
import math
import struct
import os
import zlib
from typing import Optional, Tuple, List, Dict, Any

import cv2
import numpy as np
from PIL import Image
from scipy.fft import dctn, idctn
from skimage.metrics import structural_similarity as ssim_metric
from reedsolo import RSCodec, ReedSolomonError

import security

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
#  Constants
# ---------------------------------------------------------------------------
MAX_PIXELS = 8_000_000       # 8 Megapixels safety limit against decompression bombs
MAX_UPLOAD_BYTES = 32 * 1024 * 1024

# LSB framed header: magic "SL" (2B) | flags (1B) | uint32 len (4B) | crc8 (1B)
LSB_MAGIC = b"SL"
LSB_HEADER_BYTES = 8
LSB_HEADER_BITS = LSB_HEADER_BYTES * 8
LSB_HEADER_SEED = 0x534C484420260101
LSB_DEFAULT_SEED = 0x534C444620260101
FLAG_ENCRYPTED = 0x01
FLAG_KEYED_SCATTER = 0x02
LSB_SUPPORTED_FLAGS = FLAG_ENCRYPTED | FLAG_KEYED_SCATTER

# Robust framed header (wire-format v2): magic "RB" (2B) | flags (1B) |
# uint32 len (4B) | crc8 (1B).  Mirrors the LSB header for symmetry and makes
# "no robust payload present" detection principled instead of relying only on
# the length sanity check.  Repeated HEADER_REP times, decoded by majority vote.
ROBUST_MAGIC = b"RB"
ROBUST_HEADER_BYTES = 8
ROBUST_HEADER_BITS = ROBUST_HEADER_BYTES * 8         # 64 bits
HEADER_REP = 7                                        # Repetition factor for header protection
HEADER_TOTAL_BITS = ROBUST_HEADER_BITS * HEADER_REP   # 448 bits
ROBUST_DEFAULT_SEED = 0x5242534341545442              # scatter seed when robust payload is unkeyed

RS_NSYM = 50              # Reed-Solomon redundancy symbols per RS block
RS_DATA_K = 255 - RS_NSYM # 205 data bytes per RS block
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
MID_FREQ_INDICES = _ZIGZAG_ORDER[3:18]  # 15 mid-frequency coefficients per block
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
    if not data:
        return []
    return np.unpackbits(np.frombuffer(data, dtype=np.uint8)).tolist()


def _bits_to_bytes(bits: List[int]) -> bytes:
    if not bits:
        return b""
    arr = np.asarray(bits, dtype=np.uint8) & 1
    rem = arr.size % 8
    if rem:
        arr = np.pad(arr, (0, 8 - rem))
    return np.packbits(arr).tobytes()


def _majority_vote(repeated_bits: List[int], rep: int) -> List[int]:
    """Decode *repeated_bits* using majority-vote with factor *rep*."""
    if not repeated_bits:
        return []
    arr = np.asarray(repeated_bits, dtype=np.uint8).reshape(-1, rep)
    threshold = rep // 2 + 1
    return (arr.sum(axis=1) >= threshold).astype(np.uint8).tolist()


def _interleave_repetition(bits: List[int], rep: int) -> List[int]:
    """Repeat each bit *rep* times with copies spread far apart.

    Layout: ``out[k * L + i] = bits[i]`` for ``L = len(bits)``.  Spreading the
    redundant copies across the coefficient stream means a localised
    disturbance (blur / JPEG ringing) cannot wipe out every copy of one bit,
    which is what a naive ``[b0,b0,..,b1,b1,..]`` layout suffers from.
    """
    length = len(bits)
    if length == 0 or rep <= 1:
        return list(bits)
    repeated = [0] * (length * rep)
    for i, b in enumerate(bits):
        for k in range(rep):
            repeated[k * length + i] = b
    return repeated


def _deinterleave_majority(repeated_bits: List[int], rep: int) -> List[int]:
    """Inverse of :func:`_interleave_repetition` using bit-wise majority vote."""
    arr = np.asarray(repeated_bits, dtype=np.uint8)
    if arr.size == 0 or rep <= 1:
        return arr.tolist()
    arr = arr.reshape(rep, -1)
    threshold = rep // 2 + 1
    return (arr.sum(axis=0) >= threshold).astype(np.uint8).tolist()


def _crc8(data: bytes) -> int:
    crc = 0
    for b in data:
        crc ^= b
        for _ in range(8):
            crc = ((crc << 1) ^ 0x07) & 0xFF if (crc & 0x80) else (crc << 1) & 0xFF
    return crc


def _crc4(data: bytes) -> int:
    return zlib.crc32(data) & 0x0F


def _skip_positions(raw_indices: np.ndarray, sorted_excluded: np.ndarray) -> np.ndarray:
    out = raw_indices.astype(np.int64).copy()
    for exc in sorted_excluded:
        out[out >= exc] += 1
    return out


def _lsb_header_positions(total_channels: int) -> np.ndarray:
    if total_channels < LSB_HEADER_BITS:
        raise ValueError("Image too small to hold LSB header.")
    rng = np.random.default_rng(LSB_HEADER_SEED)
    return rng.choice(total_channels, size=LSB_HEADER_BITS, replace=False)


def _lsb_payload_positions(
    total_channels: int,
    header_pos: np.ndarray,
    bit_count: int,
    seed_key: Optional[str] = None,
) -> np.ndarray:
    if bit_count <= 0:
        return np.empty(0, dtype=np.int64)
    available = total_channels - header_pos.size
    if bit_count > available:
        raise ValueError("Payload exceeds available LSB channels.")
    seed = security.derive_scatter_seed(seed_key, domain="lsb") if seed_key else LSB_DEFAULT_SEED
    rng = np.random.default_rng(seed)
    raw_pos = rng.choice(available, size=bit_count, replace=False)
    return _skip_positions(raw_pos, np.sort(header_pos))


def _pack_lsb_header(payload_len: int, flags: int) -> bytes:
    body = struct.pack(">2sBI", LSB_MAGIC, flags & 0xFF, payload_len)
    return body + bytes([_crc8(body)])


def _unpack_lsb_header(hdr_bytes: bytes) -> Optional[Tuple[int, int]]:
    if len(hdr_bytes) != LSB_HEADER_BYTES:
        return None
    magic, flags, length, crc = struct.unpack(">2sBIB", hdr_bytes)
    if magic != LSB_MAGIC or crc != _crc8(hdr_bytes[:-1]) or (flags & ~LSB_SUPPORTED_FLAGS):
        return None
    return flags, length


def _pack_robust_header(payload_len: int, flags: int) -> bytes:
    body = struct.pack(">2sBI", ROBUST_MAGIC, flags & 0xFF, payload_len)
    return body + bytes([_crc8(body)])


def _unpack_robust_header(hdr_bytes: bytes) -> Optional[Tuple[int, int]]:
    if len(hdr_bytes) != ROBUST_HEADER_BYTES:
        return None
    magic, flags, length, crc = struct.unpack(">2sBIB", hdr_bytes)
    if magic != ROBUST_MAGIC or crc != _crc8(hdr_bytes[:-1]) or (flags & ~LSB_SUPPORTED_FLAGS):
        return None
    return flags, length


# ============================================================================
#  Image I/O Helpers
# ============================================================================

def _ensure_rgb(img: np.ndarray) -> np.ndarray:
    """Return an 8-bit RGB image regardless of input format / bit depth."""
    if img.dtype == np.uint16:
        # 16-bit -> 8-bit: scale by 257 (65535 == 255 * 257) so values map
        # proportionally instead of being truncated to their low byte.
        img = np.rint(img.astype(np.float64) / 257.0).clip(0, 255).astype(np.uint8)
    elif img.dtype != np.uint8:
        raise ValueError(
            "Unsupported image bit depth; please use an 8-bit PNG/JPEG/BMP/WebP."
        )
    if img.ndim == 2:
        img = cv2.cvtColor(img, cv2.COLOR_GRAY2RGB)
    elif img.shape[2] == 4:
        img = cv2.cvtColor(img, cv2.COLOR_BGRA2RGB)
    elif img.shape[2] == 3:
        img = cv2.cvtColor(img, cv2.COLOR_BGR2RGB)
    return img.astype(np.uint8)


def _img_from_file(file_bytes: bytes) -> np.ndarray:
    """Check image signature and dimensions before allocating decoded pixels."""
    if not file_bytes:
        raise ValueError("Uploaded image is empty.")
    if len(file_bytes) > MAX_UPLOAD_BYTES:
        raise ValueError("Uploaded image exceeds 32 MB safety limit.")

    try:
        with Image.open(io.BytesIO(file_bytes)) as pil_img:
            if (pil_img.format or "").upper() not in {"PNG", "JPEG", "BMP", "WEBP"}:
                raise ValueError("Unsupported image format. Allowed: PNG, JPEG, BMP, WebP.")
            width, height = pil_img.size
            if width <= 0 or height <= 0 or width * height > MAX_PIXELS:
                raise ValueError(
                    f"Image dimensions ({width}x{height}) exceed safety limit ({MAX_PIXELS:,} pixels)."
                )
            pil_img.verify()
    except Image.DecompressionBombError as exc:
        raise ValueError(f"Image exceeds safety limit ({MAX_PIXELS:,} pixels).") from exc
    except ValueError:
        raise
    except Exception as exc:
        raise ValueError("Cannot decode image file.") from exc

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
    overhead_bits = LSB_HEADER_BITS
    return max(0, (total_bits - overhead_bits) // 8)


def capacity_robust(img: np.ndarray) -> int:
    """Max embeddable *payload* bytes in robust DCT+ECC mode.

    Accounts for:
    * Header repetition coding: ROBUST_HEADER_BITS × HEADER_REP bits.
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


def is_uniform_color(img: np.ndarray) -> bool:
    """Return True if all pixel values in *img* are identical (zero variance)."""
    return int(np.ptp(img)) == 0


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
    seed_key: Optional[str] = None,
    encrypted: bool = False,
    plaintext_sample: Optional[str] = None,
    compressed: bool = False,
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

    flags = (FLAG_ENCRYPTED if encrypted else 0) | (FLAG_KEYED_SCATTER if seed_key else 0)
    header = _pack_lsb_header(len(payload_bytes), flags)
    hdr_bits = np.unpackbits(np.frombuffer(header, dtype=np.uint8))
    pay_bits = (
        np.unpackbits(np.frombuffer(payload_bytes, dtype=np.uint8))
        if payload_bytes else np.empty(0, dtype=np.uint8)
    )

    flat = img.reshape(-1)
    hdr_pos = _lsb_header_positions(flat.size)
    pay_pos = _lsb_payload_positions(flat.size, hdr_pos, pay_bits.size, seed_key=seed_key)
    all_pos = np.concatenate([hdr_pos, pay_pos])
    all_bits = np.concatenate([hdr_bits, pay_bits])

    trace = _build_trace(
        cover,
        payload_bytes,
        all_bits.tolist(),
        trace_chars,
        trace_pixels,
        mode="lsb",
        pixel_positions=all_pos,
        plaintext_sample=plaintext_sample,
        encrypted=encrypted,
        compressed=compressed,
        keyed_scatter=bool(seed_key),
        total_embedded_bits=int(all_bits.size),
    )

    flat[all_pos] = (flat[all_pos] & 0xFE) | all_bits
    img = flat.reshape(h, w, c)

    return img, trace


def _lsb_decode_with_meta(
    stego: np.ndarray,
    seed_key: Optional[str] = None,
) -> Tuple[bytes, Dict[str, Any]]:
    flat = stego.reshape(-1)
    if flat.size < LSB_HEADER_BITS:
        raise ValueError("Image too small to contain an LSB header.")

    hdr_pos = _lsb_header_positions(flat.size)
    hdr_bits = flat[hdr_pos] & 1
    hdr_bytes = np.packbits(hdr_bits).tobytes()
    parsed = _unpack_lsb_header(hdr_bytes)
    if parsed is None:
        return b"", {"valid_header": False, "encrypted": False, "keyed_scatter": False, "length": 0}

    flags, length = parsed
    meta = {
        "valid_header": True,
        "encrypted": bool(flags & FLAG_ENCRYPTED),
        "keyed_scatter": bool(flags & FLAG_KEYED_SCATTER),
        "length": length,
    }
    if length == 0:
        return b"", meta

    needed_bits = length * 8
    if needed_bits > (flat.size - LSB_HEADER_BITS):
        raise ValueError("Stego image is too small or header is corrupted.")

    use_seed = seed_key if (flags & FLAG_KEYED_SCATTER) else None
    pay_pos = _lsb_payload_positions(flat.size, hdr_pos, needed_bits, seed_key=use_seed)
    pay_bits = flat[pay_pos] & 1
    return np.packbits(pay_bits).tobytes(), meta


def lsb_decode(stego: np.ndarray, *, seed_key: Optional[str] = None) -> bytes:
    """Extract hidden payload from an LSB-encoded *stego* image."""
    data, _ = _lsb_decode_with_meta(stego, seed_key=seed_key)
    return data


# ============================================================================
#  Robust DCT + Reed-Solomon Encoding / Decoding
# ============================================================================

def robust_encode(
    cover: np.ndarray,
    payload_bytes: bytes,
    *,
    seed_key: Optional[str] = None,
    encrypted: bool = False,
    plaintext_sample: Optional[str] = None,
    compressed: bool = False,
    trace_chars: int = 3,
    trace_pixels: int = 8,
) -> Tuple[np.ndarray, Dict[str, Any]]:
    """Embed *payload_bytes* using DCT mid-frequency QIM + RS ECC.

    Wire format (v2) embedded into DCT coefficients::

        [robust header × HEADER_REP] [RS-encoded payload]

    * Header: ``magic 'RB' | flags | uint32 length | crc8`` repeated
      HEADER_REP times for majority-vote protection.
    * RS payload: ``reedsolo.RSCodec(RS_NSYM).encode(payload_bytes)``.
    * If *seed_key* is set, the RS payload bits are scattered across the
      coefficient pool with a key-derived permutation (mirrors the LSB
      keyed-scatter design).  The header always keeps fixed positions so a
      decoder can read the flags before deciding whether a key is required.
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
    flags = (FLAG_ENCRYPTED if encrypted else 0) | (FLAG_KEYED_SCATTER if seed_key else 0)
    header = _pack_robust_header(len(payload_bytes), flags)
    header_bits = _bytes_to_bits(header)
    rs_bits = _bytes_to_bits(rs_encoded)

    # Repetition coding for header (interleaved so copies survive localised noise)
    protected_header = _interleave_repetition(header_bits, HEADER_REP)

    bitstream = protected_header + rs_bits

    num_bh = h // DCT_BLOCK
    num_bw = w // DCT_BLOCK
    nz = len(MID_FREQ_INDICES)
    total_coeff = num_bh * num_bw * nz
    if len(bitstream) > total_coeff:
        raise ValueError(
            f"Bitstream ({len(bitstream)} bits) exceeds available "
            f"DCT coefficients ({total_coeff})."
        )

    # --- Map bitstream index -> flat coefficient index ---
    # Header bits occupy the first HEADER_TOTAL_BITS coefficients (fixed).
    # Payload bits occupy either the next contiguous coefficients (unkeyed) or
    # a key-derived permutation of the remaining pool (keyed scatter).
    bit_index_by_coeff = np.full(total_coeff, -1, dtype=np.int64)
    bit_index_by_coeff[:HEADER_TOTAL_BITS] = np.arange(HEADER_TOTAL_BITS)
    ks = len(rs_bits)
    if ks:
        payload_positions = _robust_payload_positions(total_coeff, ks, seed_key)
        bit_index_by_coeff[payload_positions] = np.arange(
            HEADER_TOTAL_BITS, HEADER_TOTAL_BITS + ks
        )

    # --- Embed into Y channel via QIM ---
    ycrcb = cv2.cvtColor(cover, cv2.COLOR_RGB2YCrCb).astype(np.float64)
    Y = ycrcb[:, :, 0]

    used_positions = np.flatnonzero(bit_index_by_coeff >= 0)
    blocks_to_process = int(used_positions[-1]) // nz + 1 if used_positions.size else 0
    total_blocks = num_bh * num_bw

    dct_coeffs_preview: List[Dict[str, Any]] = []
    for block_index in range(min(total_blocks, blocks_to_process)):
        brow, bcol = divmod(block_index, num_bw)
        r0, c0 = brow * DCT_BLOCK, bcol * DCT_BLOCK
        block = Y[r0:r0+DCT_BLOCK, c0:c0+DCT_BLOCK].copy()
        dct_block = dctn(block, type=2, norm="ortho")

        base = block_index * nz
        block_modified = False
        for offset, (zr, zc) in enumerate(MID_FREQ_INDICES):
            bit_pos = int(bit_index_by_coeff[base + offset])
            if bit_pos < 0:
                continue
            orig_c = float(dct_block[zr, zc])
            dct_block[zr, zc] = _qim_embed(
                orig_c, bitstream[bit_pos], DCT_EMBED_STRENGTH
            )
            block_modified = True
            if len(dct_coeffs_preview) < 8:
                dct_coeffs_preview.append({
                    "block": f"({brow},{bcol})",
                    "coord": f"({zr},{zc})",
                    "before": round(orig_c, 2),
                    "after": round(float(dct_block[zr, zc]), 2),
                    "bit": int(bitstream[bit_pos]),
                })

        if block_modified:
            y_block = idctn(dct_block, type=2, norm="ortho")
            # Prevent [0, 255] RGB clipping on white/black/bright-sky blocks by
            # shifting only the block's Y DC offset (preserves all AC QIM coeffs).
            cr_off = ycrcb[r0:r0+DCT_BLOCK, c0:c0+DCT_BLOCK, 1] - 128.0
            cb_off = ycrcb[r0:r0+DCT_BLOCK, c0:c0+DCT_BLOCK, 2] - 128.0
            dr = 1.403 * cr_off
            dg = -0.714 * cr_off - 0.344 * cb_off
            db = 1.773 * cb_off
            rgb_min = float(np.minimum(np.minimum(y_block + dr, y_block + dg), y_block + db).min())
            rgb_max = float(np.maximum(np.maximum(y_block + dr, y_block + dg), y_block + db).max())
            if (rgb_max > 254.5 or rgb_min < 0.5) and (rgb_max - rgb_min) <= 254.0:
                if rgb_max > 254.5:
                    y_block -= (rgb_max - 254.5)
                elif rgb_min < 0.5:
                    y_block += (0.5 - rgb_min)
            Y[r0:r0+DCT_BLOCK, c0:c0+DCT_BLOCK] = y_block

    ycrcb[:, :, 0] = Y
    stego = cv2.cvtColor(np.clip(np.rint(ycrcb), 0, 255).astype(np.uint8), cv2.COLOR_YCrCb2RGB)

    # --- Animation trace ---
    trace_bits = _bytes_to_bits(payload_bytes[:trace_chars])
    trace = _build_trace(
        cover,
        payload_bytes,
        trace_bits,
        trace_chars,
        trace_pixels,
        mode="robust",
        plaintext_sample=plaintext_sample,
        encrypted=encrypted,
        compressed=compressed,
        total_embedded_bits=len(bitstream),
        dct_preview={
            "delta": DCT_EMBED_STRENGTH,
            "header_rep": HEADER_REP,
            "header_total_bits": HEADER_TOTAL_BITS,
            "rs_nsym": RS_NSYM,
            "rs_encoded_bytes": len(rs_encoded),
            "num_blocks": num_bh * num_bw,
            "total_embedded_bits": len(bitstream),
            "coeffs": dct_coeffs_preview,
        },
    )

    return stego, trace


def _robust_extract_all_bits(
    stego: np.ndarray,
    max_bits: Optional[int] = None,
) -> np.ndarray:
    """Return QIM bits in raster coefficient order up to *max_bits* (or all)."""
    img = stego.copy().astype(np.float64)
    h, w, _ = img.shape
    ycrcb = cv2.cvtColor(img.astype(np.uint8), cv2.COLOR_RGB2YCrCb).astype(np.float64)
    Y = ycrcb[:, :, 0]
    num_bh = h // DCT_BLOCK
    num_bw = w // DCT_BLOCK
    nz = len(MID_FREQ_INDICES)
    total_avail = num_bh * num_bw * nz
    limit = min(total_avail, max_bits) if max_bits is not None else total_avail
    if limit <= 0:
        return np.empty(0, dtype=np.uint8)

    blocks_needed = (limit + nz - 1) // nz
    # Reshape Y into (num_bh, num_bw, DCT_BLOCK, DCT_BLOCK) and flatten block axis
    y_crop = Y[: num_bh * DCT_BLOCK, : num_bw * DCT_BLOCK]
    blocks = (
        y_crop.reshape(num_bh, DCT_BLOCK, num_bw, DCT_BLOCK)
        .transpose(0, 2, 1, 3)
        .reshape(num_bh * num_bw, DCT_BLOCK, DCT_BLOCK)[:blocks_needed]
    )
    dct_blocks = dctn(blocks, type=2, norm="ortho", axes=(-2, -1))
    rows_idx = [r for (r, _) in MID_FREQ_INDICES]
    cols_idx = [c for (_, c) in MID_FREQ_INDICES]
    coeffs = dct_blocks[:, rows_idx, cols_idx].reshape(-1)[:limit]
    # Vectorized _qim_decode: bit = round(c / (delta / 2)) & 1
    half = DCT_EMBED_STRENGTH / 2.0
    return (np.round(coeffs / half).astype(np.int64) & 1).astype(np.uint8)


def _robust_payload_positions(
    total_bits: int,
    rs_bit_count: int,
    seed_key: Optional[str],
) -> np.ndarray:
    """Flat coefficient indices carrying the RS payload bits.

    Unkeyed: the contiguous pool right after the header.  Keyed: a
    key-derived permutation of the pool (mirrors the LSB scatter design).
    """
    pool_size = total_bits - HEADER_TOTAL_BITS
    if rs_bit_count > pool_size:
        raise ValueError("Not enough data bits in image for the declared payload length.")
    if seed_key:
        seed = security.derive_scatter_seed(seed_key, domain="robust")
        perm = np.random.default_rng(seed).permutation(pool_size)[:rs_bit_count]
        return HEADER_TOTAL_BITS + perm
    return np.arange(HEADER_TOTAL_BITS, HEADER_TOTAL_BITS + rs_bit_count)


def _robust_decode_with_meta(
    stego: np.ndarray,
    seed_key: Optional[str] = None,
) -> Tuple[bytes, Dict[str, Any], Dict[str, Any]]:
    h, w = stego.shape[:2]
    total_avail_bits = (h // DCT_BLOCK) * (w // DCT_BLOCK) * len(MID_FREQ_INDICES)

    meta: Dict[str, Any] = {
        "valid_header": False,
        "encrypted": False,
        "keyed_scatter": False,
        "length": 0,
        "total_bits": HEADER_TOTAL_BITS,
    }
    ecc_stats: Dict[str, Any] = {
        "detected": 0, "corrected": 0, "residual": 0, "success": True,
    }

    if total_avail_bits < HEADER_TOTAL_BITS:
        raise ValueError("Image too small to contain a robust payload header.")

    # --- Decode header first (avoids scanning entire multi-MP image unnecessarily) ---
    raw_header = _robust_extract_all_bits(stego, max_bits=HEADER_TOTAL_BITS)
    header_bits = _deinterleave_majority(raw_header.tolist(), HEADER_REP)
    header_bytes = _bits_to_bytes(header_bits)[:ROBUST_HEADER_BYTES]
    parsed = _unpack_robust_header(header_bytes)
    if parsed is None:
        return b"", ecc_stats, meta

    flags, orig_len = parsed
    meta["valid_header"] = True
    meta["encrypted"] = bool(flags & FLAG_ENCRYPTED)
    meta["keyed_scatter"] = bool(flags & FLAG_KEYED_SCATTER)
    meta["length"] = orig_len

    if orig_len == 0:
        return b"", ecc_stats, meta

    # --- Sanity check: prevent freeze / OOM from corrupted header ---
    max_possible = capacity_robust(stego)
    if orig_len > max_possible or orig_len > 10_000_000:
        meta["valid_header"] = False
        ecc_stats["success"] = False
        ecc_stats["detected"] = -1
        ecc_stats["residual"] = -1
        raise ValueError(
            f"Corrupted header: declared payload length {orig_len} bytes "
            f"exceeds maximum capacity {max_possible} bytes."
        )

    # --- Locate and decode the RS-encoded payload ---
    num_blocks = math.ceil(orig_len / RS_DATA_K)
    rs_encoded_len = orig_len + num_blocks * RS_NSYM
    rs_bit_count = rs_encoded_len * 8
    meta["total_bits"] = HEADER_TOTAL_BITS + rs_bit_count

    if meta["keyed_scatter"] and not seed_key:
        # Header is intact but the payload positions require the Stego-Key.
        return b"", ecc_stats, meta

    positions = _robust_payload_positions(
        total_avail_bits, rs_bit_count, seed_key if meta["keyed_scatter"] else None
    )
    max_needed_bits = int(positions.max()) + 1 if positions.size else HEADER_TOTAL_BITS
    all_bits = _robust_extract_all_bits(stego, max_bits=max_needed_bits)
    rs_bytes = _bits_to_bytes(all_bits[positions].tolist())

    try:
        decoded_tuple = _rs.decode(rs_bytes)
        decoded = bytes(decoded_tuple[0])
        errata_positions = decoded_tuple[2]
        num_errors = len(errata_positions) if errata_positions else 0
        ecc_stats["detected"] = num_errors
        ecc_stats["corrected"] = num_errors
        ecc_stats["residual"] = 0
        ecc_stats["success"] = True
        meta["valid_header"] = True
        meta["encrypted"] = decoded.startswith(security.V2_MAGIC)
        meta["length"] = len(decoded)
    except ReedSolomonError:
        raw_chunks = []
        offset = 0
        remaining = orig_len
        while remaining > 0 and offset < len(rs_bytes):
            data_len = min(RS_DATA_K, remaining)
            raw_chunks.append(rs_bytes[offset:offset + data_len])
            offset += data_len + RS_NSYM
            remaining -= data_len
        decoded = b"".join(raw_chunks)
        ecc_stats["detected"] = -1
        ecc_stats["corrected"] = 0
        ecc_stats["residual"] = -1
        ecc_stats["success"] = False
        meta["valid_header"] = False

    return decoded, ecc_stats, meta


def robust_decode(
    stego: np.ndarray,
    *,
    seed_key: Optional[str] = None,
) -> Tuple[bytes, Dict[str, Any]]:
    """Extract hidden payload from a DCT+QIM+ECC encoded *stego* image."""
    decoded, ecc_stats, _ = _robust_decode_with_meta(stego, seed_key=seed_key)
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
    *,
    pixel_positions: Optional[np.ndarray] = None,
    plaintext_sample: Optional[str] = None,
    encrypted: bool = False,
    compressed: bool = False,
    keyed_scatter: bool = False,
    total_embedded_bits: Optional[int] = None,
    dct_preview: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Construct animation data for the frontend visualiser."""
    if plaintext_sample is not None:
        sample_text = plaintext_sample[:n_chars]
        sample_bits = _bytes_to_bits(sample_text.encode("utf-8")[:n_chars])
    else:
        sample_text = payload_bytes[:n_chars].decode("utf-8", errors="replace")
        sample_bits = bitstream[:n_chars * 8]

    ciphertext_bits = _bytes_to_bits(payload_bytes[:n_chars]) if encrypted else []
    flat = cover.reshape(-1)
    h, w = cover.shape[:2]

    original_pixels: List[Dict[str, Any]] = []
    modified_pixels: List[Dict[str, Any]] = []

    if pixel_positions is None:
        positions = np.arange(min(n_pixels * 3, len(bitstream), flat.size), dtype=np.int64)
    else:
        limit = min(n_pixels * 3, len(bitstream), int(pixel_positions.size))
        positions = pixel_positions[:limit]

    for idx_in_stream, flat_idx in enumerate(positions):
        flat_int = int(flat_idx)
        px_idx = flat_int // 3
        row = px_idx // w
        col = px_idx % w
        ch = ["R", "G", "B"][flat_int % 3]
        orig_val = int(flat[flat_int])
        bit = int(bitstream[idx_in_stream]) & 1
        mod_val = (orig_val & 0xFE) | bit
        orig_bin = format(orig_val, "08b")
        mod_bin = format(mod_val, "08b")
        original_pixels.append({
            "pixel": px_idx,
            "row": row,
            "col": col,
            "channel": ch,
            "value": orig_val,
            "binary": orig_bin,
        })
        modified_pixels.append({
            "pixel": px_idx,
            "row": row,
            "col": col,
            "channel": ch,
            "orig_value": orig_val,
            "orig_binary": orig_bin,
            "value": mod_val,
            "binary": mod_bin,
            "embedded_bit": bit,
            "changed": orig_val != mod_val,
        })

    return {
        "mode": mode,
        "encrypted": encrypted,
        "compressed": compressed,
        "keyed_scatter": keyed_scatter,
        "payload_bytes_len": len(payload_bytes),
        "total_embedded_bits": total_embedded_bits if total_embedded_bits is not None else len(bitstream),
        "sample_text": sample_text,
        "ciphertext_hex": payload_bytes[:16].hex() if encrypted else "",
        "ciphertext_bits": ciphertext_bits,
        "sample_bits": sample_bits,
        "original_pixels": original_pixels,
        "modified_pixels": modified_pixels,
        "dct_preview": dct_preview,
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


def compute_residual_heatmap_b64(cover: np.ndarray, stego: np.ndarray, gain: int = 25) -> Tuple[str, int, float]:
    """Generate 25x amplified Inferno difference map between cover and stego."""
    diff = np.abs(cover.astype(np.int16) - stego.astype(np.int16))
    mag = np.max(diff, axis=2)
    changed_pixels = int(np.count_nonzero(mag))
    total_pixels = int(mag.size)
    changed_pct = round((changed_pixels / total_pixels) * 100.0, 2) if total_pixels else 0.0
    scaled = np.clip(mag * gain, 0, 255).astype(np.uint8)
    bgr_map = cv2.applyColorMap(scaled, cv2.COLORMAP_INFERNO)
    rgb_map = cv2.cvtColor(bgr_map, cv2.COLOR_BGR2RGB)
    return _img_to_png_b64(rgb_map), changed_pixels, changed_pct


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

def extract_bitplanes(img: np.ndarray, channel: str = "luma") -> List[np.ndarray]:
    """Return 8 binary images for bitplanes 0 (LSB) through 7 (MSB)."""
    ch = (channel or "luma").lower()
    if ch == "r":
        source = img[:, :, 0]
    elif ch == "g":
        source = img[:, :, 1]
    elif ch == "b":
        source = img[:, :, 2]
    elif ch == "luma":
        source = cv2.cvtColor(img, cv2.COLOR_RGB2GRAY)
    else:
        raise ValueError(f"Unsupported bitplane channel: {channel!r}. Use luma, r, g, or b.")

    planes: List[np.ndarray] = []
    for bit in range(8):
        plane = ((source >> bit) & 1) * 255
        planes.append(plane.astype(np.uint8))
    return planes


def bitplanes_to_b64(img: np.ndarray, channel: str = "luma") -> List[str]:
    """Return list of 8 base64-encoded PNG strings for each bitplane."""
    planes = extract_bitplanes(img, channel=channel)
    result: List[str] = []
    for plane in planes:
        ok, buf = cv2.imencode(".png", plane)
        if not ok:
            raise RuntimeError("Bitplane PNG encoding failed.")
        result.append(base64.b64encode(buf.tobytes()).decode("ascii"))
    return result


# ============================================================================
#  Attack Simulation (Robustness Lab)
# ============================================================================

def attack_brightness(img: np.ndarray, delta: float) -> np.ndarray:
    """Adjust brightness by *delta* (can be negative)."""
    return np.clip(img.astype(np.float64) + delta, 0, 255).astype(np.uint8)


def attack_gaussian_noise(
    img: np.ndarray,
    sigma: float = 10.0,
    rng: Optional[np.random.Generator] = None,
) -> np.ndarray:
    """Add Gaussian noise with standard deviation *sigma*."""
    gen = rng if rng is not None else np.random.default_rng()
    noise = gen.normal(0, sigma, img.shape)
    return np.clip(img.astype(np.float64) + noise, 0, 255).astype(np.uint8)


def attack_sp_noise(
    img: np.ndarray,
    amount: float = 0.02,
    rng: Optional[np.random.Generator] = None,
) -> np.ndarray:
    """Salt & pepper noise. *amount* = fraction of pixels affected."""
    out = img.copy()
    h, w, c = out.shape
    n = int(h * w * amount)
    if n <= 0:
        return out
    gen = rng if rng is not None else np.random.default_rng()
    coords_salt = (gen.integers(0, h, size=n), gen.integers(0, w, size=n))
    out[coords_salt[0], coords_salt[1]] = 255
    coords_pepper = (gen.integers(0, h, size=n), gen.integers(0, w, size=n))
    out[coords_pepper[0], coords_pepper[1]] = 0
    return out


def attack_speckle_noise(
    img: np.ndarray,
    var: float = 0.04,
    rng: Optional[np.random.Generator] = None,
) -> np.ndarray:
    """Multiplicative speckle noise."""
    gen = rng if rng is not None else np.random.default_rng()
    noise = gen.standard_normal(img.shape) * np.sqrt(var)
    return np.clip(img.astype(np.float64) * (1 + noise), 0, 255).astype(np.uint8)


def attack_gaussian_blur(img: np.ndarray, sigma: float = 1.0) -> np.ndarray:
    """Gaussian blur with given *sigma*."""
    if sigma <= 0:
        return img.copy()
    ksize = min(91, max(int(sigma * 6) | 1, 3))
    return cv2.GaussianBlur(img, (ksize, ksize), sigma)


def attack_median_blur(img: np.ndarray, ksize: float = 3.0) -> np.ndarray:
    """Median blur with kernel *ksize* (rounded to nearest odd integer)."""
    k = min(21, max(3, int(ksize)))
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
    encode_params = [int(cv2.IMWRITE_JPEG_QUALITY), int(np.clip(round(quality), 1, 100))]
    ok, buf = cv2.imencode(".jpg", img_bgr, encode_params)
    if not ok:
        raise RuntimeError("JPEG compression simulation failed.")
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
    dh = min(int(h * fraction), max(0, (h - 2) // 2))
    dw = min(int(w * fraction), max(0, (w - 2) // 2))
    if dh == 0 and dw == 0:
        return img.copy()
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


def apply_attack(
    img: np.ndarray,
    attack_type: str,
    intensity: float,
    rng: Optional[np.random.Generator] = None,
) -> np.ndarray:
    """Apply an attack and return the modified image."""
    fn = ATTACKS.get(attack_type)
    if fn is None:
        raise ValueError(f"Unknown attack type: {attack_type!r}")
    if not math.isfinite(float(intensity)):
        raise ValueError("Attack intensity must be finite.")
    bounds = {
        "brightness": (-255, 255), "gaussian_noise": (0, 100), "noise": (0, 0.5),
        "speckle": (0, 1), "gaussian_blur": (0, 15), "blur": (0, 15),
        "median_blur": (3, 21), "sharpen": (0, 10), "jpeg": (1, 100),
        "rotate": (-180, 180), "crop": (0, 0.45), "contrast": (0.1, 5),
        "histogram_eq": (0, 10), "resize": (0.05, 2),
    }
    low, high = bounds[attack_type]
    clipped = float(np.clip(float(intensity), low, high))
    if attack_type in {"gaussian_noise", "noise", "speckle"}:
        return fn(img, clipped, rng=rng)
    return fn(img, clipped)


# ============================================================================
#  High-Level Encode / Decode (used by Flask routes)
# ============================================================================

def _decrypt_payload(raw: bytes, key: str, mode: str) -> str:
    """Decrypt v2 envelope with domain-bound AAD, or legacy v1 blob without AAD."""
    if raw.startswith(security.V2_MAGIC):
        return security.decrypt(raw, key, aad=f"stegolab:{mode}:v2".encode("ascii"))
    return security.decrypt(raw, key)


def _assert_robust_roundtrip(stego: np.ndarray, payload: bytes, key: Optional[str]) -> None:
    """Verify that *payload* can be recovered from the freshly written *stego*.

    Robust (DCT+QIM) embedding can be silently wiped out by [0,255] clipping on
    covers that mix pure black and pure white pixels inside the same DCT block
    (line art, logos, sharp checkerboards, high-contrast graphics).  Without
    this check ``encode`` returns a perfectly ordinary-looking PNG that can
    never be decoded, so the failure only surfaces later as
    "Valid hidden payload not found".  Reading the image back costs little and
    turns that silent data loss into an explicit, actionable error.
    """
    try:
        recovered, _ecc, meta = _robust_decode_with_meta(stego, seed_key=key)
    except Exception as exc:  # noqa: BLE001 - any decode failure means unreadable
        logger.debug("Robust self-check raised: %s", exc)
        recovered, meta = b"", {"valid_header": False}

    if not meta.get("valid_header") or recovered != payload:
        raise ValueError(
            "Robust mode could not reliably hide the payload in this cover image "
            "(the written file failed its own decode self-check). This usually "
            "happens with covers dominated by pure black/white or very "
            "high-contrast areas such as line art, logos or sharp checkerboards. "
            "Try LSB mode or a cover image with smoother tones."
        )


def encode(
    cover_bytes: bytes,
    message: str,
    mode: str = "lsb",
    key: Optional[str] = None,
) -> Dict[str, Any]:
    """Full encode pipeline. Returns dict with base64 stego image, metrics, trace."""
    if mode not in {"lsb", "robust"}:
        raise ValueError("Mode must be 'lsb' or 'robust'.")
    cover = _img_from_file(cover_bytes)

    encrypted = bool(key)
    compressed = False
    if key:
        payload = security.encrypt(message, key, aad=f"stegolab:{mode}:v2".encode("ascii"))
        compressed = bool(payload.startswith(security.V2_MAGIC) and (payload[4] & security.FLAG_COMPRESSED))
    else:
        payload = message.encode("utf-8")

    if mode == "robust":
        stego, trace = robust_encode(
            cover,
            payload,
            seed_key=key,
            encrypted=encrypted,
            plaintext_sample=message,
            compressed=compressed,
        )
        # Never report success for a stego image that cannot be decoded back.
        _assert_robust_roundtrip(stego, payload, key)
        cap = capacity_robust(cover)
    else:
        stego, trace = lsb_encode(
            cover,
            payload,
            seed_key=key,
            encrypted=encrypted,
            plaintext_sample=message,
            compressed=compressed,
        )
        cap = capacity_lsb(cover)

    metrics = compute_metrics(cover, stego)
    heatmap_b64, changed_px, changed_pct = compute_residual_heatmap_b64(cover, stego)

    return {
        "stego_image_base64": _img_to_png_b64(stego),
        "heatmap_image_base64": heatmap_b64,
        "modified_pixels_count": changed_px,
        "modified_ratio_pct": changed_pct,
        "metrics": metrics,
        "capacity_max": cap,
        "capacity_used": len(payload),
        "crypto_applied": encrypted,
        "compressed": compressed,
        "mode_used": mode,
        "animation_trace": trace,
    }


def decode(
    stego_bytes: bytes,
    mode: str = "lsb",
    key: Optional[str] = None,
) -> Dict[str, Any]:
    """Full decode pipeline. Returns dict with extracted message."""
    if mode not in {"lsb", "robust"}:
        raise ValueError("Mode must be 'lsb' or 'robust'.")
    stego = _img_from_file(stego_bytes)

    ecc_stats = {"detected": 0, "corrected": 0, "residual": 0, "success": True}
    used_mode = mode
    auto_switched = False
    meta: Dict[str, Any] = {"valid_header": False, "encrypted": False}

    def _try_extract(target_mode: str) -> Tuple[bytes, Dict[str, Any], Dict[str, Any]]:
        if target_mode == "robust":
            return _robust_decode_with_meta(stego, seed_key=key)
        data_lsb, meta_lsb = _lsb_decode_with_meta(stego, seed_key=key)
        return data_lsb, {"detected": 0, "corrected": 0, "residual": 0, "success": True}, meta_lsb

    raw = b""
    primary_err: Optional[str] = None
    try:
        raw, ecc_stats, meta = _try_extract(mode)
    except Exception as exc:
        primary_err = str(exc)

    if primary_err or not meta.get("valid_header") or len(raw) == 0:
        alt_mode = "lsb" if mode == "robust" else "robust"
        try:
            alt_raw, alt_ecc, alt_meta = _try_extract(alt_mode)
            if alt_meta.get("valid_header") and len(alt_raw) > 0:
                raw = alt_raw
                ecc_stats = alt_ecc
                meta = alt_meta
                used_mode = alt_mode
                auto_switched = True
                primary_err = None
        except Exception:
            pass

    if key:
        decrypt_err: Optional[str] = None
        try:
            if primary_err or not meta.get("valid_header"):
                raise security.DecryptionError("Authentication failed: wrong password or tampered data.")
            message = _decrypt_payload(raw, key, used_mode)
            return {
                "extracted_message": message,
                "ecc_stats": ecc_stats,
                "ecc_success": bool(ecc_stats.get("success", False)),
                "encrypted": True,
                "status": "success",
                "mode_used": used_mode,
                "auto_switched": auto_switched,
            }
        except security.DecryptionError as exc:
            decrypt_err = str(exc)

        return {
            "extracted_message": "",
            "ecc_stats": ecc_stats,
            "ecc_success": False,
            "encrypted": True,
            "status": "fail",
            "mode_used": used_mode,
            "auto_switched": auto_switched,
            "error": decrypt_err or "Authentication failed: wrong password or tampered data.",
        }

    # Unkeyed path
    if meta.get("valid_header") and meta.get("encrypted"):
        return {
            "extracted_message": "",
            "ecc_stats": ecc_stats,
            "ecc_success": False,
            "encrypted": True,
            "status": "fail",
            "mode_used": used_mode,
            "auto_switched": auto_switched,
            "error": "Encrypted payload detected (AES-256-GCM). Please provide the Stego-Key to decrypt.",
        }

    if primary_err or not meta.get("valid_header") or len(raw) == 0:
        if primary_err:
            logger.debug("Decode extraction failed for mode=%s: %s", mode, primary_err)
        return {
            "extracted_message": "",
            "ecc_stats": ecc_stats,
            "ecc_success": False,
            "encrypted": False,
            "status": "fail",
            "mode_used": used_mode,
            "auto_switched": auto_switched,
            "error": "Valid hidden payload not found in this image. Ensure you uploaded the lossless Stego-PNG.",
        }

    try:
        message = raw.decode("utf-8")
    except UnicodeDecodeError:
        message = raw.decode("utf-8", errors="replace")

    return {
        "extracted_message": message,
        "ecc_stats": ecc_stats,
        "ecc_success": bool(ecc_stats.get("success", False)),
        "encrypted": False,
        "status": "success",
        "mode_used": used_mode,
        "auto_switched": auto_switched,
    }


def get_bitplanes(image_bytes: bytes, channel: str = "luma") -> List[str]:
    """Return 8 base64 PNG bitplane images."""
    img = _img_from_file(image_bytes)
    return bitplanes_to_b64(img, channel=channel)


def _measure_channel_ber(
    stego: np.ndarray,
    attacked: np.ndarray,
    mode: str,
    seed_key: Optional[str],
) -> Tuple[float, int, int]:
    """Measure raw pre-ECC bit error rate between pre-attack and post-attack stego."""
    if mode == "robust":
        total_avail = (
            (stego.shape[0] // DCT_BLOCK)
            * (stego.shape[1] // DCT_BLOCK)
            * len(MID_FREQ_INDICES)
        )
        _, _, meta = _robust_decode_with_meta(stego, seed_key=seed_key)
        if not meta.get("valid_header"):
            n_bits = min(HEADER_TOTAL_BITS, total_avail)
            pos = np.arange(n_bits)
        else:
            orig_len = int(meta.get("length", 0))
            hdr_pos = np.arange(min(HEADER_TOTAL_BITS, total_avail))
            if orig_len > 0 and (not meta.get("keyed_scatter") or seed_key):
                num_blocks = math.ceil(orig_len / RS_DATA_K)
                rs_bit_count = (orig_len + num_blocks * RS_NSYM) * 8
                pay_pos = _robust_payload_positions(
                    total_avail,
                    rs_bit_count,
                    seed_key if meta.get("keyed_scatter") else None,
                )
                pos = np.concatenate([hdr_pos, pay_pos])
            else:
                pos = hdr_pos
        if pos.size == 0:
            return 0.0, 0, 0
        max_needed = int(pos.max()) + 1
        all_ref = _robust_extract_all_bits(stego, max_bits=max_needed)
        all_att = _robust_extract_all_bits(attacked, max_bits=max_needed)
        valid_pos = pos[pos < min(int(all_ref.size), int(all_att.size))]
        total = int(valid_pos.size)
        if total == 0:
            return 0.0, 0, 0
        errors = int(np.count_nonzero(all_ref[valid_pos] != all_att[valid_pos]))
        return errors / total, errors, total

    _, meta_lsb = _lsb_decode_with_meta(stego, seed_key=seed_key)
    if not meta_lsb.get("valid_header"):
        return 0.0, 0, 0
    flat_ref = stego.reshape(-1)
    flat_att = attacked.reshape(-1)
    hdr_pos = _lsb_header_positions(flat_ref.size)
    if meta_lsb.get("keyed_scatter") and not seed_key:
        pos = hdr_pos
    else:
        use_seed = seed_key if meta_lsb.get("keyed_scatter") else None
        pay_pos = _lsb_payload_positions(
            flat_ref.size, hdr_pos, int(meta_lsb["length"]) * 8, seed_key=use_seed
        )
        pos = np.concatenate([hdr_pos, pay_pos])
    ref_bits = flat_ref[pos] & 1
    att_bits = flat_att[pos] & 1
    errors = int(np.count_nonzero(ref_bits != att_bits))
    total = int(pos.size)
    return (errors / total if total else 0.0), errors, total


def run_attack(
    stego_bytes: bytes,
    attack_type: str,
    intensity: float,
    mode: str = "lsb",
    key: Optional[str] = None,
    rng: Optional[np.random.Generator] = None,
) -> Dict[str, Any]:
    """Apply attack, then attempt extraction. Return results."""
    if mode not in {"lsb", "robust"}:
        raise ValueError("Mode must be 'lsb' or 'robust'.")
    stego = _img_from_file(stego_bytes)
    attacked = apply_attack(stego, attack_type, intensity, rng=rng)

    metrics = compute_metrics(stego, attacked)
    pixel_changed_pct = round(
        float(np.count_nonzero(np.any(stego != attacked, axis=2)))
        / float(stego.shape[0] * stego.shape[1])
        * 100.0,
        2,
    )
    image_damage_pct = round(max(0.0, (1.0 - float(metrics["ssim"])) * 100.0), 2)

    def _inspect_pre_attack(target_mode: str) -> Tuple[Optional[bytes], Dict[str, Any]]:
        try:
            if target_mode == "robust":
                r_raw, _, r_meta = _robust_decode_with_meta(stego, seed_key=key)
                return (r_raw if r_meta.get("valid_header") else None), r_meta
            l_raw, l_meta = _lsb_decode_with_meta(stego, seed_key=key)
            return (l_raw if l_meta.get("valid_header") else None), l_meta
        except Exception:
            return None, {"valid_header": False}

    effective_mode = mode
    auto_switched = False
    orig_raw, orig_meta = _inspect_pre_attack(mode)
    if not orig_meta.get("valid_header"):
        alt_mode = "robust" if mode == "lsb" else "lsb"
        alt_raw, alt_meta = _inspect_pre_attack(alt_mode)
        if alt_meta.get("valid_header"):
            effective_mode = alt_mode
            orig_raw = alt_raw
            orig_meta = alt_meta
            auto_switched = True

    pre_attack_valid = True
    pre_attack_status = "ok"
    pre_attack_error = ""
    if not orig_meta.get("valid_header"):
        pre_attack_valid = False
        pre_attack_status = "no_payload"
        pre_attack_error = (
            "Gambar yang diunggah tidak mengandung header Stego yang valid sebelum serangan "
            "(pastikan Anda mengunggah Stego-PNG lossless hasil Encode, bukan Cover asli atau JPEG)."
        )
    elif orig_meta.get("encrypted") and not key:
        pre_attack_valid = False
        pre_attack_status = "missing_key"
        pre_attack_error = (
            "Stego-PNG ini terenkripsi AES-256-GCM. Masukkan Stego-Key yang sama dengan proses Encode "
            "pada kolom Stego-Key di Lab sebelum menjalankan uji ketahanan."
        )
    elif key:
        try:
            if orig_raw is None:
                raise security.DecryptionError("Wrong Stego-Key")
            _decrypt_payload(orig_raw, key, effective_mode)
        except security.DecryptionError:
            pre_attack_valid = False
            pre_attack_status = "wrong_key"
            pre_attack_error = (
                "Stego-Key salah atau tidak cocok dengan Stego-PNG ini. Periksa kembali password Anda."
            )

    try:
        channel_ber, ch_err, ch_tot = _measure_channel_ber(stego, attacked, effective_mode, key)
    except Exception:
        channel_ber, ch_err, ch_tot = 0.0, 0, 0

    ecc_stats = {"detected": 0, "corrected": 0, "residual": 0, "success": True}
    decode_status = "success"
    error_reason = ""
    raw = b""
    try:
        if effective_mode == "robust":
            raw, ecc_stats, meta = _robust_decode_with_meta(attacked, seed_key=key)
            if not ecc_stats.get("success", False):
                raise ValueError("Reed-Solomon ECC recovery failed (residual byte errors remain).")
        else:
            raw, meta = _lsb_decode_with_meta(attacked, seed_key=key)

        if not meta.get("valid_header") or len(raw) == 0:
            raise ValueError("Payload header destroyed by attack.")
        if orig_raw is not None and raw != orig_raw:
            raise ValueError("Extracted payload corrupted by attack.")

        if key:
            message = _decrypt_payload(raw, key, effective_mode)
        elif meta.get("encrypted"):
            raise security.DecryptionError("Encrypted payload requires Stego-Key to verify recovery.")
        else:
            message = raw.decode("utf-8", errors="replace")
    except security.DecryptionError as exc:
        message = ""
        decode_status = "fail"
        ecc_stats["success"] = False
        error_reason = str(exc)
    except ValueError as exc:
        message = ""
        decode_status = "fail"
        ecc_stats["success"] = False
        msg_str = str(exc)
        if msg_str in {
            "Reed-Solomon ECC recovery failed (residual byte errors remain).",
            "Payload header destroyed by attack.",
            "Extracted payload corrupted by attack.",
        }:
            error_reason = msg_str
        else:
            logger.debug("Attack decode validation failed for mode=%s: %s", effective_mode, msg_str)
            error_reason = "Payload header destroyed by attack."
    except Exception:
        logger.exception("Unexpected attack decode failure for mode=%s", effective_mode)
        message = ""
        decode_status = "fail"
        ecc_stats["success"] = False
        error_reason = "Payload recovery failed after attack."

    if decode_status == "success":
        ber = 0.0
    elif orig_raw is not None and len(raw) > 0:
        ber = max(0.0001, compute_ber(_bytes_to_bits(orig_raw), _bytes_to_bits(raw)))
    else:
        ber = 1.0

    bit_damage_pct = round(
        (channel_ber * 100.0) if ch_tot > 0 else (ber * 100.0),
        2,
    )

    return {
        "attacked_image_base64": _img_to_png_b64(attacked),
        "attack_metrics": metrics,
        "pixel_changed_pct": pixel_changed_pct,
        "image_damage_pct": image_damage_pct,
        "bit_damage_pct": bit_damage_pct,
        "pre_attack_valid": pre_attack_valid,
        "pre_attack_status": pre_attack_status,
        "pre_attack_error": pre_attack_error,
        "recovered_message": message,
        "decode_status": decode_status,
        "error": error_reason,
        "mode_used": effective_mode,
        "auto_switched": auto_switched,
        "ecc_stats": ecc_stats,
        "ecc_success": bool(ecc_stats.get("success", False)),
        "ber": round(ber, 4),
        "channel_ber": round(channel_ber, 4),
        "channel_bit_errors": ch_err,
        "channel_total_bits": ch_tot,
    }


def run_attack_benchmark(
    cover_bytes: bytes,
    message: str,
    attack_type: str,
    intensity: float,
    key: Optional[str] = None,
) -> Dict[str, Any]:
    """Head-to-head dual-domain attack comparison: encode & attack LSB vs Robust."""
    enc_lsb = encode(cover_bytes, message, mode="lsb", key=key)
    enc_rob = encode(cover_bytes, message, mode="robust", key=key)

    stego_lsb_bytes = base64.b64decode(enc_lsb["stego_image_base64"])
    stego_rob_bytes = base64.b64decode(enc_rob["stego_image_base64"])

    bench_seed = int.from_bytes(os.urandom(8), "big")
    att_lsb = run_attack(
        stego_lsb_bytes,
        attack_type,
        intensity,
        mode="lsb",
        key=key,
        rng=np.random.default_rng(bench_seed),
    )
    att_rob = run_attack(
        stego_rob_bytes,
        attack_type,
        intensity,
        mode="robust",
        key=key,
        rng=np.random.default_rng(bench_seed),
    )

    return {
        "attack_type": attack_type,
        "intensity": intensity,
        "lsb": {
            "encode_metrics": enc_lsb["metrics"],
            **att_lsb,
        },
        "robust": {
            "encode_metrics": enc_rob["metrics"],
            **att_rob,
        },
    }
