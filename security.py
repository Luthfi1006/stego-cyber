"""
security.py
===========
Cryptographic layer for the Interactive Image Steganography & Robustness Lab.

Implements *authenticated* encryption using **AES-256-GCM** combined with
**PBKDF2-HMAC-SHA256** key derivation (key stretching). This replaces the
legacy AES-256-CBC + plain SHA-256 scheme, which lacked integrity protection
and was vulnerable to padding-oracle style attacks.

Wire format produced by :func:`encrypt`::

    salt (16 B) || nonce (12 B) || ciphertext (N B) || tag (16 B)

* ``salt``  -> random per message, fed into PBKDF2.
* ``nonce`` -> random per message, required by GCM (must never repeat).
* ``tag``   -> GCM authentication tag (constant-time verified).

The blob is self-contained: everything required to decrypt (except the
password) is embedded, so it can be hidden inside an image and later recovered
verbatim.
"""

from __future__ import annotations

import hashlib
import hmac
import math
import zlib

from Crypto.Cipher import AES
from Crypto.Hash import SHA256
from Crypto.Protocol.KDF import PBKDF2
from Crypto.Random import get_random_bytes

# ---------------------------------------------------------------------------
#  Constants (do not change without a format-version migration)
# ---------------------------------------------------------------------------
KEY_LEN = 32                       # AES-256 -> 32-byte key
SALT_LEN = 16                      # PBKDF2 salt
NONCE_LEN = 12                     # GCM standard nonce length (96-bit)
TAG_LEN = 16                       # GCM authentication tag (128-bit)
PBKDF2_ITERATIONS = 600_000       # OWASP PBKDF2-HMAC-SHA256 baseline
LEGACY_PBKDF2_ITERATIONS = 100_000

#: Total fixed bytes inside an encrypted blob that precede the ciphertext.
BLOB_HEADER_LEN = SALT_LEN + NONCE_LEN          # 28 bytes
#: Minimum possible encrypted blob length (header + tag, empty plaintext).
BLOB_MIN_LEN = BLOB_HEADER_LEN + TAG_LEN        # 44 bytes

V2_MAGIC = b"SGV2"
FLAG_COMPRESSED = 0x01
V2_PREFIX_LEN = 5
V2_HEADER_LEN = V2_PREFIX_LEN + BLOB_HEADER_LEN
V2_MIN_LEN = V2_HEADER_LEN + TAG_LEN
MAX_DECOMPRESSED_BYTES = 16 * 1024 * 1024


class DecryptionError(Exception):
    """Raised when a ciphertext fails authentication (wrong key / tampered)."""


def derive_key(
    password: str,
    salt: bytes,
    iterations: int = PBKDF2_ITERATIONS,
) -> bytes:
    """Derive a 32-byte AES key from password and salt via PBKDF2-HMAC-SHA256."""
    if not isinstance(password, str):
        raise TypeError("password must be a string")
    if not isinstance(salt, (bytes, bytearray)):
        raise TypeError("salt must be bytes")
    if len(salt) != SALT_LEN:
        raise ValueError(f"salt must be exactly {SALT_LEN} bytes")
    if iterations < 1:
        raise ValueError("iterations must be positive")
    return PBKDF2(
        password.encode("utf-8"),
        bytes(salt),
        dkLen=KEY_LEN,
        count=iterations,
        hmac_hash_module=SHA256,
    )


def encrypt(plaintext: str, password: str, *, aad: bytes = b"", compress: bool = True) -> bytes:
    """Encrypt *plaintext* with AES-256-GCM.

    Returns a self-contained blob ``salt || nonce || ciphertext || tag``.
    """
    if not isinstance(password, str):
        raise TypeError("password must be a string")
    if not isinstance(plaintext, str):
        raise TypeError("plaintext must be a string")
    if not isinstance(aad, (bytes, bytearray)):
        raise TypeError("aad must be bytes")
    if not password:
        raise ValueError("password must be a non-empty string")

    raw = plaintext.encode("utf-8")
    flags = 0
    payload = raw
    if compress and raw:
        candidate = zlib.compress(raw, level=9)
        if len(candidate) < len(raw):
            payload = candidate
            flags |= FLAG_COMPRESSED

    prefix = V2_MAGIC + bytes([flags])
    salt = get_random_bytes(SALT_LEN)
    nonce = get_random_bytes(NONCE_LEN)
    key = derive_key(password, salt)

    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce, mac_len=TAG_LEN)
    cipher.update(prefix + bytes(aad))
    ciphertext, tag = cipher.encrypt_and_digest(payload)

    return prefix + salt + nonce + ciphertext + tag


def decrypt(blob: bytes, password: str, *, aad: bytes = b"") -> str:
    """Decrypt a blob produced by :func:`encrypt`.

    Raises :class:`DecryptionError` if the password is wrong or the data has
    been tampered with (GCM tag mismatch). Never returns garbage silently.
    """
    if not isinstance(password, str):
        raise TypeError("password must be a string")
    if not password:
        raise ValueError("password must be a non-empty string")
    if not isinstance(blob, (bytes, bytearray)):
        raise TypeError("blob must be bytes")
    if not isinstance(aad, (bytes, bytearray)):
        raise TypeError("aad must be bytes")
    blob = bytes(blob)

    if blob.startswith(V2_MAGIC):
        if len(blob) < V2_MIN_LEN:
            raise DecryptionError("Blob too short for v2 envelope.")
        flags = blob[4]
        if flags & ~FLAG_COMPRESSED:
            raise DecryptionError("Unsupported envelope flags.")
        prefix = blob[:V2_PREFIX_LEN]
        salt = blob[V2_PREFIX_LEN:V2_PREFIX_LEN + SALT_LEN]
        nonce = blob[V2_PREFIX_LEN + SALT_LEN:V2_HEADER_LEN]
        ciphertext, tag = blob[V2_HEADER_LEN:-TAG_LEN], blob[-TAG_LEN:]
        key = derive_key(password, salt)
        cipher = AES.new(key, AES.MODE_GCM, nonce=nonce, mac_len=TAG_LEN)
        cipher.update(prefix + bytes(aad))
        try:
            plaintext = cipher.decrypt_and_verify(ciphertext, tag)
        except ValueError as exc:
            raise DecryptionError("Authentication failed: wrong password or tampered data.") from exc
        if flags & FLAG_COMPRESSED:
            decompressor = zlib.decompressobj()
            chunks = []
            total_out = 0
            chunk_size = 64 * 1024
            view = memoryview(plaintext)
            try:
                for offset in range(0, len(view), chunk_size):
                    chunk = view[offset:offset + chunk_size]
                    remaining = MAX_DECOMPRESSED_BYTES - total_out
                    part = decompressor.decompress(chunk, remaining + 1)
                    total_out += len(part)
                    if total_out > MAX_DECOMPRESSED_BYTES or decompressor.unconsumed_tail:
                        raise DecryptionError("Decompressed payload exceeds safety limit.")
                    if part:
                        chunks.append(part)
                    if decompressor.eof:
                        if offset + chunk_size < len(view) or decompressor.unused_data:
                            raise DecryptionError("Corrupted compressed payload.")
                        break
                if not decompressor.eof:
                    raise DecryptionError("Corrupted compressed payload.")
                remaining = MAX_DECOMPRESSED_BYTES - total_out
                tail = decompressor.flush(max(1, remaining + 1))
                total_out += len(tail)
                if total_out > MAX_DECOMPRESSED_BYTES:
                    raise DecryptionError("Decompressed payload exceeds safety limit.")
                if tail:
                    chunks.append(tail)
            except zlib.error as exc:
                raise DecryptionError("Corrupted compressed payload.") from exc
            plaintext = b"".join(chunks)
        try:
            return plaintext.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise DecryptionError("Decrypted payload is not valid UTF-8 text.") from exc

    if len(blob) < BLOB_MIN_LEN:
        raise DecryptionError(
            f"Blob too short ({len(blob)} B); minimum is {BLOB_MIN_LEN} B."
        )

    if aad:
        raise DecryptionError("Authentication failed: wrong password or tampered data.")
    salt = blob[:SALT_LEN]
    nonce = blob[SALT_LEN:BLOB_HEADER_LEN]
    tag = blob[-TAG_LEN:]
    ciphertext = blob[BLOB_HEADER_LEN:-TAG_LEN]

    key = derive_key(password, salt, iterations=LEGACY_PBKDF2_ITERATIONS)
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce, mac_len=TAG_LEN)

    try:
        plaintext = cipher.decrypt_and_verify(ciphertext, tag)
    except ValueError as exc:  # raised by pycryptodome on MAC mismatch
        raise DecryptionError(
            "Authentication failed: wrong password or tampered data."
        ) from exc

    try:
        return plaintext.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise DecryptionError("Decrypted payload is not valid UTF-8 text.") from exc


def looks_encrypted(blob: bytes) -> bool:
    """Heuristic check: does *blob* match the minimum size/header of an encrypted blob?"""
    if not isinstance(blob, (bytes, bytearray)):
        return False
    raw = bytes(blob)
    if raw.startswith(V2_MAGIC):
        return len(raw) >= V2_MIN_LEN and (raw[4] & ~FLAG_COMPRESSED) == 0
    return len(raw) >= BLOB_MIN_LEN


def crypto_overhead_bytes() -> int:
    """Maximum byte overhead added by the v2 AES-GCM envelope."""
    return V2_MIN_LEN


def derive_scatter_seed(secret: str, domain: str = "lsb") -> int:
    """Derive a deterministic 64-bit scatter seed using HMAC-SHA256."""
    if not isinstance(secret, str):
        raise TypeError("secret must be a string")
    digest = hmac.new(
        f"StegoLab-Scatter-v4:{domain}".encode(), secret.encode("utf-8"), hashlib.sha256
    ).digest()
    return int.from_bytes(digest[:8], "big")


def password_entropy_bits(password: str) -> float:
    """Estimate password entropy from its character pool and repetition density."""
    if not isinstance(password, str) or not password:
        return 0.0
    pool = 0
    pool += 26 if any("a" <= char <= "z" for char in password) else 0
    pool += 26 if any("A" <= char <= "Z" for char in password) else 0
    pool += 10 if any("0" <= char <= "9" for char in password) else 0
    pool += 33 if any(not char.isalnum() and ord(char) < 128 for char in password) else 0
    pool += 64 if any(ord(char) >= 128 for char in password) else 0
    pool = max(pool, 2)
    density = 0.5 + 0.5 * len(set(password)) / len(password)
    return round(len(password) * math.log2(pool) * density, 1)


def constant_time_compare(a: bytes, b: bytes) -> bool:
    """Constant-time byte comparison (defensive helper / test utility)."""
    return hmac.compare_digest(bytes(a), bytes(b))
