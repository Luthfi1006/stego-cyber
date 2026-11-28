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

import hmac
import os
from typing import Tuple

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
PBKDF2_ITERATIONS = 100_000        # key-stretching factor

#: Total fixed bytes inside an encrypted blob that precede the ciphertext.
BLOB_HEADER_LEN = SALT_LEN + NONCE_LEN          # 28 bytes
#: Minimum possible encrypted blob length (header + tag, empty plaintext).
BLOB_MIN_LEN = BLOB_HEADER_LEN + TAG_LEN        # 44 bytes


class DecryptionError(Exception):
    """Raised when a ciphertext fails authentication (wrong key / tampered)."""


def derive_key(
    password: str,
    salt: bytes,
    iterations: int = PBKDF2_ITERATIONS,
) -> bytes:
    if not isinstance(password, str):
        raise TypeError("password must be a string")
    """Derive a 32-byte AES key from *password* and *salt* via PBKDF2.

    PBKDF2-HMAC-SHA256 with a high iteration count slows down brute-force and
    rainbow-table attacks, unlike a bare ``SHA256(password)``.
    """
    if not isinstance(salt, (bytes, bytearray)):
        raise TypeError("salt must be bytes")
    if len(salt) != SALT_LEN:
        raise ValueError(f"salt must be exactly {SALT_LEN} bytes")
    return PBKDF2(
        password.encode("utf-8"),
        bytes(salt),
        dkLen=KEY_LEN,
        count=iterations,
        hmac_hash_module=SHA256,
    )


def encrypt(plaintext: str, password: str) -> bytes:
    """Encrypt *plaintext* with AES-256-GCM.

    Returns a self-contained blob ``salt || nonce || ciphertext || tag``.
    """
    if not isinstance(password, str):
        raise TypeError("password must be a string")
    if not password:
        raise ValueError("password must be a non-empty string")

    salt = get_random_bytes(SALT_LEN)
    nonce = get_random_bytes(NONCE_LEN)
    key = derive_key(password, salt)

    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce, mac_len=TAG_LEN)
    ciphertext, tag = cipher.encrypt_and_digest(plaintext.encode("utf-8"))

    return salt + nonce + ciphertext + tag


def decrypt(blob: bytes, password: str) -> str:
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
    blob = bytes(blob)

    if len(blob) < BLOB_MIN_LEN:
        raise DecryptionError(
            f"Blob too short ({len(blob)} B); minimum is {BLOB_MIN_LEN} B."
        )

    salt = blob[:SALT_LEN]
    nonce = blob[SALT_LEN:BLOB_HEADER_LEN]
    tag = blob[-TAG_LEN:]
    ciphertext = blob[BLOB_HEADER_LEN:-TAG_LEN]

    key = derive_key(password, salt)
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
    """Heuristic: does *blob* have the minimum length of an encrypted blob?"""
    return isinstance(blob, (bytes, bytearray)) and len(blob) >= BLOB_MIN_LEN


def constant_time_compare(a: bytes, b: bytes) -> bool:
    """Constant-time byte comparison (defensive helper / test utility)."""
    return hmac.compare_digest(bytes(a), bytes(b))
