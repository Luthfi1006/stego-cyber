"""
app.py
======
Flask server for the Interactive Steganography & Robustness Lab.

Routes
------
GET  /                 → Serve main UI (index.html)
POST /api/encode       → Encode message into cover-image
POST /api/decode       → Decode message from stego-image
POST /api/bitplanes    → Extract 8 bitplane images
POST /api/attack       → Attack stego-image then try extraction
POST /api/capacity     → Return capacity info for a cover-image
"""

import logging
import math
import os

from flask import Flask, request, jsonify, render_template
from werkzeug.exceptions import RequestEntityTooLarge
import security
import stego_engine as engine

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 32 * 1024 * 1024  # 32 MB upload limit
logger = logging.getLogger(__name__)


@app.after_request
def add_security_headers(response):
    response.headers.setdefault(
        "Content-Security-Policy",
        "default-src 'self'; "
        "script-src 'self'; "
        "style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data: blob:; "
        "font-src 'self' data:; "
        "connect-src 'self'; "
        "object-src 'none'; "
        "base-uri 'self'; "
        "frame-ancestors 'none'",
    )
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
    if request.path.startswith("/api/"):
        response.headers["Cache-Control"] = "no-store"
    return response

@app.before_request
def reject_cross_site_api_writes():
    """Reject browser-originated cross-site API writes to the local service."""
    if not request.path.startswith("/api/") or request.method not in {"POST", "PUT", "PATCH", "DELETE"}:
        return None

    fetch_site = request.headers.get("Sec-Fetch-Site", "").lower()
    if fetch_site in {"cross-site", "same-site"}:
        return _error("Cross-site API requests are not allowed.", 403)

    origin = request.headers.get("Origin")
    if origin:
        from urllib.parse import urlsplit

        parsed = urlsplit(origin)
        expected_host = request.host.lower()
        supplied_host = (parsed.netloc or "").lower()
        if parsed.scheme not in {"http", "https"} or supplied_host != expected_host:
            return _error("Cross-origin API requests are not allowed.", 403)
    return None


@app.errorhandler(413)
def request_too_large(_err):
    return _error("Uploaded request exceeds the 32 MB limit.", 413)


# ---------------------------------------------------------------------------
#  Helpers
# ---------------------------------------------------------------------------

def _error(msg: str, status: int = 400):
    return jsonify({"error": msg}), status


def _json_safe(value):
    if isinstance(value, float):
        if math.isinf(value):
            return "INF"
        if math.isnan(value):
            return 0.0
        return value
    if isinstance(value, dict):
        return {k: _json_safe(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_json_safe(v) for v in value]
    return value


_ALLOWED_MIMES = {"image/png", "image/jpeg", "image/jpg", "image/bmp",
                  "image/webp", "application/octet-stream"}
MAX_MESSAGE_BYTES = 256 * 1024
MAX_KEY_BYTES = 1024


def _get_message(empty_error: str = "Message cannot be empty.") -> str:
    message = request.form.get("message", "")
    if not message:
        raise ValueError(empty_error)
    if len(message.encode("utf-8")) > MAX_MESSAGE_BYTES:
        raise ValueError("Message exceeds the 256 KB maximum length.")
    return message


def _get_key():
    key = request.form.get("key", "") or None
    if key is not None and len(key.encode("utf-8")) > MAX_KEY_BYTES:
        raise ValueError("Stego-Key exceeds the 1024-byte maximum length.")
    return key

def _get_file(field: str = "image") -> bytes:
    """Read uploaded file bytes; validate presence and MIME type."""
    f = request.files.get(field)
    if f is None:
        raise ValueError(f"Missing file field \'{field}\'.")
    if f.mimetype and f.mimetype.lower() not in _ALLOWED_MIMES:
        raise ValueError(
            f"Unsupported file type: {f.mimetype}. "
            "Allowed: PNG, JPEG, BMP, WebP."
        )
    data = f.read()
    if not data:
        raise ValueError("Uploaded file is empty.")
    return data


def _get_mode() -> str:
    mode = request.form.get("mode", "lsb").lower()
    if mode not in {"lsb", "robust"}:
        raise ValueError("Mode must be 'lsb' or 'robust'.")
    return mode


# ---------------------------------------------------------------------------
#  Routes
# ---------------------------------------------------------------------------

@app.route("/")
def index():
    return render_template("index.html")


@app.route("/api/capacity", methods=["POST"])
def api_capacity():
    """Return max capacity for a given cover image and mode."""
    try:
        img_bytes = _get_file()
        mode = _get_mode()
        img = engine._img_from_file(img_bytes)
        h, w = img.shape[:2]
        lsb_cap = engine.capacity_lsb(img)
        robust_cap = engine.capacity_robust(img)
        cap = robust_cap if mode == "robust" else lsb_cap
        uniform = engine.is_uniform_color(img)
        return jsonify({
            "capacity_bytes": cap,
            "lsb_capacity_bytes": lsb_cap,
            "robust_capacity_bytes": robust_cap,
            "crypto_overhead_bytes": security.crypto_overhead_bytes(),
            "image_width": w,
            "image_height": h,
            "total_pixels": w * h,
            "is_uniform_color": uniform,
            "mode": mode,
        })
    except RequestEntityTooLarge:
        raise
    except ValueError as exc:
        return _error(str(exc))
    except Exception:
        logger.exception("Capacity request failed")
        return _error("Unable to process image.", 500)


@app.route("/api/encode", methods=["POST"])
def api_encode():
    """Encode a message into a cover image."""
    try:
        img_bytes = _get_file()
        message = _get_message("Message cannot be empty.")
        key = _get_key()
        mode = _get_mode()

        result = engine.encode(img_bytes, message, mode=mode, key=key)
        return jsonify(_json_safe(result))
    except RequestEntityTooLarge:
        raise
    except ValueError as exc:
        return _error(str(exc))
    except Exception:
        logger.exception("Encode request failed")
        return _error("Unable to encode image.", 500)


@app.route("/api/decode", methods=["POST"])
def api_decode():
    """Decode a message from a stego image."""
    try:
        img_bytes = _get_file()
        key = _get_key()
        mode = _get_mode()

        result = engine.decode(img_bytes, mode=mode, key=key)
        return jsonify(_json_safe(result))
    except RequestEntityTooLarge:
        raise
    except ValueError as exc:
        return _error(str(exc))
    except Exception:
        logger.exception("Decode request failed")
        return _error("Unable to decode image.", 500)


@app.route("/api/bitplanes", methods=["POST"])
def api_bitplanes():
    """Return 8 bitplane images as base64 PNGs."""
    try:
        img_bytes = _get_file()
        channel = request.form.get("channel", "luma").lower()
        planes = engine.get_bitplanes(img_bytes, channel=channel)
        return jsonify({"bitplanes": planes, "channel": channel})
    except RequestEntityTooLarge:
        raise
    except ValueError as exc:
        return _error(str(exc))
    except Exception:
        logger.exception("Bitplane request failed")
        return _error("Unable to process image.", 500)


@app.route("/api/attack", methods=["POST"])
def api_attack():
    """Apply an attack on a stego image and attempt extraction."""
    try:
        img_bytes = _get_file()
        attack_type = request.form.get("attack_type", "brightness")
        try:
            intensity = float(request.form.get("intensity", "10"))
        except (TypeError, ValueError) as exc:
            raise ValueError("Intensity must be a finite number.") from exc
        if not math.isfinite(intensity):
            raise ValueError("Intensity must be a finite number.")
        mode = _get_mode()
        key = _get_key()

        result = engine.run_attack(
            img_bytes,
            attack_type=attack_type,
            intensity=intensity,
            mode=mode,
            key=key,
        )
        return jsonify(_json_safe(result))
    except RequestEntityTooLarge:
        raise
    except ValueError as exc:
        return _error(str(exc))
    except Exception:
        logger.exception("Attack request failed")
        return _error("Unable to process attack.", 500)


@app.route("/api/attack/benchmark", methods=["POST"])
def api_attack_benchmark():
    """Head-to-head comparison: encode cover in LSB & Robust and apply same attack."""
    try:
        img_bytes = _get_file()
        message = _get_message("Message cannot be empty for Head-to-Head Benchmark.")
        attack_type = request.form.get("attack_type", "jpeg")
        try:
            intensity = float(request.form.get("intensity", "75"))
        except (TypeError, ValueError) as exc:
            raise ValueError("Intensity must be a finite number.") from exc
        if not math.isfinite(intensity):
            raise ValueError("Intensity must be a finite number.")
        key = _get_key()

        result = engine.run_attack_benchmark(
            img_bytes,
            message=message,
            attack_type=attack_type,
            intensity=intensity,
            key=key,
        )
        return jsonify(_json_safe(result))
    except RequestEntityTooLarge:
        raise
    except ValueError as exc:
        return _error(str(exc))
    except Exception:
        logger.exception("Attack benchmark request failed")
        return _error("Unable to process attack benchmark.", 500)


# ---------------------------------------------------------------------------
#  Run
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    app.run(debug=os.environ.get("FLASK_DEBUG") == "1", host="127.0.0.1", port=5000)
