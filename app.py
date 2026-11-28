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

from flask import Flask, request, jsonify, render_template
import stego_engine as engine

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 32 * 1024 * 1024  # 32 MB upload limit


# ---------------------------------------------------------------------------
#  Helpers
# ---------------------------------------------------------------------------

def _error(msg: str, status: int = 400):
    return jsonify({"error": msg}), status


_ALLOWED_MIMES = {"image/png", "image/jpeg", "image/jpg", "image/bmp",
                  "image/webp", "application/octet-stream"}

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
    return f.read()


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
        mode = request.form.get("mode", "lsb")
        img = engine._img_from_file(img_bytes)
        h, w = img.shape[:2]
        if mode == "robust":
            cap = engine.capacity_robust(img)
        else:
            cap = engine.capacity_lsb(img)
        return jsonify({
            "capacity_bytes": cap,
            "image_width": w,
            "image_height": h,
            "mode": mode,
        })
    except Exception as exc:
        return _error(str(exc))


@app.route("/api/encode", methods=["POST"])
def api_encode():
    """Encode a message into a cover image."""
    try:
        img_bytes = _get_file()
        message = request.form.get("message", "")
        key = request.form.get("key", "") or None
        mode = request.form.get("mode", "lsb")

        if not message:
            return _error("Message cannot be empty.")

        result = engine.encode(img_bytes, message, mode=mode, key=key)
        return jsonify(result)
    except Exception as exc:
        return _error(str(exc))


@app.route("/api/decode", methods=["POST"])
def api_decode():
    """Decode a message from a stego image."""
    try:
        img_bytes = _get_file()
        key = request.form.get("key", "") or None
        mode = request.form.get("mode", "lsb")

        result = engine.decode(img_bytes, mode=mode, key=key)
        return jsonify(result)
    except Exception as exc:
        return _error(str(exc))


@app.route("/api/bitplanes", methods=["POST"])
def api_bitplanes():
    """Return 8 bitplane images as base64 PNGs."""
    try:
        img_bytes = _get_file()
        planes = engine.get_bitplanes(img_bytes)
        return jsonify({"bitplanes": planes})
    except Exception as exc:
        return _error(str(exc))


@app.route("/api/attack", methods=["POST"])
def api_attack():
    """Apply an attack on a stego image and attempt extraction."""
    try:
        img_bytes = _get_file()
        attack_type = request.form.get("attack_type", "brightness")
        intensity = float(request.form.get("intensity", "10"))
        mode = request.form.get("mode", "lsb")
        key = request.form.get("key", "") or None

        result = engine.run_attack(
            img_bytes,
            attack_type=attack_type,
            intensity=intensity,
            mode=mode,
            key=key,
        )
        return jsonify(result)
    except Exception as exc:
        return _error(str(exc))


# ---------------------------------------------------------------------------
#  Run
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    app.run(debug=True, host="127.0.0.1", port=5000)
