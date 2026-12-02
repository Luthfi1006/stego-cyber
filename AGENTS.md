# Stego-Cyber Agent Guide

## Project shape
- This is a single local Flask app: `app.py` serves `templates/index.html` and the multipart API; `stego_engine.py` owns image validation, LSB/DCT encoding, attacks, and metrics; `security.py` owns encrypted-payload formats.
- The frontend has no build step. `templates/index.html` is paired directly with `static/js/app.js`; Tailwind and Lucide are vendored in `static/js/vendor/` for offline use.
- Run locally with `python app.py`; it intentionally binds to `127.0.0.1:5000`. Enable Flask debug only with `FLASK_DEBUG=1`.

## Setup and verification
- Supported Python versions are 3.10–3.13. Install runtime dependencies with `pip install -r requirements.txt`.
- There is no configured lint/typecheck runner. Run all regressions as separate scripts:
  ```powershell
  python test_phase1.py
  python test_qa_suite.py
  python test_security_and_ux.py
  ```
- `test_security_and_ux.py` launches `node -e` to exercise the frontend, so Node.js must be available for the full suite. For a focused unittest, use `python -m unittest test_phase1.TestLSBSteganography.test_lsb_unkeyed_roundtrip` (replace the dotted test name as needed).

## Critical compatibility and security constraints
- Preserve the all-local, strict-CSP model: no CDN/external assets, inline `<script>`, or inline `on*` handlers. Keep user-controlled text escaped before assigning HTML; the security suite tests this.
- Keep template element IDs and `app.js` selectors synchronized; the security suite detects JavaScript IDs missing from `index.html`.
- API image handling is deliberately defensive: retain the 32 MB request/upload limit, 8 MP decoded-image limit, Pillow signature verification, and attack-intensity validation/clamping when changing endpoints.
- Treat the crypto/stego wire-format constants as compatibility boundaries. Changes to AES envelope fields/AAD, PBKDF2 settings, LSB headers/scatter seeds, DCT header repetition, Reed–Solomon parameters, or QIM strength require an explicit format-version/migration decision and round-trip coverage for both `lsb` and `robust` modes.
- Encode results are PNG. Do not change stego output to a lossy format: LSB extraction depends on lossless pixels.
- `decode()` intentionally tries the requested mode then the other mode and reports `auto_switched`; preserve this behavior when modifying extraction flows.
