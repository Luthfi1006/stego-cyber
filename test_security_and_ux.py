"""
test_security_and_ux.py
=======================
Comprehensive Security, Cryptography v2, Steganography v4, API Hardening,
and Frontend XSS/DOM Verification Suite for StegoLab v4.0 PRO.
"""

import base64
import concurrent.futures
import io
import json
import re
import subprocess
import unittest
from typing import Tuple
import zlib

import cv2
import numpy as np
from Crypto.Cipher import AES
from PIL import Image

import app as flask_app
import security
import stego_engine as engine


def make_textured_cover(w: int = 256, h: int = 256, seed: int = 101) -> Tuple[bytes, np.ndarray]:
    rng = np.random.default_rng(seed)
    x = np.linspace(0, 1, w)
    y = np.linspace(0, 1, h)
    xv, yv = np.meshgrid(x, y)
    base = np.stack([
        (xv + yv) * 100 + 20,
        (np.sin(xv * 18) * 60 + 128),
        (np.cos(yv * 18) * 60 + 128),
    ], axis=-1)
    noise = rng.integers(-25, 26, size=(h, w, 3))
    arr = np.clip(base + noise, 0, 255).astype(np.uint8)
    return engine._img_to_png_bytes(arr), arr


class TestWebAppSecurityHeadersAndCSP(unittest.TestCase):
    """Audit HTTP security headers, strict CSP compliance, and 100% offline assets."""

    def setUp(self):
        flask_app.app.config["TESTING"] = True
        self.client = flask_app.app.test_client()

    def test_security_headers_present_on_html_and_api(self):
        res = self.client.get("/")
        self.assertEqual(res.status_code, 200)
        csp = res.headers.get("Content-Security-Policy", "")
        self.assertIn("default-src 'self'", csp)
        self.assertIn("script-src 'self'", csp)
        self.assertIn("object-src 'none'", csp)
        self.assertIn("frame-ancestors 'none'", csp)
        self.assertEqual(res.headers.get("X-Content-Type-Options"), "nosniff")
        self.assertEqual(res.headers.get("X-Frame-Options"), "DENY")
        self.assertEqual(res.headers.get("Referrer-Policy"), "no-referrer")
        self.assertIn("camera=()", res.headers.get("Permissions-Policy", ""))

        api_res = self.client.post("/api/encode", data={})
        self.assertEqual(api_res.headers.get("Cache-Control"), "no-store")

    def test_template_strict_csp_and_offline_compliance(self):
        html = self.client.get("/").get_data(as_text=True)
        # 1. Zero inline <script> blocks (every <script> must have a local src="...")
        script_tags = re.findall(r"<script\b[^>]*>", html, flags=re.IGNORECASE)
        self.assertGreaterEqual(len(script_tags), 4)
        for tag in script_tags:
            self.assertRegex(tag, r'\bsrc="/static/js/')

        # 2. Zero inline on*= event attributes
        inline_handlers = re.findall(r"\bon[a-z]+\s*=", html, flags=re.IGNORECASE)
        self.assertEqual(inline_handlers, [], f"Found inline handlers: {inline_handlers}")

        # 3. Zero external http:// or https:// asset references (100% offline-ready)
        external_urls = re.findall(r"https?://", html, flags=re.IGNORECASE)
        self.assertEqual(external_urls, [], f"Found external URLs in template: {external_urls}")



    def test_cross_origin_and_cross_site_api_writes_blocked(self):
        # Cross-origin Origin header must be blocked with 403
        res_evil = self.client.post(
            "/api/encode",
            headers={"Origin": "https://evil.example"},
            data={"message": "x"},
        )
        self.assertEqual(res_evil.status_code, 403)

        # Cross-site Sec-Fetch-Site must be blocked with 403
        res_site = self.client.post(
            "/api/encode",
            headers={"Sec-Fetch-Site": "cross-site"},
            data={"message": "x"},
        )
        self.assertEqual(res_site.status_code, 403)

        # Same-origin Origin header passes origin check (returns 400 for missing image)
        res_ok = self.client.post(
            "/api/encode",
            headers={"Origin": "http://localhost", "Sec-Fetch-Site": "same-origin"},
            data={"message": "x"},
        )
        self.assertEqual(res_ok.status_code, 400)

    def test_all_local_static_js_assets_served_200(self):
        for path in (
            "/static/js/vendor/tailwind.min.js",
            "/static/js/tailwind-config.js",
            "/static/js/vendor/lucide.min.js",
            "/static/js/app.js",
        ):
            res = self.client.get(path)
            self.assertEqual(res.status_code, 200, f"Static asset {path} failed with {res.status_code}")
            self.assertGreater(len(res.data), 100)
            res.close()

    def test_all_js_referenced_ids_exist_in_html(self):
        with open("templates/index.html", encoding="utf-8") as hf:
            html = hf.read()
        with open("static/js/app.js", encoding="utf-8") as jf:
            js = jf.read()
        html_ids = set(re.findall(r'id="([^"]+)"', html))
        js_ids = set(re.findall(r"getElementById\('([^']+)'\)", js))
        js_ids |= set(re.findall(r"setText\('([^']+)'", js))
        missing = [i for i in js_ids if "${" not in i and i not in html_ids]
        self.assertEqual(missing, [], f"IDs referenced by app.js missing from index.html: {missing}")


class TestInputValidationAndDoSDefenses(unittest.TestCase):
    """Audit magic-byte image validation, parameter clamping, and DoS prevention."""

    def setUp(self):
        flask_app.app.config["TESTING"] = True
        self.client = flask_app.app.test_client()
        self.cover_bytes, _ = make_textured_cover(128, 128)

    def test_magic_bytes_spoofing_rejected(self):
        spoofed_payloads = [
            b"<script>alert('xss')</script>",
            b"MZ\x90\x00\x03\x00\x00\x00\x04\x00\x00\x00\xff\xff",
            b"\x89PNG\r\n\x1a\ncorrupted_not_a_real_png_stream",
        ]
        for payload in spoofed_payloads:
            res = self.client.post(
                "/api/encode",
                data={
                    "image": (io.BytesIO(payload), "spoofed.png", "image/png"),
                    "message": "Secret",
                    "mode": "lsb",
                },
                content_type="multipart/form-data",
            )
            self.assertEqual(res.status_code, 400)
            self.assertIn("error", res.get_json())

    def test_invalid_mode_and_non_finite_intensity_rejected(self):
        res_mode = self.client.post(
            "/api/encode",
            data={
                "image": (io.BytesIO(self.cover_bytes), "cover.png", "image/png"),
                "message": "hello",
                "mode": "invalid_mode",
            },
            content_type="multipart/form-data",
        )
        self.assertEqual(res_mode.status_code, 400)

        for bad_intensity in ["NaN", "Infinity", "-Infinity", "not_a_number"]:
            res_att = self.client.post(
                "/api/attack",
                data={
                    "image": (io.BytesIO(self.cover_bytes), "cover.png", "image/png"),
                    "attack_type": "jpeg",
                    "intensity": bad_intensity,
                    "mode": "lsb",
                },
                content_type="multipart/form-data",
            )
            self.assertEqual(res_att.status_code, 400)

    def test_extreme_attack_intensities_clamped_safely_and_valid_json_on_zero_mse(self):
        enc = engine.encode(self.cover_bytes, "ClampTest", mode="lsb")
        stego_bytes = base64.b64decode(enc["stego_image_base64"])

        # Extreme values that would hang/crash without clamping
        extreme_cases = [
            ("gaussian_blur", "999999"),
            ("median_blur", "999999"),
            ("crop", "0.99"),
            ("resize", "0.0001"),
            ("brightness", "0"),  # MSE=0 -> PSNR=inf -> must still be RFC-8259 valid JSON!
        ]
        for att_type, intensity in extreme_cases:
            res = self.client.post(
                "/api/attack",
                data={
                    "image": (io.BytesIO(stego_bytes), "stego.png", "image/png"),
                    "attack_type": att_type,
                    "intensity": intensity,
                    "mode": "lsb",
                },
                content_type="multipart/form-data",
            )
            self.assertEqual(res.status_code, 200)
            raw_text = res.get_data(as_text=True)
            # Strict JSON parse that forbids bare Infinity / NaN tokens
            parsed = json.loads(
                raw_text,
                parse_constant=lambda c: (_ for _ in ()).throw(ValueError(f"Invalid JSON token: {c}")),
            )
            self.assertIn("attack_metrics", parsed)


class TestCryptoV2AndAAD(unittest.TestCase):
    """Audit AES-256-GCM v2 envelope, AAD domain binding, compression, and zip-bomb guard."""

    def test_v2_envelope_aad_binding_blocks_cross_domain_transplant(self):
        blob_lsb = security.encrypt("ConfidentialPayload", "MasterKey#2026", aad=b"stegolab:lsb:v2")
        self.assertTrue(blob_lsb.startswith(security.V2_MAGIC))

        # Correct AAD succeeds
        self.assertEqual(
            security.decrypt(blob_lsb, "MasterKey#2026", aad=b"stegolab:lsb:v2"),
            "ConfidentialPayload",
        )
        # Wrong domain AAD fails authentication
        with self.assertRaises(security.DecryptionError):
            security.decrypt(blob_lsb, "MasterKey#2026", aad=b"stegolab:robust:v2")

        # Full stego carrier transplant test: embed LSB v2 blob into a Robust carrier
        cover_bytes, cover_arr = make_textured_cover(256, 256)
        transplanted_stego, _ = engine.robust_encode(cover_arr, blob_lsb, encrypted=True)
        transplanted_bytes = engine._img_to_png_bytes(transplanted_stego)
        dec_res = engine.decode(transplanted_bytes, mode="robust", key="MasterKey#2026")
        self.assertEqual(dec_res["status"], "fail")

    def test_legacy_v1_blob_backward_compatibility(self):
        # Construct a genuine legacy v1 blob (100k PBKDF2, no SGV2 header, no AAD)
        pwd = "LegacyPassword123"
        msg = "Legacy v1 payload still works!"
        salt = b"0123456789abcdef"
        nonce = b"fedcba987654"
        key = security.derive_key(pwd, salt, iterations=security.LEGACY_PBKDF2_ITERATIONS)
        cipher = AES.new(key, AES.MODE_GCM, nonce=nonce, mac_len=security.TAG_LEN)
        ct, tag = cipher.encrypt_and_digest(msg.encode("utf-8"))
        v1_blob = salt + nonce + ct + tag

        self.assertEqual(security.decrypt(v1_blob, pwd), msg)

    def test_adaptive_compression_and_zip_bomb_guard(self):
        repetitive = "CYBER_STEGO_LAB_" * 200
        blob = security.encrypt(repetitive, "CompressKey!")
        self.assertTrue(blob[4] & security.FLAG_COMPRESSED)
        self.assertLess(len(blob), len(repetitive.encode("utf-8")) // 3)
        self.assertEqual(security.decrypt(blob, "CompressKey!"), repetitive)

        # Craft a compressed payload slightly over MAX_DECOMPRESSED_BYTES (16 MB + 1024 B)
        pwd = "BombGuardKey"
        prefix = security.V2_MAGIC + bytes([security.FLAG_COMPRESSED])
        salt = b"A" * 16
        nonce = b"B" * 12
        oversized_stream = zlib.compress(b"X" * (security.MAX_DECOMPRESSED_BYTES + 1024), level=1)
        key = security.derive_key(pwd, salt)
        cipher = AES.new(key, AES.MODE_GCM, nonce=nonce, mac_len=security.TAG_LEN)
        cipher.update(prefix)
        ct, tag = cipher.encrypt_and_digest(oversized_stream)
        bomb_blob = prefix + salt + nonce + ct + tag

        with self.assertRaises(security.DecryptionError) as ctx:
            security.decrypt(bomb_blob, pwd)
        self.assertIn("exceeds safety limit", str(ctx.exception))


class TestStegoEngineUpgradesAndEndpoints(unittest.TestCase):
    """Verify PRNG-LSB framing, auto-domain detection, channel bitplanes, and Arena benchmark."""

    def setUp(self):
        flask_app.app.config["TESTING"] = True
        self.client = flask_app.app.test_client()
        self.cover_bytes, self.cover_arr = make_textured_cover(256, 256)

    def test_unencoded_cover_image_returns_clean_fail_not_garbage(self):
        for mode in ("lsb", "robust"):
            res = engine.decode(self.cover_bytes, mode=mode, key=None)
            self.assertEqual(res["status"], "fail")
            self.assertEqual(res["extracted_message"], "")

    def test_encrypted_lsb_decoded_without_key_prompts_for_key(self):
        enc = engine.encode(self.cover_bytes, "TopSecretMessage", mode="lsb", key="VaultKey99")
        stego_bytes = base64.b64decode(enc["stego_image_base64"])
        dec = engine.decode(stego_bytes, mode="lsb", key=None)
        self.assertEqual(dec["status"], "fail")
        self.assertTrue(dec["encrypted"])
        self.assertIn("Stego-Key", dec["error"])

    def test_auto_domain_detection_across_lsb_and_robust(self):
        # 1. Encode Robust -> Decode with mode="lsb" (keyed)
        enc_rob = engine.encode(self.cover_bytes, "AutoSwitchRobust", mode="robust", key="SwitchKey1")
        rob_bytes = base64.b64decode(enc_rob["stego_image_base64"])
        dec_rob = engine.decode(rob_bytes, mode="lsb", key="SwitchKey1")
        self.assertEqual(dec_rob["status"], "success")
        self.assertEqual(dec_rob["extracted_message"], "AutoSwitchRobust")
        self.assertEqual(dec_rob["mode_used"], "robust")
        self.assertTrue(dec_rob["auto_switched"])

        # 2. Encode LSB -> Decode with mode="robust" (unkeyed)
        enc_lsb = engine.encode(self.cover_bytes, "AutoSwitchLSB", mode="lsb", key=None)
        lsb_bytes = base64.b64decode(enc_lsb["stego_image_base64"])
        dec_lsb = engine.decode(lsb_bytes, mode="robust", key=None)
        self.assertEqual(dec_lsb["status"], "success")
        self.assertEqual(dec_lsb["extracted_message"], "AutoSwitchLSB")
        self.assertEqual(dec_lsb["mode_used"], "lsb")
        self.assertTrue(dec_lsb["auto_switched"])

    def test_channel_specific_bitplanes_and_benchmark_endpoint(self):
        for ch in ("luma", "r", "g", "b"):
            res = self.client.post(
                "/api/bitplanes",
                data={
                    "image": (io.BytesIO(self.cover_bytes), "cover.png", "image/png"),
                    "channel": ch,
                },
                content_type="multipart/form-data",
            )
            self.assertEqual(res.status_code, 200)
            body = res.get_json()
            self.assertEqual(body["channel"], ch)
            self.assertEqual(len(body["bitplanes"]), 8)

        # Head-to-Head Arena benchmark with JPEG Q=75
        bench_res = self.client.post(
            "/api/attack/benchmark",
            data={
                "image": (io.BytesIO(self.cover_bytes), "cover.png", "image/png"),
                "message": "ArenaWinner2026",
                "attack_type": "jpeg",
                "intensity": "75",
                "key": "ArenaKey#1",
            },
            content_type="multipart/form-data",
        )
        self.assertEqual(bench_res.status_code, 200)
        bdata = bench_res.get_json()
        self.assertEqual(bdata["lsb"]["decode_status"], "fail")
        self.assertEqual(bdata["robust"]["decode_status"], "success")
        self.assertEqual(bdata["robust"]["recovered_message"], "ArenaWinner2026")
        self.assertGreater(bdata["lsb"]["channel_ber"], 0.05)
        self.assertEqual(bdata["robust"]["ber"], 0.0)

    def test_unknown_lsb_header_flags_rejected(self):
        hdr = engine._pack_lsb_header(12, 0x80)
        self.assertIsNone(engine._unpack_lsb_header(hdr))
        valid_hdr = engine._pack_lsb_header(12, engine.FLAG_ENCRYPTED)
        self.assertEqual(engine._unpack_lsb_header(valid_hdr), (engine.FLAG_ENCRYPTED, 12))

    def test_api_text_field_bounds_and_sanitized_decode_error(self):
        oversized_key = "K" * (flask_app.MAX_KEY_BYTES + 1)
        res_key = self.client.post(
            "/api/encode",
            data={
                "image": (io.BytesIO(self.cover_bytes), "cover.png", "image/png"),
                "message": "Hello",
                "key": oversized_key,
                "mode": "lsb",
            },
            content_type="multipart/form-data",
        )
        self.assertEqual(res_key.status_code, 400)
        self.assertIn("Stego-Key", res_key.get_json().get("error", ""))

        oversized_msg = "M" * (flask_app.MAX_MESSAGE_BYTES + 1)
        res_msg = self.client.post(
            "/api/encode",
            data={
                "image": (io.BytesIO(self.cover_bytes), "cover.png", "image/png"),
                "message": oversized_msg,
                "mode": "lsb",
            },
            content_type="multipart/form-data",
        )
        self.assertEqual(res_msg.status_code, 400)
        self.assertIn("maximum length", res_msg.get_json().get("error", ""))

        res_dec = self.client.post(
            "/api/decode",
            data={
                "image": (io.BytesIO(self.cover_bytes), "cover.png", "image/png"),
                "mode": "robust",
            },
            content_type="multipart/form-data",
        )
        self.assertEqual(res_dec.status_code, 200)
        body = res_dec.get_json()
        self.assertEqual(body["status"], "fail")
        self.assertNotIn("Corrupted header", body.get("error", ""))

    def test_concurrent_image_validation_preserves_pillow_global_limit(self):
        initial_limit = Image.MAX_IMAGE_PIXELS
        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
            results = list(pool.map(lambda _: engine._img_from_file(self.cover_bytes), range(8)))
        self.assertEqual(len(results), 8)
        self.assertEqual(Image.MAX_IMAGE_PIXELS, initial_limit)


class TestFrontendJavaScriptAndXSS(unittest.TestCase):
    """Execute static/js/app.js in Node.js to verify XSS escaping and DOM state logic."""

    def test_node_frontend_xss_and_animator_execution(self):
        node_script = r"""
const assert = require('assert');
const elements = {};
function makeEl(id) {
  return {
    id,
    value: '',
    textContent: '',
    innerHTML: '',
    className: '',
    src: '',
    href: '',
    disabled: false,
    style: {},
    classList: {
      _set: new Set(),
      add(...cls) { cls.forEach(c => this._set.add(c)); },
      remove(...cls) { cls.forEach(c => this._set.delete(c)); },
      toggle(c, force) {
        if (force === undefined) {
          if (this._set.has(c)) this._set.delete(c); else this._set.add(c);
        } else if (force) this._set.add(c); else this._set.delete(c);
      },
      contains(c) { return this._set.has(c); }
    },
    addEventListener() {},
    querySelector() { return makeEl('child'); },
    querySelectorAll() { return []; },
    appendChild() {},
    removeChild() {},
    getAttribute() { return '1'; }
  };
}
global.document = {
  getElementById(id) {
    if (!elements[id]) elements[id] = makeEl(id);
    return elements[id];
  },
  querySelector() { return { value: 'lsb', checked: true }; },
  querySelectorAll() { return []; },
  createElement(tag) { return makeEl(tag); },
  addEventListener() {},
  body: makeEl('body')
};
global.window = { lucide: { createIcons() {} }, addEventListener() {} };

const app = require('./static/js/app.js');

// 1. Test XSS payload escaping in Stage 1 Animator
const xssPayload = '<img src=x onerror=alert(1)><script>evil()</script>';
app.state.animTrace = {
  mode: 'lsb',
  encrypted: false,
  compressed: false,
  sample_text: xssPayload,
  sample_bits: [0, 1, 0, 1, 1, 0, 0, 1],
  original_pixels: [{ pixel: 42, channel: 'R', value: 120, binary: '01111000' }],
  modified_pixels: [{ pixel: 42, channel: 'R', orig_binary: '01111000', binary: '01111001', embedded_bit: 1, changed: true }]
};
app.setAnimStage(1);
const stage1Html = document.getElementById('anim-stage-container').innerHTML;
assert(!stage1Html.includes('<img src=x'), 'XSS payload was not escaped in Stage 1!');
assert(!stage1Html.includes('<script>evil'), 'Script tag was not escaped in Stage 1!');
assert(stage1Html.includes('&lt;img src=x onerror=alert(1)&gt;'), 'Escaped XSS text missing!');

// 2. Test Stage 3 accurate orig_binary -> binary & FLIPPED badge
app.setAnimStage(3);
const stage3Html = document.getElementById('anim-stage-container').innerHTML;
assert(stage3Html.includes('01111000'), 'Stage 3 must display orig_binary');
assert(stage3Html.includes('01111001'), 'Stage 3 must display modified binary');
assert(stage3Html.includes('FLIPPED ±1'), 'Stage 3 must display FLIPPED ±1 badge');

// 3. Test Robust DCT stage 2 & 3 rendering
app.state.animTrace = {
  mode: 'robust',
  encrypted: true,
  compressed: true,
  sample_text: 'SEC',
  ciphertext_hex: '5347563201aa55bbcc',
  sample_bits: [1, 1, 0, 0],
  dct_preview: {
    delta: 50.0,
    rs_nsym: 50,
    header_rep: 7,
    coeffs: [{ block: '(0,0)', coord: '(1,2)', before: -12.4, after: 0.0, bit: 0 }]
  }
};
app.setAnimStage(2);
assert(document.getElementById('anim-stage-container').innerHTML.includes('DCT 8×8'));
app.setAnimStage(3);
assert(document.getElementById('anim-stage-container').innerHTML.includes('Reed-Solomon'));

// 4. Test Capacity UI +49B crypto overhead calculation
app.state.maxCapacity = 500;
app.state.cryptoOverheadBytes = 49;
document.getElementById('encode-message').value = 'Hello'; // 5 bytes
document.getElementById('encode-key').value = '';
app.updateCapacityUI();
assert.strictEqual(document.getElementById('capacity-label').textContent, '5 / 500 bytes');

document.getElementById('encode-key').value = 'StrongKey#2026!';
app.updateKeyStrengthUI();
app.updateCapacityUI();
assert.strictEqual(document.getElementById('capacity-label').textContent, '54 / 500 bytes');
assert(document.getElementById('capacity-overhead-note').textContent.includes('49B AES-256-GCM'));

// 4b. Test inline alert warning when payload exceeds capacity or uniform cover is loaded
app.state.encodeFile = { name: 'cover.png', size: 1024 };
app.state.lsbCapacity = 500;
app.state.robustCapacity = 20;
app.state.maxCapacity = 20;
app.state.isUniformColor = false;
document.getElementById('encode-message').value = 'A'.repeat(60);
document.getElementById('encode-key').value = '';
app.updateCapacityUI();
assert(document.getElementById('encode-alert-box').innerHTML.includes('Melebihi Kapasitas') || document.getElementById('encode-alert-box').innerHTML.includes('Terlalu Besar'));
app.state.isUniformColor = true;
app.updateCapacityUI();
app.state.encodeFile = null;
app.state.isUniformColor = false;
// 5. Test initApp, switchTab, switchLabMode, renderEncodeResult, renderBitplanes, renderAttackResult & renderBenchmarkResult
assert.strictEqual(app.state.activeTab, 'dashboard');
app.initApp();
assert.strictEqual(app.state.theme, 'dark', 'Default theme must be dark');
app.toggleTheme();
assert.strictEqual(app.state.theme, 'light', 'toggleTheme must switch to light');
assert(!document.getElementById('theme-icon-moon').classList.contains('hidden'), 'Moon icon must show in light mode');
app.toggleTheme();
assert.strictEqual(app.state.theme, 'dark', 'toggleTheme must switch back to dark');
assert(!document.getElementById('theme-icon-sun').classList.contains('hidden'), 'Sun icon must show in dark mode');
app.switchTab('robustness');
app.switchLabMode('benchmark');
assert.strictEqual(app.state.activeTab, 'robustness');
assert.strictEqual(app.state.labMode, 'benchmark');
app.switchTab('dashboard');
assert.strictEqual(app.state.activeTab, 'dashboard');

app.renderEncodeResult({
  stego_image_base64: 'AAAA',
  heatmap_image_base64: 'AAAA',
  modified_pixels_count: 120,
  modified_ratio_pct: 1.83,
  metrics: { mse: 0.0, psnr: 'INF', ssim: 1.0 },
  crypto_applied: true,
  compressed: false,
  mode_used: 'lsb',
  animation_trace: app.state.animTrace
});
assert.strictEqual(document.getElementById('metric-psnr').textContent, 'INF');
assert(document.getElementById('heatmap-stats-badge').textContent.includes('120'));

app.renderBitplanes(['AAAA','BBBB','CCCC','DDDD','EEEE','FFFF','GGGG','HHHH'], 'r');
assert(document.getElementById('bitplanes-grid').innerHTML.includes('Bit 0 (LSB)'));

app.renderAttackResult({
  attacked_image_base64: 'AAAA',
  attack_metrics: { mse: 4.2, psnr: 41.9, ssim: 0.99 },
  recovered_message: 'RecoveredSafe',
  decode_status: 'success',
  mode_used: 'robust',
  ecc_stats: { corrected: 3, success: true },
  ecc_success: true,
  ber: 0.0,
  channel_ber: 0.025,
  channel_bit_errors: 4,
  channel_total_bits: 160
}, 'robust');
assert.strictEqual(document.getElementById('attack-message-output').textContent, 'RecoveredSafe');
assert(document.getElementById('attack-channel-ber').textContent.includes('4/160'));

app.renderBenchmarkResult({
  lsb: {
    encode_metrics: { psnr: 55.2 },
    attack_metrics: { psnr: 33.1 },
    attacked_image_base64: 'AAAA',
    decode_status: 'fail',
    error: 'Header destroyed',
    channel_ber: 0.42,
    ber: 1.0
  },
  robust: {
    encode_metrics: { psnr: 42.1 },
    attack_metrics: { psnr: 33.0 },
    attacked_image_base64: 'AAAA',
    decode_status: 'success',
    recovered_message: 'ArenaPass',
    ecc_stats: { corrected: 5 },
    ecc_success: true,
    channel_ber: 0.03,
    ber: 0.0
  }
});
assert(document.getElementById('bench-verdict-banner').textContent.includes('WINNER: Robust'));

// 6. Regression: submitAttack clears stale recovered text when subsequent attack fails,
//    and still renders the attacked image + metrics on HTTP 200 + decode_status 'fail'.
(async () => {
  app.state.attackFile = { name: 'stego.png' };
  document.getElementById('attack-type').value = 'jpeg';
  document.getElementById('attack-intensity').value = '80';
  global.FormData = class { append() {} };

  let nextResponse = {
    ok: true,
    status: 200,
    json: async () => ({
      attacked_image_base64: 'AAAA',
      attack_metrics: { mse: 1.2, psnr: 47.3, ssim: 0.99 },
      recovered_message: 'SecretRecovered',
      decode_status: 'success',
      error: '',
      mode_used: 'robust',
      ecc_stats: { corrected: 0, success: true },
      ecc_success: true,
      ber: 0.0,
      channel_ber: 0.0,
      channel_bit_errors: 0,
      channel_total_bits: 160
    })
  };
  global.fetch = async () => nextResponse;

  await app.submitAttack();
  assert.strictEqual(document.getElementById('attack-message-output').textContent, 'SecretRecovered');
  assert.strictEqual(document.getElementById('attack-recovery-status').textContent, 'ROBUST RECOVERY OK');

  // Second run: heavy JPEG compression destroys payload (HTTP 200 with decode_status='fail' and error string)
  document.getElementById('attack-intensity').value = '10';
  nextResponse = {
    ok: true,
    status: 200,
    json: async () => ({
      attacked_image_base64: 'BBBB',
      attack_metrics: { mse: 48.0, psnr: 31.3, ssim: 0.88 },
      recovered_message: '',
      decode_status: 'fail',
      error: 'Payload header destroyed by attack.',
      mode_used: 'robust',
      ecc_stats: { corrected: 0, success: false },
      ecc_success: false,
      ber: 1.0,
      channel_ber: 0.45,
      channel_bit_errors: 72,
      channel_total_bits: 160
    })
  };

  await app.submitAttack();
  assert(document.getElementById('attacked-preview-img').src, 'attacked image must render even when recovery fails');
  const afterFailText = document.getElementById('attack-message-output').textContent;
  assert(!afterFailText.includes('SecretRecovered'), 'Stale recovered message must be cleared on attack failure!');
  assert(afterFailText.includes('Payload header destroyed by attack.'), 'Failure reason must be rendered!');
  assert.strictEqual(document.getElementById('attack-recovery-status').textContent, 'RECOVERY FAILED');

  // Third run: HTTP 500 error also clears previous text
  nextResponse = {
    ok: false,
    status: 500,
    json: async () => ({ error: 'Unable to process attack.' })
  };
  await app.submitAttack();
  const afterHttpErrText = document.getElementById('attack-message-output').textContent;
  assert(!afterHttpErrText.includes('SecretRecovered'));
  assert(afterHttpErrText.includes('Unable to process attack.'));
  assert.strictEqual(document.getElementById('attack-recovery-status').textContent, 'ERROR');

  // 7. Auto Stress-Test Suite: runs quick preset (6 attacks), builds scorecard, matrix, & explanation safely
  app.switchLabMode('suite');
  assert.strictEqual(app.state.labMode, 'suite');
  assert(!document.getElementById('attack-suite-results').classList.contains('hidden'));
  assert(document.getElementById('attack-single-results').classList.contains('hidden'));

  let suiteCallIdx = 0;
  global.fetch = async () => {
    suiteCallIdx += 1;
    const isFail = suiteCallIdx === 6; // e.g., Rotate fails while 5 others succeed
    return {
      ok: true,
      status: 200,
      json: async () => ({
        attacked_image_base64: 'AAAA',
        attack_metrics: { mse: isFail ? 250.0 : 8.5, psnr: isFail ? 24.1 : 38.8, ssim: isFail ? 0.61 : 0.96 },
        recovered_message: isFail ? '' : 'Suite<script>alert(1)</script>OK',
        decode_status: isFail ? 'fail' : 'success',
        error: isFail ? 'Payload header destroyed by <img src=x onerror=alert(1)>' : '',
        mode_used: 'robust',
        auto_switched: suiteCallIdx === 1,
        ecc_stats: { corrected: isFail ? 0 : 2, success: !isFail },
        ecc_success: !isFail,
        channel_ber: isFail ? 0.48 : 0.02,
        bit_damage_pct: isFail ? 48.0 : 2.0,
        image_damage_pct: isFail ? 39.0 : 4.0,
        pixel_changed_pct: isFail ? 0.39 : 81.5,
      })
    };
  };

  await app.submitStressSuite();
  assert.strictEqual(suiteCallIdx, 6, 'Quick preset must run all 6 attacks');
  assert.strictEqual(document.getElementById('suite-score-ratio').textContent, '5 / 6');
  assert.strictEqual(document.getElementById('suite-score-pct').textContent, '(83%)');
  assert.strictEqual(document.getElementById('suite-verdict-badge').textContent, 'SANGAT TANGGUH');
  assert(document.getElementById('suite-avg-damage').textContent.includes('%'));
  const suiteTbodyHtml = document.getElementById('suite-results-body').innerHTML;
  assert(!suiteTbodyHtml.includes('<script>alert(1)</script>'), 'XSS in suite recovered message must be escaped');
  assert(!suiteTbodyHtml.includes('<img src=x onerror=alert(1)>'), 'XSS in suite error must be escaped');
  assert(suiteTbodyHtml.includes('SELAMAT'));
  assert(suiteTbodyHtml.includes('HANCUR'));
  assert(suiteTbodyHtml.includes('Q=75'), 'Attack point badge must appear in suite table');
  assert(suiteTbodyHtml.includes('48.00%'), 'Bit damage percentage must appear in suite table');
  assert(suiteTbodyHtml.includes('39.00%'), 'Visual damage percentage must appear in suite table');
  assert(suiteTbodyHtml.includes('px 0.39%'), 'Sub-1% pixel change must retain 2 decimal places instead of px 0%');
  assert(document.getElementById('suite-thresholds-box').innerHTML.includes('Poin Ketahanan'));
  assert(document.getElementById('suite-thresholds-box').innerHTML.includes('Q=55'));
  assert(document.getElementById('suite-explanation-box').innerHTML.includes('Analisis Otomatis Ketahanan Pesan'));
  assert.strictEqual(app.STRESS_SUITE_PRESETS.threshold.length, 15, 'Threshold preset must test 15 progressive attack points');
  const fullBrightness = app.STRESS_SUITE_PRESETS.full.find((t) => t.type === 'brightness');
  assert(fullBrightness && fullBrightness.intensity % 2 === 0, 'Full preset brightness must stay even for LSB parity');

  // 8. Auto Stress-Test stops immediately if baseline Stego-PNG is unreadable (e.g. missing Stego-Key)
  let baselineCalls = 0;
  global.fetch = async () => {
    baselineCalls += 1;
    return {
      ok: true,
      status: 200,
      json: async () => ({
        attacked_image_base64: 'AAAA',
        attack_metrics: { mse: 0, psnr: 40, ssim: 0.99 },
        pre_attack_valid: false,
        pre_attack_status: 'missing_key',
        pre_attack_error: 'Stego-PNG terenkripsi, isi Stego-Key terlebih dahulu.',
        decode_status: 'fail',
        error: 'Encrypted payload requires Stego-Key to verify recovery.',
      })
    };
  };
  await app.submitStressSuite();
  assert.strictEqual(baselineCalls, 1, 'Suite must stop on first call when baseline Stego-PNG is invalid');
  assert(!document.getElementById('attack-alert-box').classList.contains('hidden'), 'Baseline error alert must be visible');

  // 8b. Regression: leaving the Robustness Lab / Stress-Test view must stop a run in
  //     progress, otherwise the Stop button disappears and the test becomes unstoppable.
  app.state.suiteRunning = true;
  app.state.suiteAbortController = new AbortController();
  const tabAc = app.state.suiteAbortController;
  app.switchTab('encode');
  assert.strictEqual(app.state.suiteRunning, false, 'switchTab must stop a running suite');
  assert.strictEqual(tabAc.signal.aborted, true, 'switchTab must abort the in-flight request');

  app.state.suiteRunning = true;
  app.state.suiteAbortController = new AbortController();
  const modeAc = app.state.suiteAbortController;
  app.switchLabMode('single');
  assert.strictEqual(app.state.suiteRunning, false, 'switchLabMode must stop a running suite');
  assert.strictEqual(modeAc.signal.aborted, true, 'switchLabMode must abort the in-flight request');

  // Staying inside the Robustness Lab / Stress-Test view must NOT stop the suite.
  app.state.suiteRunning = true;
  app.state.suiteAbortController = new AbortController();
  const keepAc = app.state.suiteAbortController;
  app.switchTab('robustness');
  app.switchLabMode('suite');
  assert.strictEqual(app.state.suiteRunning, true, 'Staying in the suite view must not stop the suite');
  assert.strictEqual(keepAc.signal.aborted, false, 'Staying in the suite view must not abort the request');
  app.state.suiteRunning = false;
  app.state.suiteAbortController = null;

  // 9. Oversized (>8 MP) inline alert attaches a CSP-safe action button without inline handlers
  //    AND updateCapacityUI() preserves that button instead of wiping it out.
  let appendedBtn = null;
  const encodeBox = document.getElementById('encode-alert-box');
  const origAppend = encodeBox.appendChild;
  encodeBox.appendChild = (el) => { appendedBtn = el; };
  app.state.encodeFile = { name: 'big.jpg', size: 12000000 };
  app.state.imageWidth = 6240;
  app.state.imageHeight = 3512;
  app.state.lastCapacityError = 'Dimensi gambar terlalu besar (6240 x 3512 px = 21.91 MP).';
  app.updateCapacityUI();
  encodeBox.appendChild = origAppend;
  app.state.encodeFile = null;
  app.state.imageWidth = 0;
  app.state.imageHeight = 0;
  app.state.lastCapacityError = '';
  assert(encodeBox.innerHTML.includes('21.91 MP'), 'Oversized alert must display computed megapixels');
  assert(!encodeBox.innerHTML.includes('onclick='), 'Inline alert must never emit inline onclick handlers');
  assert(appendedBtn && appendedBtn.textContent.includes('Perkecil Otomatis'), 'Resize button must be preserved by updateCapacityUI');

  console.log('NODE_FRONTEND_TESTS_OK');
})().catch((err) => {
  console.error(err);
  process.exit(1);
});
"""
        proc = subprocess.run(
            ["node", "-e", node_script],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, f"Node test failed:\nSTDOUT: {proc.stdout}\nSTDERR: {proc.stderr}")
        self.assertIn("NODE_FRONTEND_TESTS_OK", proc.stdout)


if __name__ == "__main__":
    unittest.main(verbosity=2)