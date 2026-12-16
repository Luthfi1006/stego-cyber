"""
test_qa_suite.py
================
Professional Standardized QA & Security Audit Suite for Stego-Cyber.

Test Coverage:
1. API Endpoint Integration Tests (Flask test_client)
2. Cryptographic Security & Anti-Tampering Audit
3. Image Format & Boundary Handling (RGBA, Grayscale, 4K resolution, Unicode/Emoji)
4. Robustness Lab & Attack Suite Exhaustive Verification (14 Attacks)
5. Error Sanitization & Input Handling Audit
"""

import unittest
import json
import io
import base64
import numpy as np
import cv2

import app as flask_app
import stego_engine as engine
import security


def generate_image(w=128, h=128, channels=3, mode="RGB", seed=42):
    """Helper to generate deterministic synthetic test images in memory."""
    rng = np.random.RandomState(seed)
    if mode == "GRAY":
        arr = rng.randint(0, 256, (h, w), dtype=np.uint8)
    elif mode == "RGBA":
        arr = rng.randint(0, 256, (h, w, 4), dtype=np.uint8)
    else:
        arr = rng.randint(0, 256, (h, w, 3), dtype=np.uint8)
    ok, buf = cv2.imencode(".png", arr)
    return io.BytesIO(buf.tobytes()), arr

def _unused_old_gen():
    if mode == "GRAY":
        arr = np.random.randint(0, 256, (h, w), dtype=np.uint8)
    elif mode == "RGBA":
        arr = np.random.randint(0, 256, (h, w, 4), dtype=np.uint8)
    else:
        arr = np.random.randint(0, 256, (h, w, 3), dtype=np.uint8)
    
    ok, buf = cv2.imencode(".png", arr)
    return io.BytesIO(buf.tobytes()), arr


class TestAPIEndpoints(unittest.TestCase):
    """Functional & Contract Tests for Flask REST Endpoints."""

    def setUp(self):
        flask_app.app.config["TESTING"] = True
        self.client = flask_app.app.test_client()

    def test_index_route(self):
        res = self.client.get("/")
        self.assertEqual(res.status_code, 200)
        self.assertIn(b"StegoLab", res.data)

    def test_api_capacity_endpoint(self):
        img_io, _ = generate_image(200, 200)
        res = self.client.post("/api/capacity", data={
            "image": (img_io, "test.png"),
            "mode": "lsb"
        }, content_type="multipart/form-data")
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertIn("capacity_bytes", data)
        self.assertGreater(data["capacity_bytes"], 0)
        self.assertIn("lsb_capacity_bytes", data)
        self.assertIn("robust_capacity_bytes", data)
        self.assertFalse(data["is_uniform_color"])
        self.assertLess(data["robust_capacity_bytes"], data["lsb_capacity_bytes"])

    def test_api_encode_and_decode_roundtrip_lsb(self):
        img_io, _ = generate_image(128, 128)
        msg = "QATestMessage_LSB_2026! 🔐"
        key = "SuperSecretKey99#"

        # Encode
        res_enc = self.client.post("/api/encode", data={
            "image": (img_io, "test.png"),
            "message": msg,
            "key": key,
            "mode": "lsb"
        }, content_type="multipart/form-data")
        self.assertEqual(res_enc.status_code, 200)
        enc_data = res_enc.get_json()
        self.assertIn("stego_image_base64", enc_data)

        # Decode
        stego_bytes = base64.b64decode(enc_data["stego_image_base64"])
        res_dec = self.client.post("/api/decode", data={
            "image": (io.BytesIO(stego_bytes), "stego.png"),
            "key": key,
            "mode": "lsb"
        }, content_type="multipart/form-data")
        self.assertEqual(res_dec.status_code, 200)
        dec_data = res_dec.get_json()
        self.assertEqual(dec_data["status"], "success")
        self.assertEqual(dec_data["extracted_message"], msg)

    def test_api_bitplanes_endpoint(self):
        img_io, _ = generate_image(64, 64)
        res = self.client.post("/api/bitplanes", data={
            "image": (img_io, "test.png")
        }, content_type="multipart/form-data")
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertIn("bitplanes", data)
        self.assertEqual(len(data["bitplanes"]), 8)

    def test_api_missing_file_error_sanitization(self):
        res = self.client.post("/api/encode", data={
            "message": "Hello"
        }, content_type="multipart/form-data")
        self.assertEqual(res.status_code, 400)
        data = res.get_json()
        self.assertIn("error", data)

    def test_api_attack_http_endpoint(self):
        """Verify /api/attack over HTTP returning MSE, PSNR, SSIM, and BER."""
        img_io, _ = generate_image(128, 128)
        # Encode a message
        res_enc = self.client.post("/api/encode", data={
            "image": (img_io, "test.png"),
            "message": "SecretPayload123",
            "mode": "robust"
        }, content_type="multipart/form-data")
        self.assertEqual(res_enc.status_code, 200)
        stego_bytes = base64.b64decode(res_enc.get_json()["stego_image_base64"])

        # Attack via HTTP endpoint
        res_att = self.client.post("/api/attack", data={
            "image": (io.BytesIO(stego_bytes), "stego.png"),
            "attack_type": "brightness",
            "intensity": "10",
            "mode": "robust"
        }, content_type="multipart/form-data")
        self.assertEqual(res_att.status_code, 200)
        att_data = res_att.get_json()
        self.assertIn("attacked_image_base64", att_data)
        self.assertIn("attack_metrics", att_data)
        self.assertIn("ber", att_data)


class TestSecurityHardening(unittest.TestCase):
    """Cryptographic Verification & Anti-Tampering Audit."""

    def test_pbkdf2_unique_salt_per_call(self):
        msg = "SameMessage"
        pwd = "SamePassword"
        blob1 = security.encrypt(msg, pwd)
        blob2 = security.encrypt(msg, pwd)
        # Even with identical plaintext and password, salt & nonce MUST be unique
        self.assertNotEqual(blob1, blob2)

    def test_constant_time_comparison_helper(self):
        self.assertTrue(security.constant_time_compare(b"secret", b"secret"))
        self.assertFalse(security.constant_time_compare(b"secret", b"wrong!"))

    def test_decryption_error_types(self):
        pwd = "TestKey123"
        blob = security.encrypt("Data", pwd)
        with self.assertRaises(security.DecryptionError):
            security.decrypt(blob[:20], pwd)  # Truncated blob


class TestImageBoundaryAndFormats(unittest.TestCase):
    """Edge Case Verification for Image Formats and Payload Limits."""

    def test_grayscale_image_handling(self):
        img_io, _ = generate_image(128, 128, mode="GRAY")
        img_bytes = img_io.getvalue()
        res_enc = engine.encode(img_bytes, "GrayScaleTest", mode="lsb")
        self.assertIn("stego_image_base64", res_enc)

    def test_rgba_transparent_image_handling(self):
        img_io, _ = generate_image(128, 128, mode="RGBA")
        img_bytes = img_io.getvalue()
        res_enc = engine.encode(img_bytes, "RGBATest", mode="lsb")
        self.assertIn("stego_image_base64", res_enc)

    def test_16bit_png_cover_normalized_to_8bit(self):
        """16-bit PNG covers must be rescaled to 8-bit, never bit-truncated."""
        rng = np.random.RandomState(7)
        arr16 = rng.randint(0, 65536, (64, 64), dtype=np.uint16)
        ok, buf = cv2.imencode(".png", arr16)
        self.assertTrue(ok)
        img16 = buf.tobytes()
        # Sanity: the encoded file really decodes as 16-bit
        decoded = cv2.imdecode(np.frombuffer(img16, np.uint8), cv2.IMREAD_UNCHANGED)
        self.assertEqual(decoded.dtype, np.dtype(np.uint16))

        res_enc = engine.encode(img16, "SixteenBitCover", mode="lsb", key="K16")
        stego = base64.b64decode(res_enc["stego_image_base64"])
        res_dec = engine.decode(stego, mode="lsb", key="K16")
        self.assertEqual(res_dec["status"], "success")
        self.assertEqual(res_dec["extracted_message"], "SixteenBitCover")

    def test_unicode_and_emoji_payload(self):
        img_io, _ = generate_image(128, 128)
        img_bytes = img_io.getvalue()
        unicode_msg = "Aplikasi Steganografi 🛡️ Cyber Security 2026 - 日本語 - 🚀"
        res_enc = engine.encode(img_bytes, unicode_msg, mode="lsb", key="Key123")
        stego_bytes = base64.b64decode(res_enc["stego_image_base64"])
        res_dec = engine.decode(stego_bytes, mode="lsb", key="Key123")
        self.assertEqual(res_dec["extracted_message"], unicode_msg)

    def test_capacity_exceeded_raises_error(self):
        img_io, _ = generate_image(32, 32)  # Small 32x32 image
        img_bytes = img_io.getvalue()
        huge_message = "X" * 10_000
        with self.assertRaises(ValueError):
            engine.encode(img_bytes, huge_message, mode="lsb")

    def test_decompression_bomb_pixel_limit(self):
        """Images exceeding MAX_PIXELS (8 MP) must be rejected defensively."""
        # Simulate an image header declaring 4000x3000 = 12 MP
        huge_fake = np.zeros((3001, 4000, 3), dtype=np.uint8)
        _, buf = cv2.imencode(".png", huge_fake)
        with self.assertRaises(ValueError) as ctx:
            engine._img_from_file(buf.tobytes())
        self.assertIn("safety limit", str(ctx.exception))


class TestExhaustiveAttackLab(unittest.TestCase):
    """Verify all 14 Attack Types in the Robustness Lab."""

    def setUp(self):
        self.cover_io, _ = generate_image(128, 128)
        self.cover_bytes = self.cover_io.getvalue()
        self.stego_res = engine.encode(self.cover_bytes, "TestPayload", mode="robust")
        self.stego_bytes = base64.b64decode(self.stego_res["stego_image_base64"])

    def test_all_14_attacks_execute_safely(self):
        attack_types = [
            ("brightness", 15.0),
            ("gaussian_noise", 10.0),
            ("noise", 0.02),
            ("speckle", 0.04),
            ("gaussian_blur", 0.6),
            ("blur", 0.6),
            ("median_blur", 3.0),
            ("sharpen", 1.5),
            ("jpeg", 75.0),
            ("rotate", 2.0),
            ("crop", 0.05),
            ("contrast", 1.2),
            ("histogram_eq", 0.0),
            ("resize", 0.8),
        ]
        for att_type, intensity in attack_types:
            res = engine.run_attack(self.stego_bytes, att_type, intensity, mode="robust")
            self.assertIn("attacked_image_base64", res)
            self.assertIn("attack_metrics", res)
            self.assertIn("mse", res["attack_metrics"])
            self.assertIn("psnr", res["attack_metrics"])
            self.assertIn("ssim", res["attack_metrics"])



class TestQAIndustrialHardening(unittest.TestCase):
    """Specific regression and hardening tests for QA audit findings."""

    def setUp(self):
        flask_app.app.config["TESTING"] = True
        self.client = flask_app.app.test_client()

    def test_password_type_guard(self):
        """Passing non-string passwords must raise TypeError."""
        with self.assertRaises(TypeError):
            security.encrypt("msg", 12345)  # type: ignore
        with self.assertRaises(TypeError):
            security.decrypt(b"dummy" * 10, b"bytes_pw")  # type: ignore

    def test_robust_uniform_color_image_rejected(self):
        """Robust DCT must reject uniform/flat images with informative ValueError."""
        # Solid black
        black = np.zeros((128, 128, 3), dtype=np.uint8)
        with self.assertRaises(ValueError) as ctx:
            engine.robust_encode(black, b"secret")
        self.assertIn("uniform-color", str(ctx.exception).lower())

        # Solid white
        white = np.full((128, 128, 3), 255, dtype=np.uint8)
        with self.assertRaises(ValueError) as ctx:
            engine.robust_encode(white, b"secret")
        self.assertIn("uniform-color", str(ctx.exception).lower())

    def test_attack_ber_zero_on_successful_keyed_recovery(self):
        """Keyed attack extraction with verified AES-GCM must report BER = 0.0 (not inflated)."""
        img_io, _ = generate_image(128, 128)
        enc = engine.encode(img_io.getvalue(), "SecretKeyedMessage", mode="robust", key="TestKey999")
        stego_bytes = base64.b64decode(enc["stego_image_base64"])
        # Slight brightness change that robust mode survives
        att_res = engine.run_attack(stego_bytes, "brightness", 5.0, mode="robust", key="TestKey999")
        self.assertEqual(att_res["decode_status"], "success")
        self.assertEqual(att_res["recovered_message"], "SecretKeyedMessage")
        self.assertEqual(att_res["ber"], 0.0)
        self.assertTrue(att_res["ecc_success"])

    def test_api_ecc_success_field_present(self):
        """Decode API response must include ecc_success boolean flag."""
        img_io, _ = generate_image(128, 128)
        enc = engine.encode(img_io.getvalue(), "TestECC", mode="robust")
        stego_bytes = base64.b64decode(enc["stego_image_base64"])
        res_dec = self.client.post("/api/decode", data={
            "image": (io.BytesIO(stego_bytes), "stego.png"),
            "mode": "robust"
        }, content_type="multipart/form-data")
        self.assertEqual(res_dec.status_code, 200)
        data = res_dec.get_json()
        self.assertIn("ecc_success", data)
        self.assertTrue(data["ecc_success"])

    def test_api_mime_validation_rejects_unsupported(self):
        """Uploading non-image MIME like text/plain must be rejected with 400."""
        text_file = io.BytesIO(b"Hello this is a plain text file, not an image.")
        res = self.client.post("/api/encode", data={
            "image": (text_file, "notes.txt", "text/plain"),
            "message": "Secret",
            "mode": "lsb"
        }, content_type="multipart/form-data")
        self.assertEqual(res.status_code, 400)
        self.assertIn("Unsupported file type", res.get_json().get("error", ""))

    def test_multiblock_rs_fallback_strips_parity_bytes(self):
        """When RS decode fails on >205B payload, raw data slices must skip parity bytes."""
        x = np.linspace(0, 1, 256)
        y = np.linspace(0, 1, 256)
        xv, yv = np.meshgrid(x, y)
        cover_arr = np.stack([
            (xv + yv) * 80 + 40,
            np.sin(xv * 12) * 50 + 128,
            np.cos(yv * 12) * 50 + 128,
        ], axis=-1).astype(np.uint8)
        payload = (b"BLOCK1_" * 35)[:220]  # 220 bytes -> 2 RS blocks (205 + 15)
        stego_arr, _ = engine.robust_encode(cover_arr, payload)

        # Corrupt block-row 2 (y=16:24 -> 60 bytes strictly inside RS block 0)
        # while keeping header (y=0:8) and RS block 1 (y>=32) untouched.
        corrupted = stego_arr.copy()
        corrupted[16:24, :, :] ^= 0x55
        decoded, ecc_stats, _ = engine._robust_decode_with_meta(corrupted)
        self.assertFalse(ecc_stats["success"])
        self.assertEqual(len(decoded), len(payload))
        self.assertEqual(decoded[engine.RS_DATA_K:], payload[engine.RS_DATA_K:])

    def test_keyed_lsb_channel_ber_without_key_measures_header_only(self):
        """Without Stego-Key, keyed-LSB channel_ber only inspects known header bits."""
        img_io, _ = generate_image(128, 128)
        enc = engine.encode(img_io.getvalue(), "KeyedSecretPayload", mode="lsb", key="SecretKey#1")
        stego_bytes = base64.b64decode(enc["stego_image_base64"])
        att = engine.run_attack(stego_bytes, "jpeg", 50.0, mode="lsb", key=None)
        self.assertEqual(att["decode_status"], "fail")
        self.assertEqual(att["channel_total_bits"], engine.LSB_HEADER_BITS)

    def test_decode_fail_includes_auto_switched_field(self):
        """All decode() failure paths must consistently include auto_switched."""
        img_io, _ = generate_image(128, 128)
        res_unencoded = engine.decode(img_io.getvalue(), mode="lsb", key=None)
        self.assertEqual(res_unencoded["status"], "fail")
        self.assertIn("auto_switched", res_unencoded)

        enc = engine.encode(img_io.getvalue(), "Secret", mode="lsb", key="GoodKey")
        stego_bytes = base64.b64decode(enc["stego_image_base64"])
        res_wrong_key = engine.decode(stego_bytes, mode="lsb", key="BadKey")
        self.assertEqual(res_wrong_key["status"], "fail")
        self.assertIn("auto_switched", res_wrong_key)

    def test_run_attack_auto_switches_and_reports_damage_percentages(self):
        """run_attack must auto-switch robust/lsb mismatch and report damage percentages."""
        x = np.linspace(0, 1, 256)
        y = np.linspace(0, 1, 256)
        xv, yv = np.meshgrid(x, y)
        cover_arr = np.stack([
            120 + 60 * np.sin(xv * 6) * np.cos(yv * 4),
            110 + 50 * np.cos(xv * 5 + yv * 3),
            130 + 40 * np.sin(yv * 7),
        ], axis=-1).clip(0, 255).astype(np.uint8)
        cover_bytes = engine._img_to_png_bytes(cover_arr)

        enc = engine.encode(cover_bytes, "AutoSwitchTest2026", mode="robust", key="KunciRahasia")
        stego_bytes = base64.b64decode(enc["stego_image_base64"])

        # Caller passes mode="lsb" (e.g. default UI radio), engine should auto-detect robust
        att = engine.run_attack(stego_bytes, "jpeg", 75.0, mode="lsb", key="KunciRahasia")
        self.assertEqual(att["mode_used"], "robust")
        self.assertTrue(att["auto_switched"])
        self.assertEqual(att["decode_status"], "success")
        self.assertEqual(att["recovered_message"], "AutoSwitchTest2026")
        self.assertIn("bit_damage_pct", att)
        self.assertIn("image_damage_pct", att)
        self.assertIn("pixel_changed_pct", att)
        self.assertTrue(att["pre_attack_valid"])
        self.assertEqual(att["pre_attack_status"], "ok")
        self.assertGreaterEqual(att["image_damage_pct"], 0.0)
        self.assertGreaterEqual(att["bit_damage_pct"], 0.0)

    def test_robust_white_and_black_top_border_roundtrip_and_jpeg(self):
        """DC headroom shift prevents [0,255] clipping from wiping out top-row header blocks."""
        rng = np.random.default_rng(7)
        for fill_val in (255, 0):
            cover_arr = rng.integers(40, 210, (256, 256, 3), dtype=np.uint8)
            cover_arr[:24, :, :] = fill_val
            cover_bytes = engine._img_to_png_bytes(cover_arr)

            enc = engine.encode(cover_bytes, "BorderHeaderOK", mode="robust", key="KunciBorder")
            stego_bytes = base64.b64decode(enc["stego_image_base64"])

            dec = engine.decode(stego_bytes, mode="robust", key="KunciBorder")
            self.assertEqual(dec["status"], "success", f"Clean decode failed for fill={fill_val}")
            self.assertEqual(dec["extracted_message"], "BorderHeaderOK")

            att = engine.run_attack(stego_bytes, "jpeg", 75.0, mode="robust", key="KunciBorder")
            self.assertEqual(att["decode_status"], "success", f"JPEG 75 failed for fill={fill_val}")
            self.assertEqual(att["recovered_message"], "BorderHeaderOK")

    def test_robust_encode_never_reports_success_for_undecodable_cover(self):
        """Robust encode must not silently return a stego file that cannot be decoded.

        Regression: covers dominated by pure black/white pixels (line art, sharp
        checkerboards) used to lose the payload to [0,255] clipping while encode
        still reported success. Encode must now either round-trip or raise.
        """
        grid = np.indices((256, 256)).sum(0) // 8 % 2 * 255
        cover_bytes = engine._img_to_png_bytes(np.dstack([grid] * 3).astype(np.uint8))

        try:
            enc = engine.encode(cover_bytes, "CheckerPayload", mode="robust")
        except ValueError as exc:
            self.assertIn("Robust", str(exc))
        else:
            dec = engine.decode(base64.b64decode(enc["stego_image_base64"]), mode="robust")
            self.assertEqual(dec["status"], "success")
            self.assertEqual(dec["extracted_message"], "CheckerPayload")

        # LSB remains the escape hatch for the same cover.
        lsb = engine.encode(cover_bytes, "CheckerPayload", mode="lsb")
        lsb_dec = engine.decode(base64.b64decode(lsb["stego_image_base64"]), mode="lsb")
        self.assertEqual(lsb_dec["status"], "success")
        self.assertEqual(lsb_dec["extracted_message"], "CheckerPayload")

    def test_run_attack_reports_pre_attack_baseline_errors(self):
        """run_attack must distinguish missing key, wrong key, and unencoded images."""
        img_io, _ = generate_image(256, 256)
        raw_cover = img_io.getvalue()

        att_no_payload = engine.run_attack(raw_cover, "jpeg", 75.0, mode="robust", key=None)
        self.assertFalse(att_no_payload["pre_attack_valid"])
        self.assertEqual(att_no_payload["pre_attack_status"], "no_payload")

        enc = engine.encode(raw_cover, "KeyedPayload", mode="lsb", key="RightKey")
        stego_bytes = base64.b64decode(enc["stego_image_base64"])

        att_missing = engine.run_attack(stego_bytes, "brightness", 10.0, mode="lsb", key=None)
        self.assertFalse(att_missing["pre_attack_valid"])
        self.assertEqual(att_missing["pre_attack_status"], "missing_key")

        att_wrong = engine.run_attack(stego_bytes, "brightness", 10.0, mode="lsb", key="WrongKey")
        self.assertFalse(att_wrong["pre_attack_valid"])
        self.assertEqual(att_wrong["pre_attack_status"], "wrong_key")


if __name__ == "__main__":
    unittest.main(verbosity=2)