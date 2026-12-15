"""
test_phase1.py
==============
Automated test suite for Phase 1 of Stego-Cyber:
1. Cryptography unit tests (AES-256-GCM + PBKDF2)
2. LSB Spatial steganography round-trip tests (plain & keyed)
3. Robust DCT + Reed-Solomon round-trip tests (plain & keyed)
4. Image fidelity metrics tests (MSE, PSNR, SSIM, BER)
5. Bitplane extraction tests (8 planes)
6. Robustness Lab attack simulation & survival comparison tests
"""

import unittest
import numpy as np
import cv2
import base64

import security
import stego_engine as engine


def create_synthetic_cover(width=256, height=256) -> np.ndarray:
    """Generate a realistic synthetic image with gradients and textures."""
    x = np.linspace(0, 1, width)
    y = np.linspace(0, 1, height)
    xv, yv = np.meshgrid(x, y)
    
    # R: smooth diagonal gradient
    r = (xv + yv) * 127.5
    # G: radial pattern
    g = np.sin(np.sqrt((xv - 0.5)**2 + (yv - 0.5)**2) * 20) * 127.5 + 127.5
    # B: grid texture
    b = (np.sin(xv * 30) * np.cos(yv * 30)) * 127.5 + 127.5
    
    img = np.stack([r, g, b], axis=-1)
    return np.clip(img, 0, 255).astype(np.uint8)


class TestCryptoSecurity(unittest.TestCase):
    """Test AES-256-GCM + PBKDF2 authentication and tampering detection."""

    def test_encrypt_decrypt_roundtrip(self):
        msg = "Pesan rahasia keamanan siber 2026! 🛡️"
        pwd = "KunciRahasiaSuperAman123!"
        blob = security.encrypt(msg, pwd)
        self.assertIsInstance(blob, bytes)
        self.assertGreater(len(blob), security.BLOB_MIN_LEN)
        
        decrypted = security.decrypt(blob, pwd)
        self.assertEqual(decrypted, msg)

    def test_wrong_password_fails(self):
        msg = "Top secret data"
        pwd = "CorrectPassword"
        blob = security.encrypt(msg, pwd)
        with self.assertRaises(security.DecryptionError):
            security.decrypt(blob, "WrongPassword")

    def test_tampered_ciphertext_fails(self):
        msg = "Integrity is critical"
        pwd = "MySecretKey"
        blob = bytearray(security.encrypt(msg, pwd))
        # Tamper with one byte in the ciphertext body
        blob[30] ^= 0x55
        with self.assertRaises(security.DecryptionError):
            security.decrypt(bytes(blob), pwd)

    def test_tampered_tag_fails(self):
        msg = "Tag verification check"
        pwd = "MySecretKey"
        blob = bytearray(security.encrypt(msg, pwd))
        # Tamper with the last byte (auth tag)
        blob[-1] ^= 0xFF
        with self.assertRaises(security.DecryptionError):
            security.decrypt(bytes(blob), pwd)

    def test_empty_password_rejected(self):
        with self.assertRaises(ValueError):
            security.encrypt("Test", "")
        with self.assertRaises(ValueError):
            security.decrypt(b"somedata", "")


class TestLSBSteganography(unittest.TestCase):
    """Test spatial domain LSB embedding and extraction."""

    def setUp(self):
        self.cover = create_synthetic_cover(128, 128)
        self.cover_bytes = engine._img_to_png_bytes(self.cover)

    def test_lsb_unkeyed_roundtrip(self):
        message = "Halo, ini pesan rahasia tanpa kunci LSB!"
        res_enc = engine.encode(self.cover_bytes, message, mode="lsb", key=None)
        self.assertIn("stego_image_base64", res_enc)
        self.assertGreater(res_enc["metrics"]["psnr"], 45.0)  # High visual quality
        
        stego_bytes = base64.b64decode(res_enc["stego_image_base64"])
        res_dec = engine.decode(stego_bytes, mode="lsb", key=None)
        self.assertEqual(res_dec["status"], "success")
        self.assertEqual(res_dec["extracted_message"], message)

    def test_lsb_keyed_roundtrip(self):
        message = "Halo, ini pesan terenkripsi AES-GCM via LSB!"
        key = "Password123!"
        res_enc = engine.encode(self.cover_bytes, message, mode="lsb", key=key)
        
        stego_bytes = base64.b64decode(res_enc["stego_image_base64"])
        res_dec = engine.decode(stego_bytes, mode="lsb", key=key)
        self.assertEqual(res_dec["status"], "success")
        self.assertEqual(res_dec["extracted_message"], message)

    def test_lsb_wrong_key_fails(self):
        message = "Secret payload"
        res_enc = engine.encode(self.cover_bytes, message, mode="lsb", key="CorrectKey")
        stego_bytes = base64.b64decode(res_enc["stego_image_base64"])
        res_dec = engine.decode(stego_bytes, mode="lsb", key="WrongKey")
        self.assertEqual(res_dec["status"], "fail")
        self.assertIn("Authentication failed", res_dec.get("error", ""))


class TestRobustDCTSteganography(unittest.TestCase):
    """Test transform domain DCT + Reed-Solomon ECC embedding and extraction."""

    def setUp(self):
        # 256x256 image provides (256/8)*(256/8)*21 = 32*32*21 = 21,504 DCT mid-freq coefficients (~2.6 KB)
        self.cover = create_synthetic_cover(256, 256)
        self.cover_bytes = engine._img_to_png_bytes(self.cover)

    def test_robust_unkeyed_roundtrip(self):
        message = "Pesan rahasia tahan banting DCT-ECC!"
        res_enc = engine.encode(self.cover_bytes, message, mode="robust", key=None)
        self.assertIn("stego_image_base64", res_enc)
        self.assertGreater(res_enc["metrics"]["psnr"], 38.0)  # Good quality for robust watermarking
        
        stego_bytes = base64.b64decode(res_enc["stego_image_base64"])
        res_dec = engine.decode(stego_bytes, mode="robust", key=None)
        self.assertEqual(res_dec["status"], "success")
        self.assertEqual(res_dec["extracted_message"], message)
        self.assertTrue(res_dec["ecc_stats"]["success"])

    def test_robust_keyed_roundtrip(self):
        message = "Robust AES-256-GCM + Reed-Solomon payload!"
        key = "CyberKey2026#"
        res_enc = engine.encode(self.cover_bytes, message, mode="robust", key=key)
        
        stego_bytes = base64.b64decode(res_enc["stego_image_base64"])
        res_dec = engine.decode(stego_bytes, mode="robust", key=key)
        self.assertEqual(res_dec["status"], "success")
        self.assertEqual(res_dec["extracted_message"], message)
        self.assertTrue(res_dec["ecc_stats"]["success"])

    def test_robust_header_magic_and_crc_framing(self):
        """Robust header v2 must carry magic + CRC framing like the LSB header."""
        hdr = engine._pack_robust_header(123, engine.FLAG_ENCRYPTED)
        self.assertEqual(engine._unpack_robust_header(hdr), (engine.FLAG_ENCRYPTED, 123))
        # An LSB header must not be mistaken for a robust one (different magic)
        self.assertIsNone(engine._unpack_robust_header(engine._pack_lsb_header(1, 0)))
        # Corrupted CRC must be rejected
        corrupt = bytearray(hdr)
        corrupt[-1] ^= 0xFF
        self.assertIsNone(engine._unpack_robust_header(bytes(corrupt)))
        # Unknown flag bits must be rejected
        self.assertIsNone(engine._unpack_robust_header(engine._pack_robust_header(5, 0x80)))

    def test_robust_keyed_scatter_requires_correct_key(self):
        """A keyed robust payload must be scattered and only recoverable with the key."""
        key = "ScatterKey2026!"
        message = "Scattered robust payload bits"
        res_enc = engine.encode(self.cover_bytes, message, mode="robust", key=key)
        stego_bytes = base64.b64decode(res_enc["stego_image_base64"])

        ok = engine.decode(stego_bytes, mode="robust", key=key)
        self.assertEqual(ok["status"], "success")
        self.assertEqual(ok["extracted_message"], message)

        bad = engine.decode(stego_bytes, mode="robust", key="DefinitelyWrong")
        self.assertEqual(bad["status"], "fail")
        self.assertEqual(bad["extracted_message"], "")

        missing = engine.decode(stego_bytes, mode="robust", key=None)
        self.assertEqual(missing["status"], "fail")
        self.assertEqual(missing["extracted_message"], "")
        self.assertIn("Stego-Key", missing.get("error", ""))


class TestMetricsAndBitplanes(unittest.TestCase):
    """Test fidelity metrics calculation and bitplane slicing."""

    def test_metrics_identical_images(self):
        img = create_synthetic_cover(64, 64)
        m = engine.compute_metrics(img, img)
        self.assertEqual(m["mse"], 0.0)
        self.assertEqual(m["psnr"], float("inf"))
        self.assertEqual(m["ssim"], 1.0)

    def test_bitplane_decomposition(self):
        img = create_synthetic_cover(64, 64)
        planes = engine.extract_bitplanes(img)
        self.assertEqual(len(planes), 8)
        for plane in planes:
            self.assertEqual(plane.shape, (64, 64))
            # Every pixel is either 0 or 255
            unique_vals = np.unique(plane)
            self.assertTrue(set(unique_vals).issubset({0, 255}))

    def test_bitplanes_b64(self):
        img = create_synthetic_cover(64, 64)
        img_bytes = engine._img_to_png_bytes(img)
        b64_list = engine.get_bitplanes(img_bytes)
        self.assertEqual(len(b64_list), 8)
        self.assertTrue(all(isinstance(x, str) and len(x) > 0 for x in b64_list))


class TestRobustnessLabAttacks(unittest.TestCase):
    """Test image manipulation attacks and compare LSB vs Robust survival."""

    def setUp(self):
        self.cover = create_synthetic_cover(256, 256)
        self.cover_bytes = engine._img_to_png_bytes(self.cover)
        self.secret_message = "PesanKerahasiaanTinggi"

    def test_attack_brightness_survival(self):
        """Robust mode must survive moderate brightness changes."""
        res_enc = engine.encode(self.cover_bytes, self.secret_message, mode="robust", key=None)
        stego_bytes = base64.b64decode(res_enc["stego_image_base64"])
        
        # Apply brightness delta +15
        att_res = engine.run_attack(stego_bytes, "brightness", 15.0, mode="robust", key=None)
        self.assertEqual(att_res["decode_status"], "success")
        self.assertEqual(att_res["recovered_message"], self.secret_message)

    def test_attack_gaussian_blur_survival(self):
        """Robust mode must survive Gaussian blur (sigma=0.6)."""
        res_enc = engine.encode(self.cover_bytes, self.secret_message, mode="robust", key=None)
        stego_bytes = base64.b64decode(res_enc["stego_image_base64"])
        
        att_res = engine.run_attack(stego_bytes, "gaussian_blur", 0.6, mode="robust", key=None)
        self.assertEqual(att_res["decode_status"], "success")
        self.assertEqual(att_res["recovered_message"], self.secret_message)

    def test_attack_jpeg_robust_vs_lsb(self):
        """JPEG compression easily destroys LSB while Robust DCT+ECC survives."""
        # 1. Encode with LSB
        lsb_enc = engine.encode(self.cover_bytes, self.secret_message, mode="lsb", key=None)
        lsb_stego = base64.b64decode(lsb_enc["stego_image_base64"])
        
        # Attack LSB with JPEG Q=75
        lsb_att = engine.run_attack(lsb_stego, "jpeg", 75.0, mode="lsb", key=None)
        # LSB extracted message should NOT match the original message (or fail)
        self.assertNotEqual(lsb_att["recovered_message"], self.secret_message)

        # 2. Encode with Robust DCT
        rob_enc = engine.encode(self.cover_bytes, self.secret_message, mode="robust", key=None)
        rob_stego = base64.b64decode(rob_enc["stego_image_base64"])
        
        # Attack Robust with JPEG Q=75
        rob_att = engine.run_attack(rob_stego, "jpeg", 75.0, mode="robust", key=None)
        # Robust message survives!
        self.assertEqual(rob_att["decode_status"], "success")
        self.assertEqual(rob_att["recovered_message"], self.secret_message)
        self.assertTrue(rob_att["ecc_stats"]["success"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
